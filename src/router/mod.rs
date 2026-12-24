//! Multi-model fallback router with deterministic circuit breakers, credit reservation,
//! capability matching, and SHA-256 routing receipts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::clock::{Clock, SystemClock};
use crate::error::{HarnessError, Result};
use crate::hash::sha256_hex;

/// Capability flags that a routing request may require from a model provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Code generation and multi-file refactoring.
    Coding,
    /// Deep reasoning / architecture review.
    Reasoning,
    /// Structured JSON / tool-calling output.
    ToolUse,
    /// Long-context ingestion (>= 200k tokens).
    LongContext,
    /// Fast low-latency draft or classification passes.
    FastDraft,
}

/// Abstract model provider slot managed by [`FallbackRouter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSlot {
    /// Unique slot identifier (e.g. `claude-primary`, `codex-secondary`, `deepseek-worker`, `gemini-fast`).
    pub id: String,
    /// Human-readable provider/model label.
    pub model: String,
    /// Lower number means higher priority (`0` is tried first).
    pub priority: u32,
    /// Maximum context window in tokens.
    pub max_context_tokens: u32,
    /// Estimated cost per 1k tokens in micro-dollars.
    pub cost_per_1k_micros: u64,
    /// Remaining credit balance in micro-dollars (`0` triggers immediate failover).
    pub remaining_credit_micros: u64,
    /// Credit currently reserved by in-flight requests (not yet settled).
    #[serde(default)]
    pub reserved_credit_micros: u64,
    /// Capabilities offered by this slot.
    pub capabilities: BTreeSet<Capability>,
    /// Whether this slot is administratively enabled.
    pub enabled: bool,
}

/// Root cause recorded when a circuit breaker opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TripReason {
    /// Consecutive transport or 5xx errors reached threshold.
    ConsecutiveErrors,
    /// Provider returned rate-limit / HTTP 429 exhaustion.
    QuotaExhausted,
    /// Provider credit balance reached zero or rejected due to insufficient balance.
    CreditDepleted,
}

/// Circuit breaker FSM state for an individual provider slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CircuitState {
    /// Healthy; requests are routed normally.
    Closed {
        /// Number of consecutive failures observed since last success.
        consecutive_failures: u32,
    },
    /// Tripped; slot is skipped until `opened_mono_ms + cooldown_ms`.
    Open {
        /// Wall-clock timestamp when the circuit opened.
        opened_at_ms: u64,
        /// Monotonic timestamp when the circuit opened (used for cooldown math).
        #[serde(default)]
        opened_mono_ms: u64,
        /// Cooldown duration before allowing a half-open probe.
        cooldown_ms: u64,
        /// Reason the circuit tripped.
        reason: TripReason,
    },
    /// Cooldown elapsed; a single leased probe request is permitted to test recovery.
    HalfOpen {
        /// Whether a probe lease is currently outstanding.
        probe_in_flight: bool,
        /// Lease identifier for the outstanding probe (`0` when none).
        probe_id: u64,
        /// Monotonic deadline (ms) after which an orphaned probe lease expires.
        probe_deadline_ms: u64,
    },
}

impl CircuitState {
    fn closed() -> Self {
        Self::Closed {
            consecutive_failures: 0,
        }
    }
}

/// Failure classes reported back to the router after calling a provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderFailure {
    /// Transient network timeout or 5xx error.
    TransientError,
    /// HTTP 429 / rate-limit / quota window reached.
    RateLimited,
    /// Hard balance/credit exhaustion (`insufficient_quota` / 402).
    CreditDepleted,
}

/// Routing requirements for a single model dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRequest {
    /// Correlation identifier included in the deterministic receipt.
    pub request_id: String,
    /// Minimum required context tokens.
    pub required_context_tokens: u32,
    /// Estimated micro-dollar cost needed to serve this request.
    pub estimated_cost_micros: u64,
    /// Capabilities that the selected provider must possess.
    pub required_capabilities: BTreeSet<Capability>,
}

/// Reason why a candidate slot was skipped during routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedSlot {
    /// Slot identifier.
    pub slot_id: String,
    /// Deterministic explanation for skipping.
    pub reason: String,
}

/// Deterministic, tamper-evident routing receipt with SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingReceipt {
    /// Request identifier echoed from [`RouteRequest`].
    pub request_id: String,
    /// Selected slot ID, or `None` if all slots were exhausted (fail-closed).
    pub selected_slot_id: Option<String>,
    /// Selected model name, if any.
    pub selected_model: Option<String>,
    /// Credit reservation identifier for settlement, if a slot was selected.
    #[serde(default)]
    pub reservation_id: Option<u64>,
    /// Half-open probe lease identifier, if this selection probed a recovering slot.
    #[serde(default)]
    pub probe_id: Option<u64>,
    /// Ordered trace of skipped higher-priority candidates.
    pub skipped: Vec<SkippedSlot>,
    /// Timestamp when the decision was made.
    pub decided_at_ms: u64,
    /// Canonical SHA-256 hex digest covering all receipt fields.
    pub receipt_sha256: String,
}

impl RoutingReceipt {
    /// Verifies that [`Self::receipt_sha256`] matches the canonical serialization of fields.
    pub fn verify_integrity(&self) -> bool {
        compute_receipt_hash(
            &self.request_id,
            self.selected_slot_id.as_deref(),
            self.selected_model.as_deref(),
            self.reservation_id,
            self.probe_id,
            &self.skipped,
            self.decided_at_ms,
        ) == self.receipt_sha256
    }
}

/// Circuit breaker threshold configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouterConfig {
    /// Consecutive transient failures required to open a circuit.
    pub failure_threshold: u32,
    /// Cooldown duration (ms) for transient or rate-limit trips.
    pub cooldown_ms: u64,
    /// Longer cooldown duration (ms) for hard credit depletion trips.
    pub credit_cooldown_ms: u64,
    /// Lease duration (ms) for an in-flight half-open recovery probe.
    #[serde(default = "default_probe_lease_ms")]
    pub probe_lease_ms: u64,
}

const fn default_probe_lease_ms() -> u64 {
    60_000
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown_ms: 30_000,
            credit_cooldown_ms: 300_000,
            probe_lease_ms: default_probe_lease_ms(),
        }
    }
}

#[derive(Debug, Clone)]
struct Reservation {
    slot_id: String,
    reserved_micros: u64,
    circuit_gen: u64,
    probe_id: Option<u64>,
}

#[derive(Debug, Clone)]
struct RetiredReservation {
    slot_id: String,
    circuit_gen: u64,
    probe_id: Option<u64>,
    settled: bool,
}

const MAX_SETTLED_TOMBSTONES: usize = 8_192;

/// Deterministic multi-model fallback router.
#[derive(Debug, Clone)]
pub struct FallbackRouter {
    config: RouterConfig,
    slots: Vec<ProviderSlot>,
    circuits: BTreeMap<String, CircuitState>,
    circuit_gen: BTreeMap<String, u64>,
    last_mono_anchor: BTreeMap<String, (u64, std::time::Instant)>,
    reservations: BTreeMap<u64, Reservation>,
    retired_reservations: BTreeMap<u64, RetiredReservation>,
    next_reservation_id: u64,
    next_probe_id: u64,
}

impl FallbackRouter {
    /// Creates a router from `slots` ordered deterministically by `(priority, id)`.
    ///
    /// Duplicate slot identifiers are rejected with an error instead of silently
    /// shadowing a provider's circuit state.
    pub fn new(mut slots: Vec<ProviderSlot>, config: RouterConfig) -> Result<Self> {
        slots.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let mut seen = BTreeSet::new();
        for slot in &slots {
            if slot.id.trim().is_empty() {
                return Err(HarnessError::InvalidInput(
                    "provider slot id must not be empty".to_string(),
                ));
            }
            if !seen.insert(slot.id.clone()) {
                return Err(HarnessError::InvalidInput(format!(
                    "duplicate provider slot id `{}`",
                    slot.id
                )));
            }
        }

        let mut circuits = BTreeMap::new();
        let mut circuit_gen = BTreeMap::new();
        for slot in &slots {
            circuits.insert(slot.id.clone(), CircuitState::closed());
            circuit_gen.insert(slot.id.clone(), 0);
        }
        Ok(Self {
            config,
            slots,
            circuits,
            circuit_gen,
            last_mono_anchor: BTreeMap::new(),
            reservations: BTreeMap::new(),
            retired_reservations: BTreeMap::new(),
            next_reservation_id: 1,
            next_probe_id: 1,
        })
    }

    /// Returns a built-in four-provider demo roster (Claude, Codex, DeepSeek, Gemini)
    /// suitable for CLI demonstrations and deterministic evaluations.
    pub fn default_demo_roster() -> Self {
        let full_caps = BTreeSet::from([
            Capability::Coding,
            Capability::Reasoning,
            Capability::ToolUse,
            Capability::LongContext,
        ]);
        let fast_caps = BTreeSet::from([
            Capability::Coding,
            Capability::ToolUse,
            Capability::FastDraft,
        ]);

        let slots = vec![
            ProviderSlot {
                id: "claude-opus".to_string(),
                model: "claude-opus-4".to_string(),
                priority: 1,
                max_context_tokens: 200_000,
                cost_per_1k_micros: 15_000,
                remaining_credit_micros: 10_000_000,
                reserved_credit_micros: 0,
                capabilities: full_caps.clone(),
                enabled: true,
            },
            ProviderSlot {
                id: "codex-primary".to_string(),
                model: "codex-5-high".to_string(),
                priority: 2,
                max_context_tokens: 200_000,
                cost_per_1k_micros: 12_000,
                remaining_credit_micros: 8_000_000,
                reserved_credit_micros: 0,
                capabilities: full_caps.clone(),
                enabled: true,
            },
            ProviderSlot {
                id: "deepseek-worker".to_string(),
                model: "deepseek-r1".to_string(),
                priority: 3,
                max_context_tokens: 128_000,
                cost_per_1k_micros: 1_500,
                remaining_credit_micros: 5_000_000,
                reserved_credit_micros: 0,
                capabilities: BTreeSet::from([
                    Capability::Coding,
                    Capability::Reasoning,
                    Capability::ToolUse,
                ]),
                enabled: true,
            },
            ProviderSlot {
                id: "gemini-fast".to_string(),
                model: "gemini-pro".to_string(),
                priority: 4,
                max_context_tokens: 1_000_000,
                cost_per_1k_micros: 2_000,
                remaining_credit_micros: 6_000_000,
                reserved_credit_micros: 0,
                capabilities: fast_caps
                    .union(&BTreeSet::from([
                        Capability::Reasoning,
                        Capability::LongContext,
                    ]))
                    .copied()
                    .collect(),
                enabled: true,
            },
        ];

        // The demo roster is a compile-time constant with unique identifiers.
        match Self::new(slots, RouterConfig::default()) {
            Ok(router) => router,
            Err(_) => Self {
                config: RouterConfig::default(),
                slots: Vec::new(),
                circuits: BTreeMap::new(),
                circuit_gen: BTreeMap::new(),
                last_mono_anchor: BTreeMap::new(),
                reservations: BTreeMap::new(),
                retired_reservations: BTreeMap::new(),
                next_reservation_id: 1,
                next_probe_id: 1,
            },
        }
    }

    /// Returns the active router configuration.
    pub fn config(&self) -> &RouterConfig {
        &self.config
    }

    /// Returns the current circuit breaker state for `slot_id`.
    pub fn circuit_state(&self, slot_id: &str) -> Option<&CircuitState> {
        self.circuits.get(slot_id)
    }

    /// Returns the total credit currently reserved for `slot_id`.
    pub fn reserved_credit_micros(&self, slot_id: &str) -> u64 {
        self.reservations
            .values()
            .filter(|res| res.slot_id == slot_id)
            .fold(0u64, |acc, res| acc.saturating_add(res.reserved_micros))
    }

    /// Returns the credit available for new work on `slot_id`.
    pub fn available_credit_micros(&self, slot_id: &str) -> Option<u64> {
        let slot = self.slots.iter().find(|s| s.id == slot_id)?;
        Some(
            slot.remaining_credit_micros
                .saturating_sub(self.reserved_credit_micros(slot_id)),
        )
    }

    /// Returns the reservation identifier issued for `probe_id`, if any.
    ///
    /// Callers that dispatch a half-open recovery probe can resolve its
    /// reservation so that settling the probe frees exactly that reservation.
    pub fn reservation_for_probe(&self, probe_id: u64) -> Option<u64> {
        self.reservations
            .iter()
            .find(|(_, res)| res.probe_id == Some(probe_id))
            .map(|(id, _)| *id)
    }

    /// Selects the highest-priority healthy provider matching `req`.
    ///
    /// This legacy convenience entry point only receives a wall-clock timestamp.
    /// It therefore derives cooldown and probe-lease arithmetic from a local
    /// monotonic anchor and never writes wall-clock epoch values into monotonic
    /// state. Deterministic callers should prefer [`Self::select_at`].
    pub fn select(&mut self, req: &RouteRequest, now_ms: u64) -> RoutingReceipt {
        self.select_inner(req, now_ms, None)
    }

    fn mono_now_ms(&self) -> u64 {
        SystemClock.monotonic_ms()
    }

    fn record_mono_anchor(&mut self, slot_id: &str, now_mono_ms: u64) {
        self.last_mono_anchor.insert(
            slot_id.to_string(),
            (now_mono_ms, std::time::Instant::now()),
        );
    }

    /// Reads the slot's inferred monotonic clock WITHOUT overwriting the anchor `Instant`,
    /// initializing it only if no anchor exists yet (`R4-02`: prevents sub-ms truncation loss
    /// across high-frequency `_at`-less calls).
    fn ensure_mono_anchor(&mut self, slot_id: &str) -> u64 {
        if let Some((anchor, instant)) = self.last_mono_anchor.get(slot_id) {
            let elapsed = u64::try_from(instant.elapsed().as_millis()).unwrap_or(u64::MAX);
            anchor.saturating_add(elapsed)
        } else {
            let mono_now = self.mono_now_ms();
            self.record_mono_anchor(slot_id, mono_now);
            mono_now
        }
    }

    fn slot_gen(&self, slot_id: &str) -> u64 {
        self.circuit_gen.get(slot_id).copied().unwrap_or(0)
    }

    fn next_slot_gen(&mut self, slot_id: &str) -> u64 {
        let g = self.slot_gen(slot_id).saturating_add(1);
        self.circuit_gen.insert(slot_id.to_string(), g);
        g
    }

    fn record_retired(&mut self, id: u64, entry: RetiredReservation) {
        self.retired_reservations.insert(id, entry);
        if self.retired_reservations.len() > MAX_SETTLED_TOMBSTONES {
            let excess = self.retired_reservations.len() - MAX_SETTLED_TOMBSTONES;
            let removable: Vec<u64> = self
                .retired_reservations
                .iter()
                .filter(|(_, r)| r.settled)
                .take(excess)
                .map(|(k, _)| *k)
                .collect();
            for k in removable {
                self.retired_reservations.remove(&k);
            }
        }
    }

    /// Reclaims any orphaned probe reservations on `slot_id` (optionally preserving `keep_probe_id`)
    /// into unsettled tombstones so reserved credit is freed immediately (`P2-07`) while late
    /// completion can still deduct `actual_cost_micros` once (`P1-09`).
    fn retire_orphaned_probe_reservations(
        &mut self,
        slot_id: &str,
        keep_probe_id: Option<u64>,
    ) -> u64 {
        let ids: Vec<u64> = self
            .reservations
            .iter()
            .filter(|(_, res)| {
                res.slot_id == slot_id && res.probe_id.is_some() && res.probe_id != keep_probe_id
            })
            .map(|(id, _)| *id)
            .collect();
        let mut released = 0u64;
        for id in ids {
            if let Some(res) = self.reservations.remove(&id) {
                released = released.saturating_add(res.reserved_micros);
                self.record_retired(
                    id,
                    RetiredReservation {
                        slot_id: res.slot_id,
                        circuit_gen: res.circuit_gen,
                        probe_id: res.probe_id,
                        settled: false,
                    },
                );
            }
        }
        self.refresh_derived_reserved(slot_id);
        released
    }

    /// Selects a provider using separate wall-clock and monotonic timestamps so
    /// that circuit cooldowns and probe leases are immune to wall-clock jumps.
    pub fn select_at(
        &mut self,
        req: &RouteRequest,
        now_wall_ms: u64,
        now_mono_ms: u64,
    ) -> RoutingReceipt {
        self.select_inner(req, now_wall_ms, Some(now_mono_ms))
    }

    fn select_inner(
        &mut self,
        req: &RouteRequest,
        now_wall_ms: u64,
        explicit_mono: Option<u64>,
    ) -> RoutingReceipt {
        let mut skipped = Vec::new();
        let mut chosen: Option<(String, String, Option<u64>)> = None;

        for idx in 0..self.slots.len() {
            let slot_id = self.slots[idx].id.clone();
            let now_mono_ms = match explicit_mono {
                Some(m) => {
                    self.record_mono_anchor(&slot_id, m);
                    m
                }
                None => self.ensure_mono_anchor(&slot_id),
            };
            if !self.slots[idx].enabled {
                skipped.push(SkippedSlot {
                    slot_id,
                    reason: "slot disabled".to_string(),
                });
                continue;
            }

            if self.slots[idx].max_context_tokens < req.required_context_tokens {
                skipped.push(SkippedSlot {
                    slot_id,
                    reason: format!(
                        "context {} < required {}",
                        self.slots[idx].max_context_tokens, req.required_context_tokens
                    ),
                });
                continue;
            }

            if !req
                .required_capabilities
                .iter()
                .all(|cap| self.slots[idx].capabilities.contains(cap))
            {
                skipped.push(SkippedSlot {
                    slot_id,
                    reason: "missing required capability".to_string(),
                });
                continue;
            }

            // Credit depletion is terminal for the slot; insufficient *available*
            // credit only skips this request so cheaper requests still route here.
            if self.slots[idx].remaining_credit_micros == 0 {
                if !matches!(
                    self.circuits.get(&slot_id),
                    Some(CircuitState::Open {
                        reason: TripReason::CreditDepleted,
                        ..
                    })
                ) {
                    self.next_slot_gen(&slot_id);
                    self.retire_orphaned_probe_reservations(&slot_id, None);
                }
                self.circuits.insert(
                    slot_id.clone(),
                    CircuitState::Open {
                        opened_at_ms: now_wall_ms,
                        opened_mono_ms: now_mono_ms,
                        cooldown_ms: self.config.credit_cooldown_ms,
                        reason: TripReason::CreditDepleted,
                    },
                );
                skipped.push(SkippedSlot {
                    slot_id,
                    reason: "credit depleted (0 micros remaining)".to_string(),
                });
                continue;
            }

            let mut state = self
                .circuits
                .get(&slot_id)
                .cloned()
                .unwrap_or_else(CircuitState::closed);

            // R1-07: Expire a stale half-open probe lease and reclaim the credit
            // it reserved in ONE atomic transition *before* the availability check.
            // Reclaimed reservations remain as unsettled tombstones (P1-09) so late
            // settlement deducts actual spend without touching newer circuit state.
            if let CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_id,
                probe_deadline_ms,
            } = state
            {
                if now_mono_ms >= probe_deadline_ms {
                    self.next_slot_gen(&slot_id);
                    let reclaimed = self.release_probe_reservations(&slot_id, probe_id);
                    state = CircuitState::HalfOpen {
                        probe_in_flight: false,
                        probe_id: 0,
                        probe_deadline_ms: 0,
                    };
                    self.circuits.insert(slot_id.clone(), state.clone());
                    skipped.push(SkippedSlot {
                        slot_id: slot_id.clone(),
                        reason: format!(
                            "expired half-open probe lease #{probe_id} (reclaimed {reclaimed} reserved micros)"
                        ),
                    });
                }
            }

            let reserved = self.reserved_credit_micros(&slot_id);
            let available = self.slots[idx]
                .remaining_credit_micros
                .saturating_sub(reserved);
            if available < req.estimated_cost_micros {
                skipped.push(SkippedSlot {
                    slot_id,
                    reason: format!(
                        "insufficient unreserved credit ({available} < {} micros); slot stays eligible for cheaper requests",
                        req.estimated_cost_micros
                    ),
                });
                continue;
            }

            let slot_model = self.slots[idx].model.clone();
            match state {
                CircuitState::Closed { .. } => {
                    chosen = Some((slot_id, slot_model, None));
                    break;
                }
                CircuitState::Open {
                    opened_at_ms: _,
                    opened_mono_ms,
                    cooldown_ms,
                    reason,
                } => {
                    let elapsed = now_mono_ms.saturating_sub(opened_mono_ms);
                    if elapsed >= cooldown_ms && reason != TripReason::CreditDepleted {
                        self.next_slot_gen(&slot_id);
                        self.retire_orphaned_probe_reservations(&slot_id, None);
                        let probe_id = self.next_probe_id;
                        self.next_probe_id = self.next_probe_id.saturating_add(1);
                        let deadline = now_mono_ms.saturating_add(self.config.probe_lease_ms);
                        self.circuits.insert(
                            slot_id.clone(),
                            CircuitState::HalfOpen {
                                probe_in_flight: true,
                                probe_id,
                                probe_deadline_ms: deadline,
                            },
                        );
                        chosen = Some((slot_id, slot_model, Some(probe_id)));
                        break;
                    }
                    skipped.push(SkippedSlot {
                        slot_id,
                        reason: format!("circuit open ({reason:?})"),
                    });
                }
                CircuitState::HalfOpen {
                    probe_in_flight,
                    probe_id,
                    ..
                } => {
                    if !probe_in_flight {
                        self.next_slot_gen(&slot_id);
                        self.retire_orphaned_probe_reservations(&slot_id, None);
                        let new_probe_id = self.next_probe_id;
                        self.next_probe_id = self.next_probe_id.saturating_add(1);
                        let deadline = now_mono_ms.saturating_add(self.config.probe_lease_ms);
                        self.circuits.insert(
                            slot_id.clone(),
                            CircuitState::HalfOpen {
                                probe_in_flight: true,
                                probe_id: new_probe_id,
                                probe_deadline_ms: deadline,
                            },
                        );
                        chosen = Some((slot_id, slot_model, Some(new_probe_id)));
                        break;
                    }
                    skipped.push(SkippedSlot {
                        slot_id,
                        reason: format!("half-open probe #{probe_id} already in flight"),
                    });
                }
            }
        }

        let (selected_slot_id, selected_model, probe_id) = match chosen {
            Some((id, model, probe)) => (Some(id), Some(model), probe),
            None => (None, None, None),
        };

        let reservation_id = selected_slot_id.as_ref().map(|slot_id| {
            let gen = self.slot_gen(slot_id);
            let reservation_id = self.next_reservation_id;
            self.next_reservation_id = self.next_reservation_id.saturating_add(1);
            self.reservations.insert(
                reservation_id,
                Reservation {
                    slot_id: slot_id.clone(),
                    reserved_micros: req.estimated_cost_micros,
                    circuit_gen: gen,
                    probe_id,
                },
            );
            reservation_id
        });

        let receipt_sha256 = compute_receipt_hash(
            &req.request_id,
            selected_slot_id.as_deref(),
            selected_model.as_deref(),
            reservation_id,
            probe_id,
            &skipped,
            now_wall_ms,
        );

        RoutingReceipt {
            request_id: req.request_id.clone(),
            selected_slot_id,
            selected_model,
            reservation_id,
            probe_id,
            skipped,
            decided_at_ms: now_wall_ms,
            receipt_sha256,
        }
    }

    fn slot_index(&self, slot_id: &str) -> Result<usize> {
        self.slots
            .iter()
            .position(|s| s.id == slot_id)
            .ok_or_else(|| {
                HarnessError::InvalidInput(format!("unknown provider slot id `{slot_id}`"))
            })
    }

    /// Releases every reservation bound to `probe_id` on `slot_id` into unsettled
    /// tombstones and refreshes the slot's derived reservation counter.
    fn release_probe_reservations(&mut self, slot_id: &str, probe_id: u64) -> u64 {
        let ids: Vec<u64> = self
            .reservations
            .iter()
            .filter(|(_, res)| res.slot_id == slot_id && res.probe_id == Some(probe_id))
            .map(|(id, _)| *id)
            .collect();
        let mut released = 0u64;
        for id in ids {
            if let Some(res) = self.reservations.remove(&id) {
                released = released.saturating_add(res.reserved_micros);
                self.record_retired(
                    id,
                    RetiredReservation {
                        slot_id: res.slot_id,
                        circuit_gen: res.circuit_gen,
                        probe_id: res.probe_id,
                        settled: false,
                    },
                );
            }
        }
        self.refresh_derived_reserved(slot_id);
        released
    }

    fn release_oldest_reservation_for_gen(&mut self, slot_id: &str, expected_gen: u64) -> u64 {
        let oldest = self
            .reservations
            .iter()
            .find(|(_, res)| {
                res.slot_id == slot_id && res.probe_id.is_none() && res.circuit_gen == expected_gen
            })
            .map(|(id, _)| *id);
        let released = match oldest.and_then(|id| self.reservations.remove(&id)) {
            Some(res) => {
                let amt = res.reserved_micros;
                self.record_retired(
                    oldest.unwrap_or(0),
                    RetiredReservation {
                        slot_id: res.slot_id,
                        circuit_gen: res.circuit_gen,
                        probe_id: res.probe_id,
                        settled: false,
                    },
                );
                amt
            }
            None => 0,
        };
        self.refresh_derived_reserved(slot_id);
        released
    }

    fn settle_reservation_detailed(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        actual_cost_micros: u64,
    ) -> Result<(u64, u64, Option<u64>, bool)> {
        self.slot_index(slot_id)?;
        if let Some(res) = self.reservations.remove(&reservation_id) {
            if res.slot_id != slot_id {
                self.reservations.insert(reservation_id, res);
                return Err(HarnessError::InvalidInput(format!(
                    "reservation `{reservation_id}` does not belong to slot `{slot_id}`"
                )));
            }
            let released = res.reserved_micros;
            let gen = res.circuit_gen;
            let probe = res.probe_id;
            self.record_retired(
                reservation_id,
                RetiredReservation {
                    slot_id: res.slot_id,
                    circuit_gen: gen,
                    probe_id: probe,
                    settled: true,
                },
            );
            if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
                slot.remaining_credit_micros = slot
                    .remaining_credit_micros
                    .saturating_sub(actual_cost_micros);
            }
            self.refresh_derived_reserved(slot_id);
            return Ok((released, gen, probe, true));
        }

        if let Some(ret) = self.retired_reservations.get_mut(&reservation_id) {
            if ret.slot_id != slot_id {
                return Err(HarnessError::InvalidInput(format!(
                    "reservation `{reservation_id}` does not belong to slot `{slot_id}`"
                )));
            }
            if ret.settled {
                return Err(HarnessError::InvalidInput(format!(
                    "reservation `{reservation_id}` for slot `{slot_id}` was already settled"
                )));
            }
            ret.settled = true;
            let gen = ret.circuit_gen;
            let probe = ret.probe_id;
            if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
                slot.remaining_credit_micros = slot
                    .remaining_credit_micros
                    .saturating_sub(actual_cost_micros);
            }
            self.refresh_derived_reserved(slot_id);
            return Ok((0, gen, probe, false));
        }

        Err(HarnessError::InvalidInput(format!(
            "unknown reservation `{reservation_id}` for slot `{slot_id}`"
        )))
    }

    /// Settles a previously issued reservation, releasing reserved credit (if active)
    /// and deducting actual observed cost once.
    pub fn settle(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        actual_cost_micros: u64,
    ) -> Result<u64> {
        let (released, _, _, _) =
            self.settle_reservation_detailed(slot_id, reservation_id, actual_cost_micros)?;
        Ok(released)
    }

    fn refresh_derived_reserved(&mut self, slot_id: &str) {
        let reserved = self.reserved_credit_micros(slot_id);
        if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
            slot.reserved_credit_micros = reserved;
        }
    }

    /// Records the outcome of a reserved request, settling credit and updating the
    /// circuit breaker. Unknown slots or reservations return `Err`.
    ///
    /// `now_ms` is a wall-clock timestamp; cooldown arithmetic uses the router's
    /// local monotonic anchor. Prefer [`Self::report_result_at`] when both clocks
    /// are available.
    pub fn report_result(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        outcome: ProviderFailure,
        actual_cost_micros: u64,
        now_ms: u64,
    ) -> Result<()> {
        self.slot_index(slot_id)?;
        let inferred = self.ensure_mono_anchor(slot_id);
        self.report_result_impl(
            slot_id,
            reservation_id,
            outcome,
            actual_cost_micros,
            now_ms,
            inferred,
            false,
        )
    }

    /// Records the outcome of a reserved request with explicit wall-clock and
    /// monotonic timestamps. Only this caller's reservation is released, so
    /// concurrent in-flight reservations on the same slot stay intact.
    pub fn report_result_at(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        outcome: ProviderFailure,
        actual_cost_micros: u64,
        now_wall_ms: u64,
        now_mono_ms: u64,
    ) -> Result<()> {
        self.slot_index(slot_id)?;
        self.report_result_impl(
            slot_id,
            reservation_id,
            outcome,
            actual_cost_micros,
            now_wall_ms,
            now_mono_ms,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn report_result_impl(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        outcome: ProviderFailure,
        actual_cost_micros: u64,
        now_wall_ms: u64,
        now_mono_ms: u64,
        update_anchor: bool,
    ) -> Result<()> {
        if update_anchor {
            self.record_mono_anchor(slot_id, now_mono_ms);
        }
        // R4-02 / R1-07: expire any timed-out HalfOpen probe BEFORE settling or flipping circuit.
        self.expire_stale_probe_at(slot_id, now_mono_ms);
        let (_released, res_gen, res_probe, was_active) =
            self.settle_reservation_detailed(slot_id, reservation_id, actual_cost_micros)?;
        let cur_gen = self.slot_gen(slot_id);
        let matches_active_probe = match self.active_probe_id(slot_id) {
            Some(active_id) => res_probe == Some(active_id),
            None => res_probe.is_none(),
        };
        if was_active && res_gen == cur_gen && matches_active_probe {
            self.record_failure_inner(slot_id, outcome, now_wall_ms, now_mono_ms);
        }
        Ok(())
    }

    /// Returns the identifier of the probe currently leased on `slot_id`.
    fn active_probe_id(&self, slot_id: &str) -> Option<u64> {
        match self.circuits.get(slot_id) {
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_id,
                ..
            }) => Some(*probe_id),
            _ => None,
        }
    }

    /// Expires any half-open probe lease whose monotonic deadline has elapsed before
    /// settling or closing, preventing a timed-out probe from closing on late arrival (`P2-07`, `R1-07`).
    fn expire_stale_probe_at(&mut self, slot_id: &str, now_mono_ms: u64) {
        if let Some(CircuitState::HalfOpen {
            probe_in_flight: true,
            probe_id,
            probe_deadline_ms,
        }) = self.circuits.get(slot_id).cloned()
        {
            if now_mono_ms >= probe_deadline_ms {
                self.next_slot_gen(slot_id);
                let _ = self.release_probe_reservations(slot_id, probe_id);
                self.circuits.insert(
                    slot_id.to_string(),
                    CircuitState::HalfOpen {
                        probe_in_flight: false,
                        probe_id: 0,
                        probe_deadline_ms: 0,
                    },
                );
            }
        }
    }

    /// Records a successful call against `slot_id`, settling the oldest
    /// current-generation *non-probe* reservation and deducting actual cost.
    ///
    /// Legacy callers without `reservation_id` never consume an in-flight probe
    /// reservation or close a `HalfOpen` / `Open` circuit (`F-04`). Prefer
    /// [`Self::record_success_for`] or [`Self::record_success_for_at`] when probe
    /// or reservation identity is known.
    pub fn record_success(&mut self, slot_id: &str, actual_cost_micros: u64) -> Result<()> {
        self.slot_index(slot_id)?;
        let cur_gen = self.slot_gen(slot_id);

        let oldest_non_probe = self
            .reservations
            .iter()
            .filter(|(_, res)| {
                res.slot_id == slot_id && res.probe_id.is_none() && res.circuit_gen == cur_gen
            })
            .map(|(id, _)| *id)
            .min();

        if let Some(id) = oldest_non_probe {
            if let Some(res) = self.reservations.remove(&id) {
                self.record_retired(
                    id,
                    RetiredReservation {
                        slot_id: res.slot_id,
                        circuit_gen: res.circuit_gen,
                        probe_id: res.probe_id,
                        settled: true,
                    },
                );
            }
            self.refresh_derived_reserved(slot_id);
        }

        if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
            slot.remaining_credit_micros = slot
                .remaining_credit_micros
                .saturating_sub(actual_cost_micros);
        }

        // Only close a Closed circuit with transient failures when NO probe is active.
        if self.active_probe_id(slot_id).is_none()
            && matches!(
                self.circuits.get(slot_id),
                Some(CircuitState::Closed { .. })
            )
        {
            if !matches!(
                self.circuits.get(slot_id),
                Some(CircuitState::Closed {
                    consecutive_failures: 0
                })
            ) {
                self.next_slot_gen(slot_id);
            }
            self.retire_orphaned_probe_reservations(slot_id, None);
            self.circuits
                .insert(slot_id.to_string(), CircuitState::closed());
        }
        Ok(())
    }

    /// Monotonic-deadline-aware variant of [`Self::record_success_for`] (`P2-07`, `R1-07`, `R4-02`).
    pub fn record_success_for_at(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        actual_cost_micros: u64,
        probe_id: Option<u64>,
        now_mono_ms: u64,
    ) -> Result<()> {
        self.slot_index(slot_id)?;
        self.record_mono_anchor(slot_id, now_mono_ms);
        self.expire_stale_probe_at(slot_id, now_mono_ms);
        self.record_success_for_checked(slot_id, reservation_id, actual_cost_micros, probe_id)
    }

    /// Records a successful call that settles `reservation_id` (including reclaimed
    /// probe tombstones for single-charge `actual_cost_micros` settlement).
    ///
    /// Expires any half-open probe whose deadline has already elapsed under the slot's
    /// monotonic anchor + elapsed real time before validating generation/probe ownership (`R4-02`).
    pub fn record_success_for(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        actual_cost_micros: u64,
        probe_id: Option<u64>,
    ) -> Result<()> {
        self.slot_index(slot_id)?;
        let mono_now = self.ensure_mono_anchor(slot_id);
        self.expire_stale_probe_at(slot_id, mono_now);
        self.record_success_for_checked(slot_id, reservation_id, actual_cost_micros, probe_id)
    }

    fn record_success_for_checked(
        &mut self,
        slot_id: &str,
        reservation_id: u64,
        actual_cost_micros: u64,
        probe_id: Option<u64>,
    ) -> Result<()> {
        let (_released, res_gen, res_probe, was_active) =
            self.settle_reservation_detailed(slot_id, reservation_id, actual_cost_micros)?;
        if !was_active {
            // Expired/reclaimed reservation: cost settled above; never close current circuit.
            return Ok(());
        }
        let cur_gen = self.slot_gen(slot_id);
        let cur_state = self.circuits.get(slot_id).cloned();
        let may_close = match (probe_id, res_probe) {
            (Some(pid), Some(bound_pid)) => {
                pid == bound_pid && res_gen == cur_gen && self.active_probe_id(slot_id) == Some(pid)
            }
            (None, Some(bound_pid)) => {
                res_gen == cur_gen && self.active_probe_id(slot_id) == Some(bound_pid)
            }
            (Some(_), None) => false,
            (None, None) => {
                res_gen == cur_gen && matches!(cur_state, Some(CircuitState::Closed { .. }))
            }
        };
        if may_close {
            if !matches!(
                cur_state,
                Some(CircuitState::Closed {
                    consecutive_failures: 0
                })
            ) {
                self.next_slot_gen(slot_id);
            }
            self.retire_orphaned_probe_reservations(slot_id, None);
            self.circuits
                .insert(slot_id.to_string(), CircuitState::closed());
        }
        Ok(())
    }

    /// Records a failure against `slot_id`, tripping the circuit immediately on
    /// credit/quota exhaustion or after `failure_threshold` consecutive transient errors.
    ///
    /// `now_ms` is a wall-clock timestamp; cooldown arithmetic uses the router's
    /// local monotonic anchor. Prefer [`Self::record_failure_at`] when both clocks
    /// are available.
    pub fn record_failure(
        &mut self,
        slot_id: &str,
        failure: ProviderFailure,
        now_ms: u64,
    ) -> Result<()> {
        self.slot_index(slot_id)?;
        let inferred = self.ensure_mono_anchor(slot_id);
        self.record_failure_impl(slot_id, failure, now_ms, inferred, false)
    }

    /// Records a failure against `slot_id` with explicit wall-clock and monotonic timestamps.
    /// Expires any stale probe first, releases only the oldest current-generation non-probe
    /// reservation, and refuses to trip or hijack a `HalfOpen` circuit without probe ownership (`R4-02`).
    pub fn record_failure_at(
        &mut self,
        slot_id: &str,
        failure: ProviderFailure,
        now_wall_ms: u64,
        now_mono_ms: u64,
    ) -> Result<()> {
        self.slot_index(slot_id)?;
        self.record_failure_impl(slot_id, failure, now_wall_ms, now_mono_ms, true)
    }

    fn record_failure_impl(
        &mut self,
        slot_id: &str,
        failure: ProviderFailure,
        now_wall_ms: u64,
        now_mono_ms: u64,
        update_anchor: bool,
    ) -> Result<()> {
        if update_anchor {
            self.record_mono_anchor(slot_id, now_mono_ms);
        }
        self.expire_stale_probe_at(slot_id, now_mono_ms);
        let cur_gen = self.slot_gen(slot_id);
        self.release_oldest_reservation_for_gen(slot_id, cur_gen);
        if matches!(
            self.circuits.get(slot_id),
            Some(CircuitState::HalfOpen { .. })
        ) {
            return Ok(());
        }
        self.record_failure_inner(slot_id, failure, now_wall_ms, now_mono_ms);
        Ok(())
    }

    fn record_failure_inner(
        &mut self,
        slot_id: &str,
        failure: ProviderFailure,
        now_wall_ms: u64,
        now_mono_ms: u64,
    ) {
        // R1-08: wall-clock (`opened_at_ms`) and monotonic (`opened_mono_ms`) are
        // never conflated: only the explicit monotonic argument feeds cooldown math.
        let open = |cooldown_ms: u64, reason: TripReason| CircuitState::Open {
            opened_at_ms: now_wall_ms,
            opened_mono_ms: now_mono_ms,
            cooldown_ms,
            reason,
        };

        match failure {
            ProviderFailure::CreditDepleted => {
                if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
                    slot.remaining_credit_micros = 0;
                }
                self.next_slot_gen(slot_id);
                self.retire_orphaned_probe_reservations(slot_id, None);
                self.circuits.insert(
                    slot_id.to_string(),
                    open(self.config.credit_cooldown_ms, TripReason::CreditDepleted),
                );
            }
            ProviderFailure::RateLimited => {
                self.next_slot_gen(slot_id);
                self.retire_orphaned_probe_reservations(slot_id, None);
                self.circuits.insert(
                    slot_id.to_string(),
                    open(self.config.cooldown_ms, TripReason::QuotaExhausted),
                );
            }
            ProviderFailure::TransientError => {
                let current = self.circuits.get(slot_id).cloned();
                match current {
                    Some(CircuitState::Closed {
                        consecutive_failures,
                    }) => {
                        let next = consecutive_failures.saturating_add(1);
                        if next >= self.config.failure_threshold {
                            self.next_slot_gen(slot_id);
                            self.retire_orphaned_probe_reservations(slot_id, None);
                            self.circuits.insert(
                                slot_id.to_string(),
                                open(self.config.cooldown_ms, TripReason::ConsecutiveErrors),
                            );
                        } else {
                            self.circuits.insert(
                                slot_id.to_string(),
                                CircuitState::Closed {
                                    consecutive_failures: next,
                                },
                            );
                        }
                    }
                    _ => {
                        // HalfOpen (probe failed) and any unexpected state trip open.
                        self.next_slot_gen(slot_id);
                        self.retire_orphaned_probe_reservations(slot_id, None);
                        self.circuits.insert(
                            slot_id.to_string(),
                            open(self.config.cooldown_ms, TripReason::ConsecutiveErrors),
                        );
                    }
                }
            }
        }
    }

    /// Explicitly releases an in-flight half-open probe lease.
    ///
    /// Returns `true` when the lease matched and was released, `false` when the
    /// slot had no matching in-flight probe. Returns `Err` for unknown slots.
    pub fn cancel_probe(&mut self, slot_id: &str, probe_id: u64) -> Result<bool> {
        self.slot_index(slot_id)?;
        match self.circuits.get(slot_id).cloned() {
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_id: active_probe,
                ..
            }) if active_probe == probe_id => {
                self.next_slot_gen(slot_id);
                self.circuits.insert(
                    slot_id.to_string(),
                    CircuitState::HalfOpen {
                        probe_in_flight: false,
                        probe_id: 0,
                        probe_deadline_ms: 0,
                    },
                );
                self.release_probe_reservations(slot_id, probe_id);
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Replenishes credits for `slot_id` and resets a credit-depleted breaker.
    pub fn top_up_credit(&mut self, slot_id: &str, added_micros: u64) -> Result<()> {
        self.slot_index(slot_id)?;
        if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
            slot.remaining_credit_micros =
                slot.remaining_credit_micros.saturating_add(added_micros);
        }
        if matches!(
            self.circuits.get(slot_id),
            Some(CircuitState::Open {
                reason: TripReason::CreditDepleted,
                ..
            })
        ) {
            self.next_slot_gen(slot_id);
            self.retire_orphaned_probe_reservations(slot_id, None);
            self.circuits
                .insert(slot_id.to_string(), CircuitState::closed());
        }
        Ok(())
    }
}

fn append_length_prefixed(canonical: &mut String, label: &str, value: &str) {
    canonical.push_str(&label.len().to_string());
    canonical.push(':');
    canonical.push_str(label);
    canonical.push(':');
    canonical.push_str(&value.len().to_string());
    canonical.push(':');
    canonical.push_str(value);
    canonical.push(';');
}

#[allow(clippy::too_many_arguments)]
fn compute_receipt_hash(
    request_id: &str,
    selected_slot_id: Option<&str>,
    selected_model: Option<&str>,
    reservation_id: Option<u64>,
    probe_id: Option<u64>,
    skipped: &[SkippedSlot],
    decided_at_ms: u64,
) -> String {
    // Length-prefixed canonical encoding removes delimiter ambiguity (previously
    // a literal "NONE" sentinel collided with real slot identifiers).
    let mut canonical = String::new();
    append_length_prefixed(&mut canonical, "v", "2");
    append_length_prefixed(&mut canonical, "request_id", request_id);
    match selected_slot_id {
        Some(value) => {
            append_length_prefixed(&mut canonical, "selected_present", "1");
            append_length_prefixed(&mut canonical, "selected_slot_id", value);
        }
        None => {
            append_length_prefixed(&mut canonical, "selected_present", "0");
        }
    }
    match selected_model {
        Some(value) => {
            append_length_prefixed(&mut canonical, "model_present", "1");
            append_length_prefixed(&mut canonical, "selected_model", value);
        }
        None => {
            append_length_prefixed(&mut canonical, "model_present", "0");
        }
    }
    match reservation_id {
        Some(value) => {
            append_length_prefixed(&mut canonical, "reservation_present", "1");
            append_length_prefixed(&mut canonical, "reservation_id", &value.to_string());
        }
        None => {
            append_length_prefixed(&mut canonical, "reservation_present", "0");
        }
    }
    match probe_id {
        Some(value) => {
            append_length_prefixed(&mut canonical, "probe_present", "1");
            append_length_prefixed(&mut canonical, "probe_id", &value.to_string());
        }
        None => {
            append_length_prefixed(&mut canonical, "probe_present", "0");
        }
    }
    append_length_prefixed(&mut canonical, "skipped_count", &skipped.len().to_string());
    for skip in skipped {
        append_length_prefixed(&mut canonical, "skip_slot", &skip.slot_id);
        append_length_prefixed(&mut canonical, "skip_reason", &skip.reason);
    }
    append_length_prefixed(&mut canonical, "decided_at_ms", &decided_at_ms.to_string());
    sha256_hex(canonical.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(cost: u64, id: &str) -> RouteRequest {
        RouteRequest {
            request_id: id.to_string(),
            required_context_tokens: 64_000,
            estimated_cost_micros: cost,
            required_capabilities: BTreeSet::from([Capability::Coding, Capability::Reasoning]),
        }
    }

    #[test]
    fn fails_over_on_credit_depletion_and_recovers_after_cooldown() {
        let mut router = FallbackRouter::default_demo_roster();
        let request = req(50_000, "req-1");

        let first = router.select(&request, 1_000);
        assert_eq!(first.selected_slot_id.as_deref(), Some("claude-opus"));
        assert!(first.verify_integrity());
        router
            .settle("claude-opus", first.reservation_id.unwrap_or(0), 45_000)
            .unwrap_or_default();

        // Deplete primary credit -> instant failover to codex-primary.
        router
            .record_failure_at("claude-opus", ProviderFailure::CreditDepleted, 1_100, 1_100)
            .unwrap_or_default();
        let second = router.select_at(&request, 1_200, 1_200);
        assert_eq!(second.selected_slot_id.as_deref(), Some("codex-primary"));
        assert_eq!(second.skipped.len(), 1);
        assert!(second.verify_integrity());

        // Rate-limit codex-primary -> failover to deepseek-worker.
        router
            .record_failure_at("codex-primary", ProviderFailure::RateLimited, 1_300, 1_300)
            .unwrap_or_default();
        let third = router.select_at(&request, 1_400, 1_400);
        assert_eq!(third.selected_slot_id.as_deref(), Some("deepseek-worker"));

        // After 30s cooldown, codex-primary enters HalfOpen and accepts a recovery probe.
        let probe = router.select_at(&request, 32_000, 32_000);
        assert_eq!(probe.selected_slot_id.as_deref(), Some("codex-primary"));
        assert!(matches!(
            router.circuit_state("codex-primary"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                ..
            })
        ));

        assert!(probe.reservation_id.is_some());
        if let Some(probe_res_id) = probe.reservation_id {
            router
                .record_success_for("codex-primary", probe_res_id, 40_000, probe.probe_id)
                .unwrap_or_default();
        }
        assert_eq!(
            router.circuit_state("codex-primary"),
            Some(&CircuitState::Closed {
                consecutive_failures: 0
            })
        );
    }

    #[test]
    fn rejects_duplicate_slot_ids() {
        let slot = ProviderSlot {
            id: "dup".to_string(),
            model: "m".to_string(),
            priority: 1,
            max_context_tokens: 10,
            cost_per_1k_micros: 1,
            remaining_credit_micros: 10,
            reserved_credit_micros: 0,
            capabilities: BTreeSet::new(),
            enabled: true,
        };
        let err = FallbackRouter::new(vec![slot.clone(), slot], RouterConfig::default());
        assert!(matches!(err, Err(HarnessError::InvalidInput(_))));
    }

    #[test]
    fn unknown_slot_and_reservation_operations_return_err() {
        let mut router = FallbackRouter::default_demo_roster();
        assert!(router.record_success("nope", 1).is_err());
        assert!(router
            .record_failure("nope", ProviderFailure::RateLimited, 1)
            .is_err());
        assert!(router.settle("nope", 1, 1).is_err());
        assert!(router.settle("claude-opus", 999_999, 1).is_err());
        assert!(router.top_up_credit("nope", 1).is_err());
        assert!(router.cancel_probe("nope", 1).is_err());
        assert!(router
            .report_result("nope", 1, ProviderFailure::RateLimited, 1, 1)
            .is_err());
    }

    #[test]
    fn reserves_credit_without_starving_cheaper_requests() -> Result<()> {
        // Replace the demo roster with a single slot holding 100 micros.
        let slot = ProviderSlot {
            id: "only".to_string(),
            model: "m".to_string(),
            priority: 1,
            max_context_tokens: 10_000,
            cost_per_1k_micros: 1,
            remaining_credit_micros: 100,
            reserved_credit_micros: 0,
            capabilities: BTreeSet::from([Capability::Coding]),
            enabled: true,
        };
        let mut router = FallbackRouter::new(vec![slot], RouterConfig::default())?;

        let expensive = RouteRequest {
            request_id: "expensive".to_string(),
            required_context_tokens: 100,
            estimated_cost_micros: 80,
            required_capabilities: BTreeSet::from([Capability::Coding]),
        };
        let first = router.select(&expensive, 100);
        assert_eq!(first.selected_slot_id.as_deref(), Some("only"));
        assert_eq!(router.available_credit_micros("only"), Some(20));

        // Second expensive request cannot fit; slot must remain Closed (not tripped).
        let second = router.select(&expensive, 100);
        assert!(second.selected_slot_id.is_none());
        assert_eq!(
            router.circuit_state("only"),
            Some(&CircuitState::Closed {
                consecutive_failures: 0
            })
        );

        // Cheaper request still routes.
        let cheap = RouteRequest {
            request_id: "cheap".to_string(),
            required_context_tokens: 100,
            estimated_cost_micros: 20,
            required_capabilities: BTreeSet::from([Capability::Coding]),
        };
        let third = router.select(&cheap, 100);
        assert_eq!(third.selected_slot_id.as_deref(), Some("only"));
        assert_eq!(router.available_credit_micros("only"), Some(0));
        Ok(())
    }

    #[test]
    fn half_open_probe_lease_expiry_reclaims_reserved_credit() -> Result<()> {
        // 100 micros total, each probe reserves 60: an orphaned probe reservation
        // would leave only 40 available, permanently deadlocking the 60-micro cost.
        let slot = ProviderSlot {
            id: "lease".to_string(),
            model: "m".to_string(),
            priority: 1,
            max_context_tokens: 10_000,
            cost_per_1k_micros: 1,
            remaining_credit_micros: 100,
            reserved_credit_micros: 0,
            capabilities: BTreeSet::new(),
            enabled: true,
        };
        let config = RouterConfig {
            failure_threshold: 1,
            cooldown_ms: 100,
            credit_cooldown_ms: 100,
            probe_lease_ms: 50,
        };
        let mut router = FallbackRouter::new(vec![slot], config)?;
        let request = RouteRequest {
            request_id: "r".to_string(),
            required_context_tokens: 1,
            estimated_cost_micros: 60,
            required_capabilities: BTreeSet::new(),
        };

        router.record_failure_at("lease", ProviderFailure::TransientError, 0, 0)?;
        let probe = router.select_at(&request, 100, 100);
        assert_eq!(probe.selected_slot_id.as_deref(), Some("lease"));
        let probe_id = probe.probe_id.unwrap_or(0);
        assert!(probe_id > 0);
        assert_eq!(router.available_credit_micros("lease"), Some(40));

        // While the probe is live, another request cannot fit.
        let blocked = router.select_at(&request, 110, 110);
        assert!(blocked.selected_slot_id.is_none());

        // Lease expires at 100 + 50 = 150. Expiry must reclaim the reserved 60 in
        // the same transition so the slot is immediately probe-eligible again.
        let after = router.select_at(&request, 160, 160);
        assert_eq!(after.selected_slot_id.as_deref(), Some("lease"));
        assert!(after.probe_id.unwrap_or(0) > probe_id);
        // New probe re-reserved 60, so availability reflects only the fresh probe.
        assert_eq!(router.available_credit_micros("lease"), Some(40));
        assert_eq!(router.reserved_credit_micros("lease"), 60);
        assert!(after
            .skipped
            .iter()
            .any(|s| s.reason.contains("reclaimed 60 reserved micros")));

        // Explicit cancellation releases the new probe's reservation too.
        let new_probe = after.probe_id.unwrap_or(0);
        assert!(router.cancel_probe("lease", new_probe)?);
        assert!(matches!(
            router.circuit_state("lease"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: false,
                ..
            })
        ));
        assert_eq!(router.reserved_credit_micros("lease"), 0);
        Ok(())
    }

    #[test]
    fn stale_probe_result_cannot_clobber_a_newer_active_probe() -> Result<()> {
        let slot = ProviderSlot {
            id: "p".to_string(),
            model: "m".to_string(),
            priority: 1,
            max_context_tokens: 10_000,
            cost_per_1k_micros: 1,
            remaining_credit_micros: 1_000,
            reserved_credit_micros: 0,
            capabilities: BTreeSet::new(),
            enabled: true,
        };
        let config = RouterConfig {
            failure_threshold: 1,
            cooldown_ms: 100,
            credit_cooldown_ms: 100,
            probe_lease_ms: 50,
        };
        let mut router = FallbackRouter::new(vec![slot], config)?;
        let request = RouteRequest {
            request_id: "r".to_string(),
            required_context_tokens: 1,
            estimated_cost_micros: 10,
            required_capabilities: BTreeSet::new(),
        };

        router.record_failure_at("p", ProviderFailure::TransientError, 0, 0)?;
        let old_probe = router.select_at(&request, 100, 100);
        let old_probe_id = old_probe
            .probe_id
            .ok_or_else(|| HarnessError::InvalidInput("missing old probe_id".to_string()))?;
        let old_reservation = old_probe
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing old reservation_id".to_string()))?;

        // Lease expires; a fresh probe is leased while the old one is still out.
        let new_probe = router.select_at(&request, 160, 160);
        let new_probe_id = new_probe
            .probe_id
            .ok_or_else(|| HarnessError::InvalidInput("missing new probe_id".to_string()))?;
        let new_probe_res = new_probe.reservation_id.ok_or_else(|| {
            HarnessError::InvalidInput("missing new probe reservation".to_string())
        })?;
        assert!(new_probe_id > old_probe_id);

        // The stale probe's late success must settle its actual cost (5) once
        // without closing the circuit or disturbing the newer probe's reservation.
        router.record_success_for("p", old_reservation, 5, Some(old_probe_id))?;
        assert_eq!(router.available_credit_micros("p"), Some(985));
        assert!(router
            .record_success_for("p", old_reservation, 5, Some(old_probe_id))
            .is_err());
        assert!(matches!(
            router.circuit_state("p"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_id,
                ..
            }) if *probe_id == new_probe_id
        ));
        // The newer probe's own reservation is untouched by the stale result.
        assert_eq!(router.reserved_credit_micros("p"), 10);

        // F-04 regression: legacy ownerless `record_success` must NEVER hijack B's
        // probe reservation or close `HalfOpen`.
        router.record_success("p", 0)?;
        assert_eq!(router.reserved_credit_micros("p"), 10);
        assert!(matches!(
            router.circuit_state("p"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_id,
                ..
            }) if *probe_id == new_probe_id
        ));

        // Explicit probe success closes the circuit cleanly before deadline.
        router.record_success_for_at("p", new_probe_res, 5, Some(new_probe_id), 170)?;
        assert_eq!(router.available_credit_micros("p"), Some(990));
        assert_eq!(
            router.circuit_state("p"),
            Some(&CircuitState::Closed {
                consecutive_failures: 0
            })
        );
        // F-04 / P2-07: expired probe reporting late CreditDepleted must never re-trip
        // or consume a brand-new probe on the slot.
        router.record_failure_at("p", ProviderFailure::RateLimited, 1_000, 1_000)?;
        let late_open_probe = router.select_at(&request, 40_000, 40_000);
        let late_res = late_open_probe
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing probe res".to_string()))?;
        let after_exp_probe = router.select_at(&request, 60_000, 60_000);
        let exp_pid = after_exp_probe
            .probe_id
            .ok_or_else(|| HarnessError::InvalidInput("missing fresh probe id".to_string()))?;
        router.report_result_at(
            "p",
            late_res,
            ProviderFailure::CreditDepleted,
            1,
            60_000,
            60_000,
        )?;
        assert!(matches!(
            router.circuit_state("p"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_id,
                ..
            }) if *probe_id == exp_pid
        ));
        assert!(router.available_credit_micros("p").is_some_and(|c| c > 0));
        Ok(())
    }

    #[test]
    fn settling_one_reservation_preserves_concurrent_slots() -> Result<()> {
        let slot = ProviderSlot {
            id: "c".to_string(),
            model: "m".to_string(),
            priority: 1,
            max_context_tokens: 10_000,
            cost_per_1k_micros: 1,
            remaining_credit_micros: 100,
            reserved_credit_micros: 0,
            capabilities: BTreeSet::new(),
            enabled: true,
        };
        let mut router = FallbackRouter::new(vec![slot], RouterConfig::default())?;
        let request = |id: &str| RouteRequest {
            request_id: id.to_string(),
            required_context_tokens: 1,
            estimated_cost_micros: 30,
            required_capabilities: BTreeSet::new(),
        };

        let first = router.select_at(&request("a"), 100, 100);
        let second = router.select_at(&request("b"), 100, 100);
        assert_eq!(first.selected_slot_id.as_deref(), Some("c"));
        assert_eq!(second.selected_slot_id.as_deref(), Some("c"));
        assert_eq!(router.reserved_credit_micros("c"), 60);

        // Settling the first only releases its own 30; the second stays reserved.
        let r1 = first
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing first reservation".to_string()))?;
        let r2 = second
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing second reservation".to_string()))?;
        router.settle("c", r1, 0)?;
        assert_eq!(router.reserved_credit_micros("c"), 30);

        router.record_success_for("c", r2, 0, None)?;
        assert_eq!(router.reserved_credit_micros("c"), 0);
        Ok(())
    }

    #[test]
    fn receipt_hash_is_length_prefixed_and_uses_monotonic_cooldowns() {
        let mut router = FallbackRouter::default_demo_roster();
        let request = req(10_000, "length-prefix");
        let receipt = router.select(&request, 1_000);
        assert!(receipt.verify_integrity());

        // Wall clock jumping backwards must not postpone a cooldown because the
        // circuit math uses the monotonic timestamp.
        router
            .record_failure_at("claude-opus", ProviderFailure::RateLimited, 1_000, 1_000)
            .unwrap_or_default();
        let backwards = router.select_at(&request, 500, 40_000);
        assert_eq!(backwards.selected_slot_id.as_deref(), Some("claude-opus"));
        assert!(backwards.verify_integrity());
    }

    #[test]
    fn wall_clock_is_never_written_into_monotonic_fields() -> Result<()> {
        let mut router = FallbackRouter::default_demo_roster();
        let wall = 1_700_000_000_000u64;
        let mono = 5u64;

        router.record_failure_at("claude-opus", ProviderFailure::RateLimited, wall, mono)?;
        let st1 = router.circuit_state("claude-opus");
        assert!(
            matches!(st1, Some(CircuitState::Open { .. })),
            "expected open circuit, got {st1:?}"
        );
        if let Some(CircuitState::Open {
            opened_at_ms,
            opened_mono_ms,
            ..
        }) = st1
        {
            assert_eq!(*opened_at_ms, wall);
            assert_eq!(*opened_mono_ms, mono);
        }

        // The legacy wrapper must pass a monotonic (anchor-relative) value through,
        // never the wall-clock argument.
        router.record_failure("codex-primary", ProviderFailure::RateLimited, wall)?;
        let st2 = router.circuit_state("codex-primary");
        assert!(
            matches!(st2, Some(CircuitState::Open { .. })),
            "expected open circuit, got {st2:?}"
        );
        if let Some(CircuitState::Open {
            opened_at_ms,
            opened_mono_ms,
            ..
        }) = st2
        {
            assert_eq!(*opened_at_ms, wall);
            assert!(*opened_mono_ms < wall);
        }

        // Trip primary open with 3 failures, enter HalfOpen after cooldown, and verify
        // reservation_for_probe + generation guard against pre-trip completions (P1-08, §5).
        let mut probe_router = FallbackRouter::default_demo_roster();
        probe_router.record_failure_at(
            "claude-opus",
            ProviderFailure::TransientError,
            wall,
            1_000,
        )?;
        let pre_trip = probe_router.select_at(&req(10_000, "pre-trip"), wall, 1_000);
        let pre_trip_res = pre_trip
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing pre-trip res".to_string()))?;
        probe_router.record_failure_at(
            "claude-opus",
            ProviderFailure::TransientError,
            wall,
            1_100,
        )?;
        probe_router.record_failure_at(
            "claude-opus",
            ProviderFailure::TransientError,
            wall,
            1_200,
        )?;

        let after_cooldown = probe_router.select_at(&req(10_000, "probe-resolve"), wall, 40_000);
        let probe_id = after_cooldown
            .probe_id
            .ok_or_else(|| HarnessError::InvalidInput("expected HalfOpen probe_id".to_string()))?;
        assert_eq!(
            probe_router.reservation_for_probe(probe_id),
            after_cooldown.reservation_id
        );

        // Pre-trip regular completion (`probe_id = None`) settles cost without closing HalfOpen.
        probe_router.record_success_for("claude-opus", pre_trip_res, 100, None)?;
        assert!(matches!(
            probe_router.circuit_state("claude-opus"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                ..
            })
        ));
        assert!(probe_router
            .record_success_for("unknown-slot", 999_999, 10, None)
            .is_err());

        // R4-02 (#1): Without any intervening `select_at`, calling `report_result_at` past the probe
        // deadline (`1001ms > 1000ms`) MUST expire the stale probe cleanly without tripping Open or closing.
        let mut r4_router = FallbackRouter::new(
            vec![ProviderSlot {
                id: "p1".to_string(),
                model: "m1".to_string(),
                priority: 1,
                max_context_tokens: 10_000,
                cost_per_1k_micros: 1,
                remaining_credit_micros: 1_000,
                reserved_credit_micros: 0,
                capabilities: BTreeSet::new(),
                enabled: true,
            }],
            RouterConfig {
                failure_threshold: 1,
                cooldown_ms: 100,
                credit_cooldown_ms: 100,
                probe_lease_ms: 50,
            },
        )?;
        r4_router.record_failure_at("p1", ProviderFailure::TransientError, 0, 0)?;
        let r4_req = RouteRequest {
            request_id: "exp1".to_string(),
            required_context_tokens: 1,
            estimated_cost_micros: 1,
            required_capabilities: BTreeSet::new(),
        };
        let p_exp = r4_router.select_at(&r4_req, 950, 950);
        let p_exp_res = p_exp
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing exp1 res".to_string()))?;
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_deadline_ms: 1000,
                ..
            })
        ));
        r4_router.report_result_at("p1", p_exp_res, ProviderFailure::RateLimited, 1, 1001, 1001)?;
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: false,
                ..
            })
        ));

        // R4-02 (#2): Ownerless `record_failure_at` MUST NOT hijack an active in-flight HalfOpen probe.
        let p_live = r4_router.select_at(
            &RouteRequest {
                request_id: "live1".to_string(),
                ..r4_req
            },
            2_000,
            2_000,
        );
        let p_live_id = p_live
            .probe_id
            .ok_or_else(|| HarnessError::InvalidInput("missing live1 probe_id".to_string()))?;
        let p_live_res = p_live
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing live1 res".to_string()))?;
        r4_router.record_failure_at("p1", ProviderFailure::RateLimited, 2_010, 2_010)?;
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: true,
                probe_id,
                ..
            }) if *probe_id == p_live_id
        ));

        // R4-02 (#3): Calling `record_success_for` directly (without `_at`) after the real-time lease
        // expires MUST NOT close the expired HalfOpen probe.
        std::thread::sleep(std::time::Duration::from_millis(65));
        r4_router.record_success_for("p1", p_live_res, 2, Some(p_live_id))?;
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: false,
                ..
            })
        ));

        // R4-02 (#4): Ownerless `record_failure_at` arriving AFTER a probe lease expired MUST keep
        // `HalfOpen { probe_in_flight: false }` and MUST NEVER re-trip Open.
        let p_exp2 = r4_router.select_at(
            &RouteRequest {
                request_id: "exp2".to_string(),
                required_context_tokens: 1,
                estimated_cost_micros: 1,
                required_capabilities: BTreeSet::new(),
            },
            3_000,
            3_000,
        );
        assert!(p_exp2.probe_id.is_some());
        r4_router.record_failure_at("p1", ProviderFailure::RateLimited, 3_051, 3_051)?;
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: false,
                ..
            })
        ));

        // R4-02 (#5): Mixing `select_at` + `_at`-less `report_result` must honor anchored monotonic
        // clock (`inferred_mono_now`) and refuse an expired probe instead of resetting to process epoch.
        let p_mix = r4_router.select_at(
            &RouteRequest {
                request_id: "mix1".to_string(),
                required_context_tokens: 1,
                estimated_cost_micros: 1,
                required_capabilities: BTreeSet::new(),
            },
            4_000,
            4_000,
        );
        let p_mix_res = p_mix
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing mix1 res".to_string()))?;
        std::thread::sleep(std::time::Duration::from_millis(65));
        r4_router.report_result("p1", p_mix_res, ProviderFailure::TransientError, 1, 4_065)?;
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: false,
                ..
            })
        ));

        // R4-02 (#6 / R7): High-frequency ownerless `record_failure` loop (>10k calls across 120ms
        // for a 50ms probe lease) MUST NOT discard sub-ms elapsed time or keep probe alive.
        let p_hf = r4_router.select_at(
            &RouteRequest {
                request_id: "hf1".to_string(),
                required_context_tokens: 1,
                estimated_cost_micros: 1,
                required_capabilities: BTreeSet::new(),
            },
            5_000,
            5_000,
        );
        let p_hf_id = p_hf
            .probe_id
            .ok_or_else(|| HarnessError::InvalidInput("missing hf1 probe_id".to_string()))?;
        let p_hf_res = p_hf
            .reservation_id
            .ok_or_else(|| HarnessError::InvalidInput("missing hf1 res".to_string()))?;
        let hf_start = std::time::Instant::now();
        let mut hf_calls = 0usize;
        while hf_start.elapsed() < std::time::Duration::from_millis(120) {
            r4_router.record_failure("p1", ProviderFailure::TransientError, 5_000)?;
            hf_calls += 1;
        }
        assert!(hf_calls > 100, "expected rapid calls, got {hf_calls}");
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: false,
                ..
            })
        ));
        r4_router.record_success_for("p1", p_hf_res, 1, Some(p_hf_id))?;
        assert!(matches!(
            r4_router.circuit_state("p1"),
            Some(CircuitState::HalfOpen {
                probe_in_flight: false,
                ..
            })
        ));
        Ok(())
    }
}
