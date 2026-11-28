//! Multi-model fallback router with deterministic circuit breakers, credit-depletion
//! failover, capability matching, and SHA-256 routing receipts.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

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
    /// Tripped; slot is skipped until `opened_at_ms + cooldown_ms`.
    Open {
        /// Timestamp when the circuit opened.
        opened_at_ms: u64,
        /// Cooldown duration before allowing a half-open probe.
        cooldown_ms: u64,
        /// Reason the circuit tripped.
        reason: TripReason,
    },
    /// Cooldown elapsed; a single probe request is permitted to test recovery.
    HalfOpen {
        /// Whether a probe is currently in flight.
        probe_in_flight: bool,
    },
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
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            cooldown_ms: 30_000,
            credit_cooldown_ms: 300_000,
        }
    }
}

/// Deterministic multi-model fallback router.
#[derive(Debug, Clone)]
pub struct FallbackRouter {
    config: RouterConfig,
    slots: Vec<ProviderSlot>,
    circuits: BTreeMap<String, CircuitState>,
}

impl FallbackRouter {
    /// Creates a router from `slots` ordered deterministically by `(priority, id)`.
    pub fn new(mut slots: Vec<ProviderSlot>, config: RouterConfig) -> Self {
        slots.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
        let mut circuits = BTreeMap::new();
        for slot in &slots {
            circuits.insert(
                slot.id.clone(),
                CircuitState::Closed {
                    consecutive_failures: 0,
                },
            );
        }
        Self {
            config,
            slots,
            circuits,
        }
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

        Self::new(slots, RouterConfig::default())
    }

    /// Returns the current circuit breaker state for `slot_id`.
    pub fn circuit_state(&self, slot_id: &str) -> Option<&CircuitState> {
        self.circuits.get(slot_id)
    }

    /// Selects the highest-priority healthy provider matching `req`, returning a
    /// cryptographically hashed [`RoutingReceipt`].
    pub fn select(&mut self, req: &RouteRequest, now_ms: u64) -> RoutingReceipt {
        let mut skipped = Vec::new();
        let mut chosen: Option<(String, String)> = None;

        for slot in &self.slots {
            if !slot.enabled {
                skipped.push(SkippedSlot {
                    slot_id: slot.id.clone(),
                    reason: "slot disabled".to_string(),
                });
                continue;
            }

            if slot.max_context_tokens < req.required_context_tokens {
                skipped.push(SkippedSlot {
                    slot_id: slot.id.clone(),
                    reason: format!(
                        "context {} < required {}",
                        slot.max_context_tokens, req.required_context_tokens
                    ),
                });
                continue;
            }

            if !req
                .required_capabilities
                .iter()
                .all(|cap| slot.capabilities.contains(cap))
            {
                skipped.push(SkippedSlot {
                    slot_id: slot.id.clone(),
                    reason: "missing required capability".to_string(),
                });
                continue;
            }

            if slot.remaining_credit_micros < req.estimated_cost_micros
                || slot.remaining_credit_micros == 0
            {
                self.circuits.insert(
                    slot.id.clone(),
                    CircuitState::Open {
                        opened_at_ms: now_ms,
                        cooldown_ms: self.config.credit_cooldown_ms,
                        reason: TripReason::CreditDepleted,
                    },
                );
                skipped.push(SkippedSlot {
                    slot_id: slot.id.clone(),
                    reason: format!(
                        "credit depleted ({} < {} micros)",
                        slot.remaining_credit_micros, req.estimated_cost_micros
                    ),
                });
                continue;
            }

            let state = self
                .circuits
                .get(&slot.id)
                .cloned()
                .unwrap_or(CircuitState::Closed {
                    consecutive_failures: 0,
                });

            match state {
                CircuitState::Closed { .. } => {
                    chosen = Some((slot.id.clone(), slot.model.clone()));
                    break;
                }
                CircuitState::Open {
                    opened_at_ms,
                    cooldown_ms,
                    reason,
                } => {
                    if now_ms.saturating_sub(opened_at_ms) >= cooldown_ms
                        && reason != TripReason::CreditDepleted
                    {
                        self.circuits.insert(
                            slot.id.clone(),
                            CircuitState::HalfOpen {
                                probe_in_flight: true,
                            },
                        );
                        chosen = Some((slot.id.clone(), slot.model.clone()));
                        break;
                    }
                    skipped.push(SkippedSlot {
                        slot_id: slot.id.clone(),
                        reason: format!("circuit open ({reason:?})"),
                    });
                }
                CircuitState::HalfOpen { probe_in_flight } => {
                    if !probe_in_flight {
                        self.circuits.insert(
                            slot.id.clone(),
                            CircuitState::HalfOpen {
                                probe_in_flight: true,
                            },
                        );
                        chosen = Some((slot.id.clone(), slot.model.clone()));
                        break;
                    }
                    skipped.push(SkippedSlot {
                        slot_id: slot.id.clone(),
                        reason: "half-open probe already in flight".to_string(),
                    });
                }
            }
        }

        let (selected_slot_id, selected_model) = match chosen {
            Some((id, model)) => (Some(id), Some(model)),
            None => (None, None),
        };

        let receipt_sha256 = compute_receipt_hash(
            &req.request_id,
            selected_slot_id.as_deref(),
            selected_model.as_deref(),
            &skipped,
            now_ms,
        );

        RoutingReceipt {
            request_id: req.request_id.clone(),
            selected_slot_id,
            selected_model,
            skipped,
            decided_at_ms: now_ms,
            receipt_sha256,
        }
    }

    /// Records a successful call against `slot_id`, deducting actual cost and
    /// closing any half-open circuit breaker.
    pub fn record_success(&mut self, slot_id: &str, actual_cost_micros: u64) {
        if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
            slot.remaining_credit_micros = slot
                .remaining_credit_micros
                .saturating_sub(actual_cost_micros);
        }
        self.circuits.insert(
            slot_id.to_string(),
            CircuitState::Closed {
                consecutive_failures: 0,
            },
        );
    }

    /// Records a failure against `slot_id`, tripping the circuit immediately on
    /// credit/quota exhaustion or after `failure_threshold` consecutive transient errors.
    pub fn record_failure(&mut self, slot_id: &str, failure: ProviderFailure, now_ms: u64) {
        match failure {
            ProviderFailure::CreditDepleted => {
                if let Some(slot) = self.slots.iter_mut().find(|s| s.id == slot_id) {
                    slot.remaining_credit_micros = 0;
                }
                self.circuits.insert(
                    slot_id.to_string(),
                    CircuitState::Open {
                        opened_at_ms: now_ms,
                        cooldown_ms: self.config.credit_cooldown_ms,
                        reason: TripReason::CreditDepleted,
                    },
                );
            }
            ProviderFailure::RateLimited => {
                self.circuits.insert(
                    slot_id.to_string(),
                    CircuitState::Open {
                        opened_at_ms: now_ms,
                        cooldown_ms: self.config.cooldown_ms,
                        reason: TripReason::QuotaExhausted,
                    },
                );
            }
            ProviderFailure::TransientError => {
                let current = self.circuits.get(slot_id).cloned();
                match current {
                    Some(CircuitState::HalfOpen { .. }) => {
                        self.circuits.insert(
                            slot_id.to_string(),
                            CircuitState::Open {
                                opened_at_ms: now_ms,
                                cooldown_ms: self.config.cooldown_ms,
                                reason: TripReason::ConsecutiveErrors,
                            },
                        );
                    }
                    Some(CircuitState::Closed {
                        consecutive_failures,
                    }) => {
                        let next = consecutive_failures.saturating_add(1);
                        if next >= self.config.failure_threshold {
                            self.circuits.insert(
                                slot_id.to_string(),
                                CircuitState::Open {
                                    opened_at_ms: now_ms,
                                    cooldown_ms: self.config.cooldown_ms,
                                    reason: TripReason::ConsecutiveErrors,
                                },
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
                        self.circuits.insert(
                            slot_id.to_string(),
                            CircuitState::Open {
                                opened_at_ms: now_ms,
                                cooldown_ms: self.config.cooldown_ms,
                                reason: TripReason::ConsecutiveErrors,
                            },
                        );
                    }
                }
            }
        }
    }

    /// Replenishes credits for `slot_id` and resets a credit-depleted breaker.
    pub fn top_up_credit(&mut self, slot_id: &str, added_micros: u64) {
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
            self.circuits.insert(
                slot_id.to_string(),
                CircuitState::Closed {
                    consecutive_failures: 0,
                },
            );
        }
    }
}

fn compute_receipt_hash(
    request_id: &str,
    selected_slot_id: Option<&str>,
    selected_model: Option<&str>,
    skipped: &[SkippedSlot],
    decided_at_ms: u64,
) -> String {
    let mut canonical = format!(
        "v1|{}|{}|{}|{}",
        request_id,
        selected_slot_id.unwrap_or("NONE"),
        selected_model.unwrap_or("NONE"),
        decided_at_ms
    );
    for skip in skipped {
        canonical.push('|');
        canonical.push_str(&skip.slot_id);
        canonical.push('=');
        canonical.push_str(&skip.reason);
    }
    sha256_hex(canonical.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fails_over_on_credit_depletion_and_recovers_after_cooldown() {
        let mut router = FallbackRouter::default_demo_roster();
        let req = RouteRequest {
            request_id: "req-1".to_string(),
            required_context_tokens: 64_000,
            estimated_cost_micros: 50_000,
            required_capabilities: BTreeSet::from([Capability::Coding, Capability::Reasoning]),
        };

        let first = router.select(&req, 1_000);
        assert_eq!(first.selected_slot_id.as_deref(), Some("claude-opus"));
        assert!(first.verify_integrity());

        // Deplete primary credit -> instant failover to codex-primary.
        router.record_failure("claude-opus", ProviderFailure::CreditDepleted, 1_100);
        let second = router.select(&req, 1_200);
        assert_eq!(second.selected_slot_id.as_deref(), Some("codex-primary"));
        assert_eq!(second.skipped.len(), 1);
        assert!(second.verify_integrity());

        // Rate-limit codex-primary -> failover to deepseek-worker.
        router.record_failure("codex-primary", ProviderFailure::RateLimited, 1_300);
        let third = router.select(&req, 1_400);
        assert_eq!(third.selected_slot_id.as_deref(), Some("deepseek-worker"));

        // After 30s cooldown, codex-primary enters HalfOpen and accepts a recovery probe.
        let probe = router.select(&req, 32_000);
        assert_eq!(probe.selected_slot_id.as_deref(), Some("codex-primary"));
        assert_eq!(
            router.circuit_state("codex-primary"),
            Some(&CircuitState::HalfOpen {
                probe_in_flight: true
            })
        );

        router.record_success("codex-primary", 40_000);
        assert_eq!(
            router.circuit_state("codex-primary"),
            Some(&CircuitState::Closed {
                consecutive_failures: 0
            })
        );
    }
}
