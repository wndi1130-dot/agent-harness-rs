//! Rule 4 (`egress_budget`): per-task external egress budget limiting call count,
//! payload bytes, estimated micro-dollar spend, and destination hosts.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Configuration limits for a task's outbound calls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressBudgetLimits {
    /// Maximum number of outbound calls allowed for the task.
    pub max_calls: u32,
    /// Maximum cumulative outbound payload size in bytes.
    pub max_bytes: u64,
    /// Maximum cumulative estimated spend in micro-dollars (1 USD = 1_000_000).
    pub max_cost_micros: u64,
    /// Optional host allowlist; if non-empty, only listed hosts are allowed.
    #[serde(default)]
    pub allowlisted_hosts: BTreeSet<String>,
}

impl Default for EgressBudgetLimits {
    fn default() -> Self {
        Self {
            max_calls: 25,
            max_bytes: 2 * 1024 * 1024,
            max_cost_micros: 5_000_000,
            allowlisted_hosts: BTreeSet::new(),
        }
    }
}

/// Requested outbound egress action evaluated against [`EgressBudget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressRequest {
    /// Target host or service identifier (e.g. `api.anthropic.com`).
    pub host: String,
    /// Outbound payload size in bytes.
    pub payload_bytes: u64,
    /// Estimated cost of the call in micro-dollars.
    pub estimated_cost_micros: u64,
}

/// Decision returned by [`EgressBudget::check_and_reserve`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BudgetDecision {
    /// Request fits within budget and has been reserved.
    Allowed {
        /// Remaining calls after this reservation.
        remaining_calls: u32,
        /// Remaining bytes after this reservation.
        remaining_bytes: u64,
    },
    /// Request exceeds limits or targets an unapproved host (fail-closed).
    Blocked {
        /// Stable rule identifier.
        rule_id: String,
        /// Human-readable reason.
        reason: String,
    },
}

/// Stateful per-task egress budget tracker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressBudget {
    limits: EgressBudgetLimits,
    calls_used: u32,
    bytes_used: u64,
    cost_used_micros: u64,
}

impl EgressBudget {
    /// Creates a fresh budget tracker with the given limits.
    pub fn new(limits: EgressBudgetLimits) -> Self {
        Self {
            limits,
            calls_used: 0,
            bytes_used: 0,
            cost_used_micros: 0,
        }
    }

    /// Returns current call usage.
    pub const fn calls_used(&self) -> u32 {
        self.calls_used
    }

    /// Returns current byte usage.
    pub const fn bytes_used(&self) -> u64 {
        self.bytes_used
    }

    /// Pure preflight check without mutating usage counters.
    pub fn preview(&self, req: &EgressRequest) -> BudgetDecision {
        let host = req.host.trim().to_ascii_lowercase();
        if host.is_empty() {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.missing_host".to_string(),
                reason: "Outbound egress requires a non-empty destination host".to_string(),
            };
        }

        if !self.limits.allowlisted_hosts.is_empty()
            && !self
                .limits
                .allowlisted_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(&host))
        {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.disallowed_host".to_string(),
                reason: format!("Host `{host}` is not in the task egress allowlist"),
            };
        }

        let next_calls = self.calls_used.saturating_add(1);
        if next_calls > self.limits.max_calls {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.call_limit_exceeded".to_string(),
                reason: format!(
                    "Egress call limit reached ({}/{})",
                    self.calls_used, self.limits.max_calls
                ),
            };
        }

        let next_bytes = self.bytes_used.saturating_add(req.payload_bytes);
        if next_bytes > self.limits.max_bytes {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.byte_limit_exceeded".to_string(),
                reason: format!(
                    "Egress payload budget exceeded ({} + {} > {} bytes)",
                    self.bytes_used, req.payload_bytes, self.limits.max_bytes
                ),
            };
        }

        let next_cost = self
            .cost_used_micros
            .saturating_add(req.estimated_cost_micros);
        if next_cost > self.limits.max_cost_micros {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.cost_limit_exceeded".to_string(),
                reason: format!(
                    "Egress cost budget exceeded ({} + {} > {} micros)",
                    self.cost_used_micros, req.estimated_cost_micros, self.limits.max_cost_micros
                ),
            };
        }

        BudgetDecision::Allowed {
            remaining_calls: self.limits.max_calls.saturating_sub(next_calls),
            remaining_bytes: self.limits.max_bytes.saturating_sub(next_bytes),
        }
    }

    /// Atomically validates and reserves budget for `req`.
    pub fn check_and_reserve(&mut self, req: &EgressRequest) -> BudgetDecision {
        let decision = self.preview(req);
        if matches!(decision, BudgetDecision::Allowed { .. }) {
            self.calls_used = self.calls_used.saturating_add(1);
            self.bytes_used = self.bytes_used.saturating_add(req.payload_bytes);
            self.cost_used_micros = self
                .cost_used_micros
                .saturating_add(req.estimated_cost_micros);
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_call_byte_and_allowlist_caps() {
        let mut hosts = BTreeSet::new();
        hosts.insert("api.example.com".to_string());
        let mut budget = EgressBudget::new(EgressBudgetLimits {
            max_calls: 2,
            max_bytes: 1_000,
            max_cost_micros: 500,
            allowlisted_hosts: hosts,
        });

        let bad_host = EgressRequest {
            host: "evil.example.org".to_string(),
            payload_bytes: 100,
            estimated_cost_micros: 10,
        };
        assert!(matches!(
            budget.check_and_reserve(&bad_host),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.disallowed_host"
        ));

        let ok = EgressRequest {
            host: "api.example.com".to_string(),
            payload_bytes: 400,
            estimated_cost_micros: 200,
        };
        assert!(matches!(
            budget.check_and_reserve(&ok),
            BudgetDecision::Allowed {
                remaining_calls: 1,
                remaining_bytes: 600
            }
        ));
        assert!(matches!(
            budget.check_and_reserve(&ok),
            BudgetDecision::Allowed {
                remaining_calls: 0,
                remaining_bytes: 200
            }
        ));
        assert!(matches!(
            budget.check_and_reserve(&ok),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.call_limit_exceeded"
        ));
    }
}
