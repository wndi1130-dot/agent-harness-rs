//! Rule 4 (`egress_budget`): per-task external egress budget limiting call count,
//! payload bytes, estimated micro-dollar spend, and destination hosts.

use std::collections::BTreeSet;
use std::net::Ipv6Addr;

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

/// Parses the host component of a URL or authority string.
///
/// Handles schemes (`https://`), userinfo (`user:pass@`), ports
/// (`host:8443`), and bracketed IPv6 literals (`[::1]:8080`). Returns `None`
/// when no non-empty, structurally valid host can be recovered. Ports, when
/// present, must be a bare decimal `u16`; trailing junk after `]` or an
/// unparseable IPv6 literal (`[:::]:8080`) is rejected outright.
pub fn normalize_egress_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let without_scheme = match trimmed.find("://") {
        Some(pos) => &trimmed[pos + 3..],
        None => trimmed,
    };

    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();

    let authority = match authority.rsplit_once('@') {
        Some((_, host_part)) => host_part,
        None => authority,
    };
    if authority.is_empty() {
        return None;
    }

    let host = if let Some(rest) = authority.strip_prefix('[') {
        // Bracketed IPv6 literal: `[<addr>]` optionally followed by `:port`.
        let close = rest.find(']')?;
        let inner = &rest[..close];
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            parse_port(port)?;
        }
        if inner.parse::<Ipv6Addr>().is_err() {
            return None;
        }
        format!("[{}]", inner.to_ascii_lowercase())
    } else {
        // Bare host: reject any stray brackets, then split an optional host:port.
        if authority.contains(['[', ']']) {
            return None;
        }
        let host_part = match authority.rsplit_once(':') {
            Some((h, port)) => {
                parse_port(port)?;
                h
            }
            None => authority,
        };
        if host_part.is_empty() {
            return None;
        }
        host_part.to_string()
    };

    if host.is_empty() || host.contains('[') != host.starts_with('[') {
        return None;
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '@' | '"' | '\'' | '\\'))
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// Parses a URL port strictly as a non-empty decimal `u16`.
fn parse_port(raw: &str) -> Option<u16> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u16>().ok()
}

/// Returns `true` when `raw` is a bare allowlist token (service identifier) rather
/// than host/URL/port syntax: alphanumerics with `-`, `_`, or `.`, no leading/trailing
/// dot, and strictly excluding `:`, `/`, `@`, whitespace, quotes, or brackets so
/// malformed authorities (`host:99999`, `http:bad/path`) never bypass `invalid_host`.
fn is_service_identifier(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.starts_with('.')
        && !raw.ends_with('.')
        && !raw.contains("..")
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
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

    /// Reconstructs a tracker with previously persisted usage counters.
    pub fn with_usage(
        limits: EgressBudgetLimits,
        calls_used: u32,
        bytes_used: u64,
        cost_used_micros: u64,
    ) -> Self {
        Self {
            limits,
            calls_used,
            bytes_used,
            cost_used_micros,
        }
    }

    /// Returns the active limits.
    pub fn limits(&self) -> &EgressBudgetLimits {
        &self.limits
    }

    /// Returns current call usage.
    pub const fn calls_used(&self) -> u32 {
        self.calls_used
    }

    /// Returns current byte usage.
    pub const fn bytes_used(&self) -> u64 {
        self.bytes_used
    }

    /// Returns current estimated cost usage in micro-dollars.
    pub const fn cost_used_micros(&self) -> u64 {
        self.cost_used_micros
    }

    fn host_is_allowlisted(&self, host: &str) -> bool {
        self.limits
            .allowlisted_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    /// Pure preflight check without mutating usage counters.
    pub fn preview(&self, req: &EgressRequest) -> BudgetDecision {
        let host = match normalize_egress_host(&req.host) {
            Some(host) => host,
            None => {
                // A parse failure is only tolerated for an operator-allowlisted
                // *service identifier* (a bare token with no URL/authority syntax).
                // Anything host-shaped but malformed (spaces, stray brackets, bad
                // ports) is rejected outright, even if allowlisted.
                let raw = req.host.trim().to_ascii_lowercase();
                if is_service_identifier(&raw) && self.host_is_allowlisted(&raw) {
                    raw
                } else {
                    return BudgetDecision::Blocked {
                        rule_id: "egress_budget.invalid_host".to_string(),
                        reason: format!(
                            "Fail-closed: unparseable or empty egress host `{}` is not an allowlisted service identifier",
                            req.host.trim()
                        ),
                    };
                }
            }
        };

        if !self.limits.allowlisted_hosts.is_empty() && !self.host_is_allowlisted(&host) {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.disallowed_host".to_string(),
                reason: format!("Host `{host}` is not in the task egress allowlist"),
            };
        }

        let Some(next_calls) = self.calls_used.checked_add(1) else {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.call_overflow".to_string(),
                reason: "Egress call counter overflowed (fail-closed)".to_string(),
            };
        };
        if next_calls > self.limits.max_calls {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.call_limit_exceeded".to_string(),
                reason: format!(
                    "Egress call limit reached ({}/{})",
                    self.calls_used, self.limits.max_calls
                ),
            };
        }

        let Some(next_bytes) = self.bytes_used.checked_add(req.payload_bytes) else {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.byte_overflow".to_string(),
                reason: format!(
                    "Egress payload byte counter overflow ({} + {} bytes)",
                    self.bytes_used, req.payload_bytes
                ),
            };
        };
        if next_bytes > self.limits.max_bytes {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.byte_limit_exceeded".to_string(),
                reason: format!(
                    "Egress payload budget exceeded ({} + {} > {} bytes)",
                    self.bytes_used, req.payload_bytes, self.limits.max_bytes
                ),
            };
        }

        let Some(next_cost) = self.cost_used_micros.checked_add(req.estimated_cost_micros) else {
            return BudgetDecision::Blocked {
                rule_id: "egress_budget.cost_overflow".to_string(),
                reason: format!(
                    "Egress cost counter overflow ({} + {} micros)",
                    self.cost_used_micros, req.estimated_cost_micros
                ),
            };
        };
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
            remaining_calls: self.limits.max_calls - next_calls,
            remaining_bytes: self.limits.max_bytes - next_bytes,
        }
    }

    /// Atomically validates and reserves budget for `req`.
    ///
    /// Every arithmetic step is overflow-checked; an overflowing counter blocks
    /// the request rather than silently saturating.
    pub fn check_and_reserve(&mut self, req: &EgressRequest) -> BudgetDecision {
        let decision = self.preview(req);
        if matches!(decision, BudgetDecision::Allowed { .. }) {
            match (
                self.calls_used.checked_add(1),
                self.bytes_used.checked_add(req.payload_bytes),
                self.cost_used_micros.checked_add(req.estimated_cost_micros),
            ) {
                (Some(calls), Some(bytes), Some(cost)) => {
                    self.calls_used = calls;
                    self.bytes_used = bytes;
                    self.cost_used_micros = cost;
                }
                _ => {
                    return BudgetDecision::Blocked {
                        rule_id: "egress_budget.counter_overflow".to_string(),
                        reason: "Egress counters overflowed during reservation (fail-closed)"
                            .to_string(),
                    };
                }
            }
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

    #[test]
    fn parses_schemes_userinfo_ports_and_ipv6() {
        assert_eq!(
            normalize_egress_host("https://api.example.com/v1/x").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            normalize_egress_host("http://user:pass@api.example.com:8443/x").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            normalize_egress_host("[::1]:8080").as_deref(),
            Some("[::1]")
        );
        assert_eq!(
            normalize_egress_host("smtp.example.com").as_deref(),
            Some("smtp.example.com")
        );
        assert_eq!(normalize_egress_host(""), None);
        assert_eq!(normalize_egress_host("https://"), None);
        assert_eq!(normalize_egress_host("http://user@/path"), None);
        assert_eq!(normalize_egress_host("host with spaces"), None);
    }

    #[test]
    fn rejects_empty_and_unparseable_hosts_fail_closed() {
        let mut budget = EgressBudget::new(EgressBudgetLimits::default());
        let empty = EgressRequest {
            host: String::new(),
            payload_bytes: 1,
            estimated_cost_micros: 0,
        };
        assert!(matches!(
            budget.check_and_reserve(&empty),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.invalid_host"
        ));

        let garbage = EgressRequest {
            host: "http://".to_string(),
            payload_bytes: 1,
            estimated_cost_micros: 0,
        };
        assert!(matches!(
            budget.check_and_reserve(&garbage),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.invalid_host"
        ));
    }

    #[test]
    fn checked_add_blocks_overflow_instead_of_saturating() {
        let mut budget = EgressBudget::new(EgressBudgetLimits {
            max_calls: u32::MAX,
            max_bytes: u64::MAX,
            max_cost_micros: u64::MAX,
            allowlisted_hosts: BTreeSet::new(),
        });
        let first = EgressRequest {
            host: "api.example.com".to_string(),
            payload_bytes: u64::MAX - 10,
            estimated_cost_micros: 0,
        };
        assert!(matches!(
            budget.check_and_reserve(&first),
            BudgetDecision::Allowed { .. }
        ));
        let overflow = EgressRequest {
            host: "api.example.com".to_string(),
            payload_bytes: 100,
            estimated_cost_micros: 0,
        };
        assert!(matches!(
            budget.check_and_reserve(&overflow),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.byte_overflow"
        ));

        let mut cost_budget = EgressBudget::with_usage(
            EgressBudgetLimits {
                max_calls: u32::MAX,
                max_bytes: u64::MAX,
                max_cost_micros: u64::MAX,
                allowlisted_hosts: BTreeSet::new(),
            },
            0,
            0,
            u64::MAX - 5,
        );
        let cost_overflow = EgressRequest {
            host: "api.example.com".to_string(),
            payload_bytes: 0,
            estimated_cost_micros: 10,
        };
        assert!(matches!(
            cost_budget.check_and_reserve(&cost_overflow),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.cost_overflow"
        ));
    }

    #[test]
    fn malformed_hosts_fail_closed_even_when_allowlisted() {
        // A host-shaped string with a space is NOT a service identifier: it must be
        // rejected regardless of allowlisting (fail-closed).
        let mut hosts = BTreeSet::new();
        hosts.insert("weird host".to_string());
        let mut budget = EgressBudget::new(EgressBudgetLimits {
            allowlisted_hosts: hosts,
            ..EgressBudgetLimits::default()
        });
        let req = EgressRequest {
            host: "weird host".to_string(),
            payload_bytes: 1,
            estimated_cost_micros: 1,
        };
        assert!(matches!(
            budget.check_and_reserve(&req),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.invalid_host"
        ));
    }

    #[test]
    fn allowlisted_service_identifiers_are_honored() {
        let mut hosts = BTreeSet::new();
        hosts.insert("internal-svc".to_string());
        hosts.insert("svc_worker".to_string());
        let mut budget = EgressBudget::new(EgressBudgetLimits {
            allowlisted_hosts: hosts,
            ..EgressBudgetLimits::default()
        });
        for ident in ["internal-svc", "SVC_WORKER"] {
            let req = EgressRequest {
                host: ident.to_string(),
                payload_bytes: 1,
                estimated_cost_micros: 1,
            };
            assert!(
                matches!(
                    budget.check_and_reserve(&req),
                    BudgetDecision::Allowed { .. }
                ),
                "allowlisted identifier `{ident}` should be allowed"
            );
        }

        // Not allowlisted => still fail-closed (valid host syntax is denied as disallowed_host;
        // unparseable service-identifier syntax such as `other:svc` fails as invalid_host).
        let unknown = EgressRequest {
            host: "other-svc".to_string(),
            payload_bytes: 1,
            estimated_cost_micros: 1,
        };
        assert!(matches!(
            budget.check_and_reserve(&unknown),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.disallowed_host"
        ));

        let non_host = EgressRequest {
            host: "other:svc".to_string(),
            payload_bytes: 1,
            estimated_cost_micros: 1,
        };
        assert!(matches!(
            budget.check_and_reserve(&non_host),
            BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.invalid_host"
        ));
    }

    #[test]
    fn rejects_malformed_ports_and_ipv6_literals() {
        for bad in [
            "example.com:",
            "example.com:99999",
            "other:svc",
            "http:bad/path",
            "[::1]:invalid",
            "[:::]:8080",
            "[::1]junk",
            "[::1]:",
            "[not-an-ip]:8080",
            "example.com:12x",
        ] {
            assert_eq!(
                normalize_egress_host(bad),
                None,
                "`{bad}` must fail host parsing"
            );
            let mut allow_bad = EgressBudget::new(EgressBudgetLimits {
                allowlisted_hosts: BTreeSet::from([bad.to_string()]),
                ..EgressBudgetLimits::default()
            });
            assert!(
                matches!(
                    allow_bad.check_and_reserve(&EgressRequest {
                        host: bad.to_string(),
                        payload_bytes: 1,
                        estimated_cost_micros: 1,
                    }),
                    BudgetDecision::Blocked { ref rule_id, .. } if rule_id == "egress_budget.invalid_host"
                ),
                "`{bad}` must fail closed even if allowlisted"
            );
        }

        assert_eq!(
            normalize_egress_host("[2001:db8::1]:443").as_deref(),
            Some("[2001:db8::1]")
        );
        assert_eq!(
            normalize_egress_host("example.com:65535").as_deref(),
            Some("example.com")
        );
    }
}
