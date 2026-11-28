//! Rule 3 (`artifact_open_gate`): 4-state deterministic FSM preventing external
//! dispatch or completion claims before an artifact is written, re-opened, and
//! verified against its SHA-256 digest.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, Result};

/// Four-state lifecycle for a deliverable artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ArtifactState {
    /// No write has been recorded yet.
    Empty,
    /// Artifact bytes were written and hashed, but not yet re-opened for inspection.
    Written {
        /// SHA-256 hex digest recorded at write time.
        written_sha256: String,
        /// Millisecond timestamp of the write event.
        written_at_ms: u64,
    },
    /// Artifact was opened after write, but the observed hash did not match
    /// (or verification has not succeeded yet).
    Opened {
        /// Digest recorded at write time.
        written_sha256: String,
        /// Digest observed when re-opening the artifact.
        observed_sha256: String,
        /// Millisecond timestamp of the open event.
        opened_at_ms: u64,
    },
    /// Artifact was written, re-opened, and its digest matched bit-for-bit.
    Verified {
        /// Verified SHA-256 digest.
        sha256: String,
        /// Millisecond timestamp of verification.
        verified_at_ms: u64,
    },
}

/// Gate evaluation result for an external send or completion claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateCheck {
    /// All target artifacts are in [`ArtifactState::Verified`].
    Allowed,
    /// One or more artifacts have not completed the Write -> Open -> Verify gate.
    Blocked {
        /// Stable rule identifier.
        rule_id: String,
        /// Artifact path that failed verification.
        path: String,
        /// Human-readable reason explaining the missing transition.
        reason: String,
    },
}

/// Tracks artifact verification states across a session.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ArtifactOpenGate {
    artifacts: BTreeMap<String, ArtifactState>,
}

impl ArtifactOpenGate {
    /// Creates an empty gate with no tracked artifacts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current state for `path` (defaulting to [`ArtifactState::Empty`]).
    pub fn state_of(&self, path: &str) -> ArtifactState {
        self.artifacts
            .get(&normalize_key(path))
            .cloned()
            .unwrap_or(ArtifactState::Empty)
    }

    /// Records a write to `path`.
    ///
    /// Any prior `Opened` or `Verified` state is invalidated immediately so edits
    /// made after inspection cannot slip through unverified.
    pub fn record_write(
        &mut self,
        path: &str,
        written_sha256: impl Into<String>,
        now_ms: u64,
    ) -> Result<ArtifactState> {
        let key = normalize_key(path);
        let digest = written_sha256.into();
        if key.is_empty() || digest.is_empty() {
            return Err(HarnessError::InvalidInput(
                "artifact path and sha256 digest must be non-empty".to_string(),
            ));
        }
        let next = ArtifactState::Written {
            written_sha256: digest,
            written_at_ms: now_ms,
        };
        self.artifacts.insert(key, next.clone());
        Ok(next)
    }

    /// Records that `path` was re-opened/rendered and inspected, yielding `observed_sha256`.
    ///
    /// - From `Empty`: returns an invalid transition error (cannot verify an unwritten artifact).
    /// - From `Written` / `Opened` / `Verified`: transitions to `Verified` if and only if
    ///   `observed_sha256` matches the recorded write digest; otherwise transitions to `Opened`.
    pub fn record_open(
        &mut self,
        path: &str,
        observed_sha256: impl Into<String>,
        now_ms: u64,
    ) -> Result<ArtifactState> {
        let key = normalize_key(path);
        let observed = observed_sha256.into();
        if key.is_empty() || observed.is_empty() {
            return Err(HarnessError::InvalidInput(
                "artifact path and observed sha256 must be non-empty".to_string(),
            ));
        }

        let current = self.state_of(&key);
        let expected_sha = match current {
            ArtifactState::Empty => {
                return Err(HarnessError::InvalidTransition {
                    from: "empty".to_string(),
                    to: "opened".to_string(),
                    reason: format!("cannot open unwritten artifact `{key}`"),
                });
            }
            ArtifactState::Written { written_sha256, .. }
            | ArtifactState::Opened { written_sha256, .. } => written_sha256,
            ArtifactState::Verified { sha256, .. } => sha256,
        };

        let next = if expected_sha == observed {
            ArtifactState::Verified {
                sha256: observed,
                verified_at_ms: now_ms,
            }
        } else {
            ArtifactState::Opened {
                written_sha256: expected_sha,
                observed_sha256: observed,
                opened_at_ms: now_ms,
            }
        };

        self.artifacts.insert(key, next.clone());
        Ok(next)
    }

    /// Checks whether all `paths` are in [`ArtifactState::Verified`] before allowing
    /// external send, publish, or completion reporting.
    ///
    /// Fails closed when `paths` is empty or any path is not verified.
    pub fn check_ready_for_dispatch(&self, paths: &[String]) -> GateCheck {
        if paths.is_empty() {
            return GateCheck::Blocked {
                rule_id: "artifact_open_gate.no_target_declared".to_string(),
                path: String::new(),
                reason: "External dispatch requires at least one verified artifact path"
                    .to_string(),
            };
        }

        for raw_path in paths {
            let key = normalize_key(raw_path);
            match self.state_of(&key) {
                ArtifactState::Verified { .. } => {}
                ArtifactState::Empty => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.unwritten".to_string(),
                        path: key,
                        reason: "Artifact has no recorded write or inspection".to_string(),
                    };
                }
                ArtifactState::Written { .. } => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.not_opened".to_string(),
                        path: key,
                        reason:
                            "Artifact was written but never re-opened for visual/content verification"
                                .to_string(),
                    };
                }
                ArtifactState::Opened { .. } => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.digest_mismatch".to_string(),
                        path: key,
                        reason:
                            "Artifact was opened, but observed SHA-256 diverged from written digest"
                                .to_string(),
                    };
                }
            }
        }

        GateCheck::Allowed
    }
}

fn normalize_key(path: &str) -> String {
    path.trim().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_four_state_fsm_and_invalidates_on_rewrite() -> Result<()> {
        let mut gate = ArtifactOpenGate::new();
        let target = vec!["out/report.pdf".to_string()];

        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { .. }
        ));

        gate.record_write("out\\report.pdf", "aaa111", 100)?;
        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { ref rule_id, .. } if rule_id == "artifact_open_gate.not_opened"
        ));

        gate.record_open("out/report.pdf", "bbb222", 200)?;
        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { ref rule_id, .. } if rule_id == "artifact_open_gate.digest_mismatch"
        ));

        gate.record_open("out/report.pdf", "aaa111", 300)?;
        assert_eq!(gate.check_ready_for_dispatch(&target), GateCheck::Allowed);

        // Subsequent edit invalidates verification.
        gate.record_write("out/report.pdf", "ccc333", 400)?;
        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { ref rule_id, .. } if rule_id == "artifact_open_gate.not_opened"
        ));

        Ok(())
    }
}
