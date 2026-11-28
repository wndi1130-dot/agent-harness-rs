//! Process identity verification to eliminate PID-reuse false kills.
//!
//! A bare numeric PID is never a valid termination handle because operating systems
//! recycle PIDs rapidly. Before sending any termination signal, the supervisor
//! verifies `(pid, started_at_ms, command_fingerprint)` against an observed snapshot.

use serde::{Deserialize, Serialize};

use crate::hash::sha256_hex;

/// Immutable identity tuple captured when a worker process is spawned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    /// OS process identifier.
    pub pid: u32,
    /// Spawn timestamp in milliseconds since Unix epoch.
    pub started_at_ms: u64,
    /// SHA-256 fingerprint of the canonical executable + argument vector.
    pub command_fingerprint: String,
    /// Logical supervisor job identifier.
    pub job_id: String,
}

impl ProcessIdentity {
    /// Computes a deterministic SHA-256 command fingerprint from executable and args.
    pub fn fingerprint_command(program: &str, args: &[String]) -> String {
        let mut canonical = String::from(program);
        for arg in args {
            canonical.push('\0');
            canonical.push_str(arg);
        }
        sha256_hex(canonical.as_bytes())
    }
}

/// Live process metadata returned by a [`ProcessProbe`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProcess {
    /// Observed OS PID.
    pub pid: u32,
    /// Observed process creation timestamp (ms since Unix epoch).
    pub started_at_ms: u64,
    /// Observed command-line fingerprint.
    pub command_fingerprint: String,
    /// Whether the OS still reports the process as running.
    pub alive: bool,
}

/// Injectable OS process inspection boundary for unit tests and platform adapters.
pub trait ProcessProbe: Send + Sync {
    /// Looks up live process metadata for `pid`, or `None` if no process exists.
    fn inspect(&self, pid: u32) -> Option<ObservedProcess>;
}

/// Deterministic verdict returned by [`verify_process_identity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum IdentityVerdict {
    /// Observed PID, start timestamp, and command fingerprint all match: safe to signal.
    Matched,
    /// Process is no longer alive: reconcile state without sending any signal.
    NotRunning,
    /// OS reused the PID for a different process: NEVER send a signal; reconcile state only.
    PidReused {
        /// Mismatched start timestamp observed on the live PID.
        observed_started_at_ms: u64,
        /// Mismatched command fingerprint observed on the live PID.
        observed_command_fingerprint: String,
    },
}

/// Pure identity comparison between an expected [`ProcessIdentity`] and an
/// optional [`ObservedProcess`] snapshot.
pub fn verify_process_identity(
    expected: &ProcessIdentity,
    observed: Option<&ObservedProcess>,
    clock_skew_tolerance_ms: u64,
) -> IdentityVerdict {
    let Some(proc_info) = observed else {
        return IdentityVerdict::NotRunning;
    };

    if !proc_info.alive {
        return IdentityVerdict::NotRunning;
    }

    if proc_info.pid != expected.pid {
        return IdentityVerdict::PidReused {
            observed_started_at_ms: proc_info.started_at_ms,
            observed_command_fingerprint: proc_info.command_fingerprint.clone(),
        };
    }

    let delta_ms = proc_info.started_at_ms.abs_diff(expected.started_at_ms);
    let command_matches = proc_info.command_fingerprint == expected.command_fingerprint;

    if delta_ms <= clock_skew_tolerance_ms && command_matches {
        IdentityVerdict::Matched
    } else {
        IdentityVerdict::PidReused {
            observed_started_at_ms: proc_info.started_at_ms,
            observed_command_fingerprint: proc_info.command_fingerprint.clone(),
        }
    }
}

/// Outcome of a verified termination attempt via [`terminate_if_verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TerminateOutcome {
    /// Identity matched and the kill callback was invoked.
    Signaled {
        /// Verified PID that was terminated.
        pid: u32,
    },
    /// Process had already exited; no signal sent.
    AlreadyExited,
    /// PID was reused by another process; kill refused (0% false-kill guarantee).
    RefusedPidReused {
        /// Observed start time of the unrelated process.
        observed_started_at_ms: u64,
    },
}

/// Verifies process identity via `probe` before invoking `signal_fn`.
///
/// `signal_fn` is guaranteed NOT to run unless [`verify_process_identity`] returns
/// [`IdentityVerdict::Matched`].
pub fn terminate_if_verified<F, E>(
    expected: &ProcessIdentity,
    probe: &dyn ProcessProbe,
    clock_skew_tolerance_ms: u64,
    signal_fn: F,
) -> std::result::Result<TerminateOutcome, E>
where
    F: FnOnce(u32) -> std::result::Result<(), E>,
{
    let observed = probe.inspect(expected.pid);
    match verify_process_identity(expected, observed.as_ref(), clock_skew_tolerance_ms) {
        IdentityVerdict::Matched => {
            signal_fn(expected.pid)?;
            Ok(TerminateOutcome::Signaled { pid: expected.pid })
        }
        IdentityVerdict::NotRunning => Ok(TerminateOutcome::AlreadyExited),
        IdentityVerdict::PidReused {
            observed_started_at_ms,
            ..
        } => Ok(TerminateOutcome::RefusedPidReused {
            observed_started_at_ms,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct StaticProbe(Option<ObservedProcess>);

    impl ProcessProbe for StaticProbe {
        fn inspect(&self, _pid: u32) -> Option<ObservedProcess> {
            self.0.clone()
        }
    }

    #[test]
    fn refuses_to_signal_when_pid_is_reused() -> std::result::Result<(), &'static str> {
        let fp_original =
            ProcessIdentity::fingerprint_command("agent-worker", &["--job".to_string()]);
        let fp_unrelated =
            ProcessIdentity::fingerprint_command("database-daemon", &["--serve".to_string()]);

        let expected = ProcessIdentity {
            pid: 4242,
            started_at_ms: 100_000,
            command_fingerprint: fp_original,
            job_id: "job-1".to_string(),
        };

        let probe = StaticProbe(Some(ObservedProcess {
            pid: 4242,
            started_at_ms: 250_000,
            command_fingerprint: fp_unrelated,
            alive: true,
        }));

        let killed = AtomicBool::new(false);
        let outcome: TerminateOutcome = terminate_if_verified(&expected, &probe, 2_000, |_pid| {
            killed.store(true, Ordering::SeqCst);
            Ok::<(), &'static str>(())
        })?;

        assert!(!killed.load(Ordering::SeqCst));
        assert_eq!(
            outcome,
            TerminateOutcome::RefusedPidReused {
                observed_started_at_ms: 250_000
            }
        );
        Ok(())
    }

    #[test]
    fn signals_only_when_pid_start_time_and_command_match() -> std::result::Result<(), &'static str>
    {
        let fp = ProcessIdentity::fingerprint_command("agent-worker", &["--job".to_string()]);
        let expected = ProcessIdentity {
            pid: 7777,
            started_at_ms: 100_000,
            command_fingerprint: fp.clone(),
            job_id: "job-2".to_string(),
        };
        let probe = StaticProbe(Some(ObservedProcess {
            pid: 7777,
            started_at_ms: 100_250,
            command_fingerprint: fp,
            alive: true,
        }));

        let killed = AtomicBool::new(false);
        let outcome = terminate_if_verified(&expected, &probe, 2_000, |_pid| {
            killed.store(true, Ordering::SeqCst);
            Ok::<(), &'static str>(())
        })?;

        assert!(killed.load(Ordering::SeqCst));
        assert_eq!(outcome, TerminateOutcome::Signaled { pid: 7777 });
        Ok(())
    }
}
