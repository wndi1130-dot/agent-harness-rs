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
    /// OS-reported process creation timestamp (ms since Unix epoch), captured
    /// *after* spawn from kernel process metadata rather than from the local
    /// wall clock. `None` on platforms where it cannot be obtained without FFI.
    #[serde(default)]
    pub created_at_os_ms: Option<u64>,
    /// Opaque OS creation token (e.g. Linux `/proc/<pid>/stat` starttime ticks).
    ///
    /// When both sides carry a token it is compared for exact equality, which is
    /// immune to wall-clock jumps and spawn skew.
    #[serde(default)]
    pub creation_token: Option<String>,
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
    /// Observed OS creation token, when the probe can obtain one.
    #[serde(default)]
    pub creation_token: Option<String>,
    /// Observed OS creation timestamp (ms since Unix epoch), when available.
    #[serde(default)]
    pub created_at_os_ms: Option<u64>,
}

/// Injectable OS process inspection boundary for unit tests and platform adapters.
pub trait ProcessProbe: Send + Sync {
    /// Looks up live process metadata for `pid`, or `None` if no process exists.
    fn inspect(&self, pid: u32) -> Option<ObservedProcess>;

    /// Returns the OS creation token for `pid` if the platform exposes one.
    ///
    /// The default implementation returns `None`, which keeps deterministic test
    /// probes working unchanged.
    fn creation_token(&self, _pid: u32) -> Option<String> {
        None
    }
}

/// Queries OS-reported `(created_at_os_ms, creation_token)` for `pid` when supported.
///
/// - **Linux**: parses `/proc/<pid>/stat` `starttime` ticks (`linux-proc-starttime:<ticks>`)
///   and derives epoch ms via `/proc/stat` `btime` (`sysconf` tick fallback 100 Hz).
/// - **Windows**: opens a kernel handle via `[System.Diagnostics.Process]::GetProcessById`
///   returning `win-filetime-utc:<ticks>` and Unix epoch ms from `StartTime.ToFileTimeUtc()`.
/// - Returns `(None, None)` if the process does not exist or OS metadata is unavailable,
///   causing [`verify_process_identity`] to refuse force-kills fail-closed (`P1-03`).
pub fn os_creation_metadata(pid: u32) -> (Option<u64>, Option<String>) {
    #[cfg(target_os = "linux")]
    {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return (None, None);
        };
        let Some((_, tail)) = stat.rsplit_once(')') else {
            return (None, None);
        };
        let Some(starttime) = tail
            .split_whitespace()
            .nth(19)
            .and_then(|s| s.parse::<u64>().ok())
        else {
            return (None, None);
        };
        let Ok(raw_boot) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") else {
            return (None, None);
        };
        let boot_id = raw_boot.trim();
        if boot_id.is_empty() {
            return (None, None);
        }
        let token = format!("linux-proc-starttime:{boot_id}:{starttime}");
        let created_ms = std::fs::read_to_string("/proc/stat").ok().and_then(|raw| {
            let btime_sec = raw
                .lines()
                .find_map(|line| line.strip_prefix("btime "))
                .and_then(|s| s.trim().parse::<u64>().ok())?;
            Some(
                btime_sec
                    .saturating_mul(1000)
                    .saturating_add(starttime.saturating_mul(10)),
            )
        });
        (created_ms, Some(token))
    }
    #[cfg(windows)]
    {
        let script = format!(
            "try {{ $p = [System.Diagnostics.Process]::GetProcessById({pid}); \
             Write-Output $p.StartTime.ToFileTimeUtc() }} catch {{ exit 1 }}"
        );
        let Ok(out) = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        else {
            return (None, None);
        };
        if !out.status.success() {
            return (None, None);
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let Ok(ticks) = stdout.trim().parse::<u64>() else {
            return (None, None);
        };
        const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
        let os_ms = ticks
            .checked_sub(FILETIME_UNIX_EPOCH_TICKS)
            .map(|delta| delta / 10_000);
        (os_ms, Some(format!("win-filetime-utc:{ticks}")))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        (None, None)
    }
}

/// Reads the OS kernel creation token for `pid`, if available (`P1-03`).
pub fn os_creation_token(pid: u32) -> Option<String> {
    os_creation_metadata(pid).1
}

/// Strict OS liveness check distinguishing dead processes from probe errors (`P2-11`, `R4-01`, `R4-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsLiveness {
    /// Kernel probe confirmed the same process identity is still alive.
    AliveMatched,
    /// Kernel probe confirmed the process exited or PID was recycled to another process.
    ExitedOrReplaced,
    /// Expected identity lacked strong OS creation fields while PID remained alive (fail-closed, `R4-10`).
    InsufficientIdentity(String),
    /// OS query failed (never conflated with process exit).
    ProbeUnavailable(String),
}

/// Shared strict strong-token-first liveness rule across all OS backends (`R4-01`, `R4-10`).
///
/// When `expected.creation_token` is present, a matching `created_at_os_ms` timestamp
/// NEVER overrides a creation-token mismatch or a missing live creation token probe.
pub(crate) fn compare_os_liveness_fields(
    expected: &ProcessIdentity,
    obs_os: Option<u64>,
    obs_tok: Option<&str>,
) -> OsLiveness {
    if let Some(exp_tok) = expected.creation_token.as_deref() {
        return match obs_tok {
            Some(ot) if ot == exp_tok => OsLiveness::AliveMatched,
            Some(_) => OsLiveness::ExitedOrReplaced,
            None => OsLiveness::ProbeUnavailable(
                "expected strong creation_token present, but OS creation token probe unavailable"
                    .to_string(),
            ),
        };
    }

    match (expected.created_at_os_ms, obs_os) {
        (Some(exp_os), Some(oo)) => {
            if exp_os == oo {
                OsLiveness::AliveMatched
            } else {
                OsLiveness::ExitedOrReplaced
            }
        }
        (Some(_), None) => OsLiveness::ProbeUnavailable(
            "expected created_at_os_ms present, but OS creation timestamp unavailable".to_string(),
        ),
        (None, _) => OsLiveness::InsufficientIdentity(
            "process PID still alive, but expected identity lacks both creation_token and created_at_os_ms"
                .to_string(),
        ),
    }
}

/// Checks whether the exact `expected` process is still alive without conflating
/// probe errors or unreadable OS state with process exit (`P2-11`, `R4-01`, `R4-10`).
pub fn verify_process_still_alive_strict(expected: &ProcessIdentity) -> OsLiveness {
    #[cfg(target_os = "linux")]
    {
        let stat_path = format!("/proc/{}/stat", expected.pid);
        match std::fs::read_to_string(&stat_path) {
            Ok(_) => {
                let (obs_os, obs_tok) = os_creation_metadata(expected.pid);
                compare_os_liveness_fields(expected, obs_os, obs_tok.as_deref())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => OsLiveness::ExitedOrReplaced,
            Err(e) => OsLiveness::ProbeUnavailable(e.to_string()),
        }
    }
    #[cfg(windows)]
    {
        let script = format!(
            "try {{ $p = [System.Diagnostics.Process]::GetProcessById({pid}); \
             Write-Output $p.StartTime.ToFileTimeUtc() }} \
             catch [System.ArgumentException] {{ Write-Output 'GONE' }} \
             catch {{ Write-Output \"ERR:$($_.Exception.Message)\" }}",
            pid = expected.pid
        );
        let Ok(out) = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .output()
        else {
            return OsLiveness::ProbeUnavailable("failed to invoke powershell probe".to_string());
        };
        if !out.status.success() {
            return OsLiveness::ProbeUnavailable(format!(
                "powershell exited {:?}",
                out.status.code()
            ));
        }
        let reply = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if reply == "GONE" {
            return OsLiveness::ExitedOrReplaced;
        }
        if let Some(err) = reply.strip_prefix("ERR:") {
            return OsLiveness::ProbeUnavailable(err.to_string());
        }
        let Ok(ticks) = reply.parse::<u64>() else {
            return OsLiveness::ProbeUnavailable(format!("unexpected probe output `{reply}`"));
        };
        let obs_tok = format!("win-filetime-utc:{ticks}");
        const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;
        let obs_os = ticks
            .checked_sub(FILETIME_UNIX_EPOCH_TICKS)
            .map(|d| d / 10_000);
        compare_os_liveness_fields(expected, obs_os, Some(&obs_tok))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = expected;
        OsLiveness::ProbeUnavailable("strict OS liveness probe unsupported on platform".to_string())
    }
}

/// Opens the kernel process handle for `expected.pid` on Windows, verifies its
/// kernel `StartTime.ToFileTimeUtc()` matches `expected` on that ALREADY-OPEN
/// handle, and terminates that same kernel object (zero PID-reuse gap, zero-unsafe).
#[cfg(windows)]
pub fn terminate_os_process_verified(
    expected: &ProcessIdentity,
) -> std::result::Result<TerminateOutcome, String> {
    let expected_token = match (&expected.creation_token, expected.created_at_os_ms) {
        (Some(tok), _) if tok.starts_with("win-filetime-utc:") => {
            let digits = tok.trim_start_matches("win-filetime-utc:");
            if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
                return Ok(TerminateOutcome::RefusedInsufficientIdentity {
                    reason: "malformed Windows creation token digits".to_string(),
                });
            }
            digits.to_string()
        }
        _ => {
            return Ok(TerminateOutcome::RefusedInsufficientIdentity {
                reason: "missing strong OS creation token for Windows kernel kill verification"
                    .to_string(),
            });
        }
    };
    let script = format!(
        "try {{ $p = [System.Diagnostics.Process]::GetProcessById({pid}); }} \
         catch [System.ArgumentException] {{ Write-Output 'GONE'; exit 0 }} \
         catch {{ Write-Output 'UNPROVEN'; exit 0 }}; \
         try {{ $null = $p.Handle; $t = $p.StartTime.ToFileTimeUtc().ToString() }} \
         catch {{ if ($p.HasExited) {{ Write-Output 'GONE' }} else {{ Write-Output 'UNPROVEN' }}; exit 0 }}; \
         if ($t -ne '{expected_token}') {{ Write-Output \"REUSED:$t\"; exit 0 }}; \
         try {{ $p.Kill(); $null = $p.WaitForExit(3000); if ($p.HasExited) {{ Write-Output 'KILLED' }} else {{ Write-Output 'UNREAPED' }} }} \
         catch {{ if ($p.HasExited) {{ Write-Output 'GONE' }} else {{ Write-Output \"KILLERR:$($_.Exception.Message)\" }} }}",
        pid = expected.pid
    );
    let out = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| format!("verified handle kill failed to launch: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "verified handle kill exited {:?}: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let reply = String::from_utf8_lossy(&out.stdout).trim().to_string();
    match reply.as_str() {
        "GONE" => Ok(TerminateOutcome::AlreadyExited),
        "KILLED" => Ok(TerminateOutcome::Signaled { pid: expected.pid }),
        "UNPROVEN" => Ok(TerminateOutcome::RefusedInsufficientIdentity {
            reason: "Windows process kernel handle or creation time unavailable".to_string(),
        }),
        "UNREAPED" => Err(format!(
            "verified handle kill signaled pid {} but exit was not confirmed within 3000ms",
            expected.pid
        )),
        other if other.starts_with("KILLERR:") => Err(format!(
            "verified handle kill failed for pid {}: {}",
            expected.pid,
            other.trim_start_matches("KILLERR:")
        )),
        other if other.starts_with("REUSED:") => {
            let obs_ticks = other
                .trim_start_matches("REUSED:")
                .parse::<u64>()
                .unwrap_or(0);
            Ok(TerminateOutcome::RefusedPidReused {
                observed_started_at_ms: obs_ticks,
            })
        }
        other => Err(format!("unexpected handle-kill probe output: `{other}`")),
    }
}

/// Fail-closed non-Windows fallback for handle-bound OS termination (`F-01`):
/// refuses numeric PID signaling rather than failing compilation or risking PID reuse.
#[cfg(not(windows))]
pub fn terminate_os_process_verified(
    expected: &ProcessIdentity,
) -> std::result::Result<TerminateOutcome, String> {
    let _ = expected;
    Ok(TerminateOutcome::RefusedInsufficientIdentity {
        reason: "handle-pinned OS termination without PID-reuse window is only available on Windows in zero-unsafe builds".to_string(),
    })
}

/// Deterministic verdict returned by [`verify_process_identity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum IdentityVerdict {
    /// Observed PID, command fingerprint, and strong OS creation identity all match: safe to signal.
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
    /// Strong OS creation identity (`creation_token` or `created_at_os_ms`) is absent on
    /// either side: fail closed and refuse force-kill instead of falling back to wall-clock tolerance.
    InsufficientIdentity {
        /// Diagnostic rationale for refusing force termination.
        reason: String,
    },
}

/// Pure identity comparison between an expected [`ProcessIdentity`] and an
/// optional [`ObservedProcess`] snapshot.
///
/// Requires a matching strong OS identity (`creation_token` or `created_at_os_ms`)
/// on BOTH sides; weak wall-clock comparisons alone are always rejected (`P1-03`).
pub fn verify_process_identity(
    expected: &ProcessIdentity,
    observed: Option<&ObservedProcess>,
    _clock_skew_tolerance_ms: u64,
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

    if proc_info.command_fingerprint != expected.command_fingerprint {
        return IdentityVerdict::PidReused {
            observed_started_at_ms: proc_info.started_at_ms,
            observed_command_fingerprint: proc_info.command_fingerprint.clone(),
        };
    }

    match compare_os_liveness_fields(
        expected,
        proc_info.created_at_os_ms,
        proc_info.creation_token.as_deref(),
    ) {
        OsLiveness::AliveMatched => IdentityVerdict::Matched,
        OsLiveness::ExitedOrReplaced => IdentityVerdict::PidReused {
            observed_started_at_ms: proc_info.started_at_ms,
            observed_command_fingerprint: proc_info.command_fingerprint.clone(),
        },
        OsLiveness::InsufficientIdentity(reason) | OsLiveness::ProbeUnavailable(reason) => {
            IdentityVerdict::InsufficientIdentity { reason }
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
    /// Strong OS identity was unavailable on expected/observed process; kill refused fail-closed.
    RefusedInsufficientIdentity {
        /// Human-readable reason.
        reason: String,
    },
}

/// Verifies process identity via `probe` before invoking `signal_fn`.
///
/// `signal_fn` is guaranteed NOT to run unless [`verify_process_identity`] returns
/// [`IdentityVerdict::Matched`] BOTH before and during the immediate pre-signal
/// re-check against `expected` (`P1-02`, `P1-03`).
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
            let recheck = probe.inspect(expected.pid);
            match verify_process_identity(expected, recheck.as_ref(), clock_skew_tolerance_ms) {
                IdentityVerdict::Matched => {
                    if let (Some(exp_tok), Some(probe_tok)) =
                        (&expected.creation_token, probe.creation_token(expected.pid))
                    {
                        if exp_tok != &probe_tok {
                            let obs_ms = recheck.as_ref().map(|r| r.started_at_ms).unwrap_or(0);
                            return Ok(TerminateOutcome::RefusedPidReused {
                                observed_started_at_ms: obs_ms,
                            });
                        }
                    }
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
                IdentityVerdict::InsufficientIdentity { reason } => {
                    Ok(TerminateOutcome::RefusedInsufficientIdentity { reason })
                }
            }
        }
        IdentityVerdict::NotRunning => Ok(TerminateOutcome::AlreadyExited),
        IdentityVerdict::PidReused {
            observed_started_at_ms,
            ..
        } => Ok(TerminateOutcome::RefusedPidReused {
            observed_started_at_ms,
        }),
        IdentityVerdict::InsufficientIdentity { reason } => {
            Ok(TerminateOutcome::RefusedInsufficientIdentity { reason })
        }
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
            created_at_os_ms: None,
            creation_token: None,
        };

        let probe = StaticProbe(Some(ObservedProcess {
            pid: 4242,
            started_at_ms: 250_000,
            command_fingerprint: fp_unrelated,
            alive: true,
            creation_token: None,
            created_at_os_ms: None,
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
            created_at_os_ms: Some(100_000),
            creation_token: Some("win-filetime-utc:133000000000000000".to_string()),
        };
        let probe = StaticProbe(Some(ObservedProcess {
            pid: 7777,
            started_at_ms: 100_250,
            command_fingerprint: fp.clone(),
            alive: true,
            creation_token: Some("win-filetime-utc:133000000000000000".to_string()),
            created_at_os_ms: Some(100_000),
        }));

        let killed = AtomicBool::new(false);
        let outcome = terminate_if_verified(&expected, &probe, 2_000, |_pid| {
            killed.store(true, Ordering::SeqCst);
            Ok::<(), &'static str>(())
        })?;

        assert!(killed.load(Ordering::SeqCst));
        assert_eq!(outcome, TerminateOutcome::Signaled { pid: 7777 });

        // P1-03: Weak identity (neither creation_token nor created_at_os_ms) refuses kill.
        let weak_expected = ProcessIdentity {
            created_at_os_ms: None,
            creation_token: None,
            ..expected
        };
        let weak_probe = StaticProbe(Some(ObservedProcess {
            pid: 7777,
            started_at_ms: 100_000,
            command_fingerprint: fp,
            alive: true,
            creation_token: None,
            created_at_os_ms: None,
        }));
        let weak_killed = AtomicBool::new(false);
        let weak_out = terminate_if_verified(&weak_expected, &weak_probe, 2_000, |_pid| {
            weak_killed.store(true, Ordering::SeqCst);
            Ok::<(), &'static str>(())
        })?;
        assert!(!weak_killed.load(Ordering::SeqCst));
        assert!(matches!(
            weak_out,
            TerminateOutcome::RefusedInsufficientIdentity { .. }
        ));
        Ok(())
    }

    #[test]
    fn os_creation_token_recheck_compares_against_expected_identity(
    ) -> std::result::Result<(), &'static str> {
        // P1-02: probe.creation_token matches `again` yet BOTH differ from `expected`: must refuse.
        struct SpoofingProbe(ObservedProcess);
        impl ProcessProbe for SpoofingProbe {
            fn inspect(&self, _pid: u32) -> Option<ObservedProcess> {
                Some(self.0.clone())
            }
            fn creation_token(&self, _pid: u32) -> Option<String> {
                Some("new-recycled-token".to_string())
            }
        }
        let fp = ProcessIdentity::fingerprint_command("agent-worker", &[]);
        let expected = ProcessIdentity {
            pid: 8888,
            started_at_ms: 1_000,
            command_fingerprint: fp.clone(),
            job_id: "job-spoof".to_string(),
            created_at_os_ms: Some(1_000),
            creation_token: Some("expected-original-token".to_string()),
        };
        let probe = SpoofingProbe(ObservedProcess {
            pid: 8888,
            started_at_ms: 1_000,
            command_fingerprint: fp,
            alive: true,
            creation_token: Some("new-recycled-token".to_string()),
            created_at_os_ms: Some(1_000),
        });
        let killed = AtomicBool::new(false);
        let outcome = terminate_if_verified(&expected, &probe, 2_000, |_| {
            killed.store(true, Ordering::SeqCst);
            Ok::<(), &'static str>(())
        })?;
        assert!(!killed.load(Ordering::SeqCst));
        assert!(matches!(outcome, TerminateOutcome::RefusedPidReused { .. }));
        Ok(())
    }

    #[test]
    fn os_creation_token_dominates_wall_clock_skew() -> std::result::Result<(), &'static str> {
        // Same PID, wildly different wall-clock timestamps (far beyond the 2000ms
        // tolerance), but identical kernel creation tokens: this IS our process.
        let fp = ProcessIdentity::fingerprint_command("agent-worker", &[]);
        let expected = ProcessIdentity {
            pid: 5555,
            started_at_ms: 1_000,
            command_fingerprint: fp.clone(),
            job_id: "job-3".to_string(),
            created_at_os_ms: None,
            creation_token: Some("linux-proc-starttime:424242".to_string()),
        };
        let observed = ObservedProcess {
            pid: 5555,
            started_at_ms: 999_999,
            command_fingerprint: fp,
            alive: true,
            creation_token: Some("linux-proc-starttime:424242".to_string()),
            created_at_os_ms: None,
        };
        assert_eq!(
            verify_process_identity(&expected, Some(&observed), 2_000),
            IdentityVerdict::Matched
        );

        // A different token on a recycled PID is always refused.
        let recycled = ObservedProcess {
            creation_token: Some("linux-proc-starttime:777777".to_string()),
            ..observed
        };
        assert!(matches!(
            verify_process_identity(&expected, Some(&recycled), 2_000),
            IdentityVerdict::PidReused { .. }
        ));

        // R4-01: a creation_token mismatch NEVER downgrades to timestamp equality in either checker.
        let mismatched_tok_matching_os = ProcessIdentity {
            pid: 5555,
            started_at_ms: 1_000,
            command_fingerprint: expected.command_fingerprint.clone(),
            job_id: "job-r4-01".to_string(),
            created_at_os_ms: Some(12_345),
            creation_token: Some("expected-tok-a".to_string()),
        };
        assert_eq!(
            compare_os_liveness_fields(
                &mismatched_tok_matching_os,
                Some(12_345),
                Some("obs-tok-b")
            ),
            OsLiveness::ExitedOrReplaced
        );
        assert!(matches!(
            compare_os_liveness_fields(&mismatched_tok_matching_os, Some(12_345), None),
            OsLiveness::ProbeUnavailable(_)
        ));
        let obs_no_tok = ObservedProcess {
            pid: 5555,
            started_at_ms: 1_000,
            command_fingerprint: expected.command_fingerprint.clone(),
            alive: true,
            creation_token: None,
            created_at_os_ms: Some(12_345),
        };
        assert!(matches!(
            verify_process_identity(&mismatched_tok_matching_os, Some(&obs_no_tok), 2_000),
            IdentityVerdict::InsufficientIdentity { .. }
        ));

        // R4-10: a live PID with absent creation_token + created_at_os_ms MUST fail closed
        // as InsufficientIdentity, NEVER ExitedOrReplaced.
        let missing_identity_self = ProcessIdentity {
            pid: std::process::id(),
            started_at_ms: 1,
            command_fingerprint: "self".to_string(),
            job_id: "job-r4-10".to_string(),
            created_at_os_ms: None,
            creation_token: None,
        };
        assert!(matches!(
            verify_process_still_alive_strict(&missing_identity_self),
            OsLiveness::InsufficientIdentity(_) | OsLiveness::ProbeUnavailable(_)
        ));
        assert!(!matches!(
            verify_process_still_alive_strict(&missing_identity_self),
            OsLiveness::ExitedOrReplaced
        ));
        Ok(())
    }
}
