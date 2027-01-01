//! Cross-platform process execution with bounded wall-clock timeout,
//! idle-output timeout, explicit cancellation, and guaranteed `kill()` + `wait()` reaping.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::error::{HarnessError, Result};
use crate::supervisor::identity::{os_creation_metadata, ProcessIdentity};
use crate::supervisor::state::{JobRecord, JobState, StateStore};

/// Capacity of the bounded stdout/stderr event channel.
///
/// A bounded channel provides backpressure: a child that floods output blocks its
/// pipe reader instead of growing an unbounded in-memory queue.
const STREAM_CHANNEL_CAPACITY: usize = 64;

/// Grace window granted to pipe readers to deliver trailing output after the
/// child has been reaped. If a descendant process still holds the stdout/stderr
/// handles, this bound expires and `run_supervised` returns instead of hanging.
const POST_REAP_DRAIN_GRACE: Duration = Duration::from_millis(500);

/// Specification for spawning and supervising a child process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSpec {
    /// Unique identifier for the job state record.
    pub job_id: String,
    /// Executable path or program name.
    pub program: String,
    /// Argument list passed directly to the OS (never routed through a shell).
    pub args: Vec<String>,
    /// Optional working directory.
    pub cwd: Option<PathBuf>,
    /// Memory budget reservation in MiB.
    pub requested_mem_mb: u64,
    /// Hard wall-clock deadline in milliseconds.
    pub wall_timeout_ms: u64,
    /// Maximum silence duration on stdout/stderr before declaring the process stalled.
    pub idle_timeout_ms: u64,
    /// Poll interval in milliseconds for racing exit, I/O activity, and deadlines.
    pub poll_interval_ms: u64,
    /// Maximum captured bytes per output stream to prevent unbounded memory growth.
    pub max_output_bytes: usize,
}

impl RunSpec {
    /// Creates a [`RunSpec`] with conservative production defaults.
    pub fn new(job_id: impl Into<String>, program: impl Into<String>, args: Vec<String>) -> Self {
        Self {
            job_id: job_id.into(),
            program: program.into(),
            args,
            cwd: None,
            requested_mem_mb: 256,
            wall_timeout_ms: 30_000,
            idle_timeout_ms: 15_000,
            poll_interval_ms: 15,
            max_output_bytes: 256 * 1024,
        }
    }
}

/// Complete execution outcome returned by [`run_supervised`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunOutcome {
    /// Final persisted [`JobRecord`].
    pub record: JobRecord,
    /// Captured UTF-8 stdout (lossy-decoded and bounded to `max_output_bytes`).
    pub stdout: String,
    /// Captured UTF-8 stderr (lossy-decoded and bounded to `max_output_bytes`).
    pub stderr: String,
    /// Measured monotonic duration in milliseconds.
    pub duration_ms: u64,
    /// Confirmed `true` only when `wait()` actually reaped the OS child process.
    pub reaped: bool,
}

enum StreamEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdoutClosed,
    StderrClosed,
}

/// RAII rollback guard: if anything fails after `spawn()` but before the child is
/// entrusted to the supervision loop, the child is killed and reaped on drop.
///
/// This closes the leak where `save_atomic(&record)?` returned `Err` and left an
/// untracked, still-running OS process behind.
struct ChildGuard {
    child: Child,
    armed: bool,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child, armed: true }
    }

    /// Marks the child as owned by the caller; drop no longer kills it.
    fn disarm(&mut self) {
        self.armed = false;
    }
}

const REAP_WAIT_BOUND: Duration = Duration::from_secs(2);

fn wait_child_bounded(child: &mut Child, timeout: Duration) -> std::result::Result<bool, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_status)) => return Ok(true),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Ok(false);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.child.kill();
            let _ = wait_child_bounded(&mut self.child, REAP_WAIT_BOUND);
        }
    }
}

/// Result of an explicit kill + wait cycle on a still-running child.
#[derive(Debug, Default)]
struct ReapReport {
    wait_confirmed: bool,
    kill_error: Option<String>,
    wait_error: Option<String>,
}

impl ReapReport {
    /// `true` only when the OS confirmed the child exited.
    fn succeeded(&self) -> bool {
        self.wait_confirmed
    }

    /// Human-readable detail for any kill/wait failure, if one occurred.
    fn error_detail(&self) -> Option<String> {
        match (&self.kill_error, &self.wait_error) {
            (None, None) if !self.wait_confirmed => {
                Some("child did not confirm exit within bounded reap wait".to_string())
            }
            (None, None) => None,
            (kill, wait) => {
                let mut parts = Vec::new();
                if let Some(k) = kill {
                    parts.push(format!("kill failed: {k}"));
                }
                if let Some(w) = wait {
                    parts.push(format!("wait failed: {w}"));
                }
                Some(parts.join("; "))
            }
        }
    }
}

fn reap_child(child: &mut Child) -> ReapReport {
    let mut report = ReapReport::default();
    if let Err(err) = child.kill() {
        report.kill_error = Some(err.to_string());
    }
    match wait_child_bounded(child, REAP_WAIT_BOUND) {
        Ok(confirmed) => report.wait_confirmed = confirmed,
        Err(err) => report.wait_error = Some(err),
    }
    report
}

/// Spawns a real OS child process directly (no shell), persists `Running` state
/// atomically, races process exit against wall-clock / idle timeouts and
/// cancellation, and guarantees `kill()` + `wait()` reaping on every exit path.
pub fn run_supervised(
    spec: &RunSpec,
    store: &StateStore,
    clock: &dyn Clock,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Result<RunOutcome> {
    run_supervised_with_admission_lock(spec, store, clock, cancel_flag, None)
}

/// Internal variant of [`run_supervised`] that holds an admission lock across
/// child spawn and initial `JobState::Running` persistence, then releases the
/// lock so sibling processes see the reservation while running concurrently.
pub(crate) fn run_supervised_with_admission_lock(
    spec: &RunSpec,
    store: &StateStore,
    clock: &dyn Clock,
    cancel_flag: Option<Arc<AtomicBool>>,
    mut admission_lock: Option<crate::supervisor::state::StateLockGuard>,
) -> Result<RunOutcome> {
    if spec.job_id.trim().is_empty() || spec.program.trim().is_empty() {
        return Err(HarnessError::InvalidInput(
            "job_id and program must be non-empty".to_string(),
        ));
    }
    if spec.wall_timeout_ms == 0 || spec.idle_timeout_ms == 0 {
        return Err(HarnessError::InvalidInput(
            "wall_timeout_ms and idle_timeout_ms must be greater than zero".to_string(),
        ));
    }

    let start_epoch_ms = clock.now_ms();

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &spec.cwd {
        cmd.current_dir(cwd);
    }

    let spawned = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            let mut failed = JobRecord::new(
                &spec.job_id,
                JobState::Failed,
                spec.requested_mem_mb,
                start_epoch_ms,
            );
            failed.termination_reason = Some(format!("spawn failed: {err}"));
            store.save_atomic(&failed)?;
            return Err(HarnessError::io(format!("spawn `{}`", spec.program), err));
        }
    };

    // From here on any early return unwinds through `ChildGuard::drop`, which
    // kills and reaps the freshly spawned child instead of orphaning it.
    let mut guard = ChildGuard::new(spawned);
    let pid = guard.child.id();

    // R1-10 / P1-03: bind identity to kernel-reported creation metadata captured *after* spawn.
    let (created_at_os_ms, creation_token) = os_creation_metadata(pid);
    let identity = ProcessIdentity {
        pid,
        started_at_ms: start_epoch_ms,
        command_fingerprint: ProcessIdentity::fingerprint_command(&spec.program, &spec.args),
        job_id: spec.job_id.clone(),
        created_at_os_ms,
        creation_token,
    };

    let mut record = JobRecord::new(
        &spec.job_id,
        JobState::Running,
        spec.requested_mem_mb,
        start_epoch_ms,
    );
    record.identity = Some(identity);
    store.save_cas(0, &mut record)?;
    // Reservation is now durably visible in `active_reservations()`; release the
    // admission lock so other concurrent workers can evaluate headroom or run.
    drop(admission_lock.take());
    // Start wall/idle monitoring window once process metadata + initial record are persisted
    // so slow OS creation probes do not consume timeout budget before supervision begins.
    let monotonic_start = Instant::now();

    let (tx, rx) = mpsc::sync_channel::<StreamEvent>(STREAM_CHANNEL_CAPACITY);

    let stdout_handle = guard.child.stdout.take().map(|reader| {
        let tx_out = tx.clone();
        thread::spawn(move || pump_stream(reader, tx_out, false))
    });
    let stderr_handle = guard.child.stderr.take().map(|reader| {
        let tx_err = tx.clone();
        thread::spawn(move || pump_stream(reader, tx_err, true))
    });
    drop(tx);

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut stdout_closed = stdout_handle.is_none();
    let mut stderr_closed = stderr_handle.is_none();
    let mut last_activity = monotonic_start;
    let poll_slice = Duration::from_millis(spec.poll_interval_ms.clamp(5, 250));
    let wall_limit = Duration::from_millis(spec.wall_timeout_ms);
    let idle_limit = Duration::from_millis(spec.idle_timeout_ms);

    let mut reap_report: ReapReport;
    let (final_state, exit_code, mut termination_reason) = loop {
        // A single blocking `recv_timeout` races stream events against the poll
        // slice; there is no busy-spin over `try_recv`.
        match rx.recv_timeout(poll_slice) {
            Ok(ev) => {
                if handle_event(
                    ev,
                    &mut stdout_buf,
                    &mut stderr_buf,
                    spec.max_output_bytes,
                    &mut stdout_closed,
                    &mut stderr_closed,
                ) {
                    last_activity = Instant::now();
                }
                // Drain only what is already queued; a bounded number of
                // non-blocking receives keeps latency predictable.
                for _ in 0..STREAM_CHANNEL_CAPACITY {
                    match rx.try_recv() {
                        Ok(next_ev) => {
                            if handle_event(
                                next_ev,
                                &mut stdout_buf,
                                &mut stderr_buf,
                                spec.max_output_bytes,
                                &mut stdout_closed,
                                &mut stderr_closed,
                            ) {
                                last_activity = Instant::now();
                            }
                        }
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => break,
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                // Both pipe writers exited while the child is still shutting down;
                // sleep cleanly for one poll interval so we never busy-spin at 100% CPU (P2-02).
                thread::sleep(poll_slice);
            }
        }

        // Check if process exited naturally.
        match guard.child.try_wait() {
            Ok(Some(status)) => {
                // `try_wait` returning a status reaped the child and confirmed exit.
                reap_report = ReapReport {
                    wait_confirmed: true,
                    ..ReapReport::default()
                };
                let code = status.code();
                let state = if status.success() {
                    JobState::Succeeded
                } else {
                    JobState::Failed
                };
                let reason = if status.success() {
                    None
                } else {
                    Some(format!("exited with status {status}"))
                };
                break (state, code, reason);
            }
            Ok(None) => {}
            Err(err) => {
                reap_report = reap_child(&mut guard.child);
                break (
                    JobState::Failed,
                    None,
                    Some(format!("try_wait failed: {err}")),
                );
            }
        }

        // Check cancellation flag.
        if let Some(flag) = &cancel_flag {
            if flag.load(Ordering::SeqCst) {
                reap_report = reap_child(&mut guard.child);
                break (
                    JobState::Cancelled,
                    None,
                    Some("cancelled by caller".to_string()),
                );
            }
        }

        let now = Instant::now();
        let wall_elapsed = now.saturating_duration_since(monotonic_start);
        if wall_elapsed >= wall_limit {
            reap_report = reap_child(&mut guard.child);
            break (
                JobState::TimedOut,
                None,
                Some(format!(
                    "wall-clock timeout exceeded ({} ms >= {} ms)",
                    wall_elapsed.as_millis(),
                    spec.wall_timeout_ms
                )),
            );
        }

        let idle_elapsed = now.saturating_duration_since(last_activity);
        if idle_elapsed >= idle_limit {
            reap_report = reap_child(&mut guard.child);
            break (
                JobState::TimedOut,
                None,
                Some(format!(
                    "idle-output timeout exceeded ({} ms >= {} ms)",
                    idle_elapsed.as_millis(),
                    spec.idle_timeout_ms
                )),
            );
        }
    };

    // All terminal child kill/wait attempts execute explicitly and capture their outcome in
    // `reap_report`; normal return disarms `ChildGuard` so `Drop` never runs an untracked retry (`R4-04`).
    if !reap_report.succeeded() {
        let retry = reap_child(&mut guard.child);
        if retry.succeeded() {
            reap_report.wait_confirmed = true;
        } else {
            if reap_report.kill_error.is_none() {
                reap_report.kill_error = retry.kill_error;
            }
            if reap_report.wait_error.is_none() {
                reap_report.wait_error = retry.wait_error;
            }
        }
    }
    guard.disarm();
    drop(guard);

    // R1-12: surface kill()/wait() failures instead of silently reporting success.
    if let Some(detail) = reap_report.error_detail() {
        termination_reason = Some(match termination_reason {
            Some(reason) => format!("{reason}; {detail}"),
            None => detail,
        });
    }

    // Drain trailing output for a bounded window. Never join the reader threads
    // unconditionally: a descendant process can keep the pipe handles open, and a
    // blocking `join()` would hang the timeout return indefinitely.
    let drain_deadline = Instant::now() + POST_REAP_DRAIN_GRACE;
    loop {
        let remaining = drain_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining.min(Duration::from_millis(50))) {
            Ok(ev) => {
                let _ = handle_event(
                    ev,
                    &mut stdout_buf,
                    &mut stderr_buf,
                    spec.max_output_bytes,
                    &mut stdout_closed,
                    &mut stderr_closed,
                );
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if stdout_closed && stderr_closed {
                    break;
                }
            }
        }
        if stdout_closed && stderr_closed {
            break;
        }
    }

    // Join closed pipe readers under a short bounded wait (P2-01).
    let join_bounded = |handle: Option<thread::JoinHandle<()>>, closed: bool| {
        if !closed {
            return;
        }
        if let Some(h) = handle {
            let (jtx, jrx) = mpsc::sync_channel(1);
            let _ = thread::spawn(move || {
                let _ = h.join();
                let _ = jtx.send(());
            });
            let _ = jrx.recv_timeout(Duration::from_millis(200));
        }
    };
    join_bounded(stdout_handle, stdout_closed);
    join_bounded(stderr_handle, stderr_closed);

    let duration_ms = u64::try_from(monotonic_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let reaped = reap_report.succeeded();
    let expected_gen = record.generation;
    record.state = final_state;
    record.exit_code = exit_code;
    record.termination_reason = termination_reason;
    record.updated_at_ms = clock.now_ms();
    record.cleanup_completed = reaped;
    store.save_cas(expected_gen, &mut record)?;

    Ok(RunOutcome {
        record,
        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
        duration_ms,
        reaped,
    })
}

fn pump_stream<R: Read>(mut reader: R, tx: mpsc::SyncSender<StreamEvent>, is_stderr: bool) {
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => {
                let _ = tx.send(if is_stderr {
                    StreamEvent::StderrClosed
                } else {
                    StreamEvent::StdoutClosed
                });
                break;
            }
            Ok(n) => {
                let data = chunk[..n].to_vec();
                let ev = if is_stderr {
                    StreamEvent::Stderr(data)
                } else {
                    StreamEvent::Stdout(data)
                };
                if tx.send(ev).is_err() {
                    break;
                }
            }
            Err(_) => {
                let _ = tx.send(if is_stderr {
                    StreamEvent::StderrClosed
                } else {
                    StreamEvent::StdoutClosed
                });
                break;
            }
        }
    }
}

/// Handles one stream event. Returns `true` when bytes arrived (activity).
fn handle_event(
    ev: StreamEvent,
    stdout_buf: &mut Vec<u8>,
    stderr_buf: &mut Vec<u8>,
    max_bytes: usize,
    stdout_closed: &mut bool,
    stderr_closed: &mut bool,
) -> bool {
    match ev {
        StreamEvent::Stdout(bytes) => {
            append_bounded(stdout_buf, &bytes, max_bytes);
            true
        }
        StreamEvent::Stderr(bytes) => {
            append_bounded(stderr_buf, &bytes, max_bytes);
            true
        }
        StreamEvent::StdoutClosed => {
            *stdout_closed = true;
            false
        }
        StreamEvent::StderrClosed => {
            *stderr_closed = true;
            false
        }
    }
}

fn append_bounded(target: &mut Vec<u8>, incoming: &[u8], max_bytes: usize) {
    if target.len() >= max_bytes {
        return;
    }
    let remaining = max_bytes.saturating_sub(target.len());
    let take = remaining.min(incoming.len());
    target.extend_from_slice(&incoming[..take]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::SystemClock;

    fn temp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ah-runner-{tag}-{}", std::process::id()))
    }

    #[test]
    fn invalid_spec_is_rejected_before_spawn() -> Result<()> {
        let dir = temp_dir("invalid");
        let store = StateStore::new(&dir)?;
        let mut spec = RunSpec::new("job", "definitely-not-a-real-program", Vec::new());
        spec.wall_timeout_ms = 0;
        assert!(matches!(
            run_supervised(&spec, &store, &SystemClock, None),
            Err(HarnessError::InvalidInput(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    /// Lifetime of the sleeper child in the rollback test. Waiting it out is the
    /// failure the test looks for, so the limit below is derived from it.
    const ROLLBACK_CHILD_SECS: u64 = 60;

    fn assert_rollback_kills_after_spawn(job_id: &str) {
        // The probe binary is unavailable in unit tests, so use the OS `sleep`
        // equivalent available on this host; skip when neither exists.
        let lifetime = ROLLBACK_CHILD_SECS.to_string();
        let (program, args) = if cfg!(windows) {
            (
                "ping",
                vec!["-n".to_string(), lifetime, "127.0.0.1".to_string()],
            )
        } else {
            ("sleep", vec![lifetime])
        };

        let dir = temp_dir("rollback");
        let Ok(store) = StateStore::new(&dir) else {
            return;
        };
        let spec = RunSpec::new(job_id, program, args);
        let started = Instant::now();
        let result = run_supervised(&spec, &store, &SystemClock, None);
        // The post-spawn `save_atomic` fails (traversal id); the RAII guard must
        // kill + reap the child so this returns promptly instead of orphaning it
        // and waiting out the child's lifetime. The elapsed time also covers the OS
        // creation probe, which starts PowerShell on Windows and can take several
        // seconds on a busy machine, so the limit is half that lifetime.
        assert!(result.is_err(), "expected save failure for `{job_id}`");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(ROLLBACK_CHILD_SECS / 2),
            "rollback for `{job_id}` took {elapsed:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_job_id_after_spawn_does_not_leave_a_running_child() {
        assert_rollback_kills_after_spawn("bad/../id");
    }

    #[test]
    fn child_guard_drop_reaps_spawned_child_and_leaves_no_live_os_process() -> Result<()> {
        let (program, args) = if cfg!(windows) {
            (
                "ping",
                vec!["-n".to_string(), "30".to_string(), "127.0.0.1".to_string()],
            )
        } else {
            ("sleep", vec!["30".to_string()])
        };
        let spawned = Command::new(program)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| HarnessError::io("spawn sleeper for guard drop test", e))?;
        let pid = spawned.id();
        let guard = ChildGuard::new(spawned);
        let t0 = Instant::now();
        drop(guard);
        assert!(t0.elapsed() < Duration::from_secs(5));
        #[cfg(windows)]
        {
            let probe_script = format!(
                "try {{ $null = [System.Diagnostics.Process]::GetProcessById({pid}); Write-Output 'ALIVE' }} \
                 catch [System.ArgumentException] {{ Write-Output 'GONE' }} \
                 catch {{ Write-Output 'ERR' }}"
            );
            let out = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", &probe_script])
                .output()
                .map_err(|e| HarnessError::io("probe child exit", e))?;
            assert!(out.status.success(), "OS process probe command failed");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "GONE",
                "killed child pid {pid} must be explicitly confirmed GONE in OS"
            );
        }
        #[cfg(target_os = "linux")]
        {
            assert!(
                !std::path::Path::new(&format!("/proc/{pid}")).exists(),
                "killed child pid {pid} must no longer exist in /proc"
            );
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            let out = Command::new("ps")
                .args(["-p", &pid.to_string(), "-o", "pid="])
                .output()
                .map_err(|e| HarnessError::io("probe unix child exit via ps", e))?;
            assert!(
                !out.status.success() || String::from_utf8_lossy(&out.stdout).trim().is_empty(),
                "killed child pid {pid} must no longer exist in process table"
            );
        }
        Ok(())
    }
}
