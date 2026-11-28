//! Cross-platform process execution with bounded wall-clock timeout,
//! idle-output timeout, explicit cancellation, and guaranteed `kill()` + `wait()` reaping.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::clock::Clock;
use crate::error::{HarnessError, Result};
use crate::supervisor::identity::ProcessIdentity;
use crate::supervisor::state::{JobRecord, JobState, StateStore};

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
    /// Confirmed `true` once `wait()` has reaped the OS child process handle.
    pub reaped: bool,
}

enum StreamEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    StdoutClosed,
    StderrClosed,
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
    let monotonic_start = Instant::now();

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(cwd) = &spec.cwd {
        cmd.current_dir(cwd);
    }

    let mut child = match cmd.spawn() {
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

    let identity = ProcessIdentity {
        pid: child.id(),
        started_at_ms: start_epoch_ms,
        command_fingerprint: ProcessIdentity::fingerprint_command(&spec.program, &spec.args),
        job_id: spec.job_id.clone(),
    };

    let mut record = JobRecord::new(
        &spec.job_id,
        JobState::Running,
        spec.requested_mem_mb,
        start_epoch_ms,
    );
    record.identity = Some(identity);
    store.save_atomic(&record)?;

    let (tx, rx) = mpsc::channel::<StreamEvent>();

    let stdout_handle = child.stdout.take().map(|reader| {
        let tx_out = tx.clone();
        thread::spawn(move || pump_stream(reader, tx_out, false))
    });
    let stderr_handle = child.stderr.take().map(|reader| {
        let tx_err = tx.clone();
        thread::spawn(move || pump_stream(reader, tx_err, true))
    });
    drop(tx);

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut last_activity = monotonic_start;
    let poll_slice = Duration::from_millis(spec.poll_interval_ms.clamp(5, 250));
    let wall_limit = Duration::from_millis(spec.wall_timeout_ms);
    let idle_limit = Duration::from_millis(spec.idle_timeout_ms);

    let (final_state, exit_code, termination_reason) = loop {
        // Drain all currently buffered stream events without treating poll timeouts as death.
        match rx.recv_timeout(poll_slice) {
            Ok(ev) => {
                if handle_event(ev, &mut stdout_buf, &mut stderr_buf, spec.max_output_bytes) {
                    last_activity = Instant::now();
                }
                while let Ok(next_ev) = rx.try_recv() {
                    if handle_event(
                        next_ev,
                        &mut stdout_buf,
                        &mut stderr_buf,
                        spec.max_output_bytes,
                    ) {
                        last_activity = Instant::now();
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) | Err(mpsc::RecvTimeoutError::Disconnected) => {}
        }

        // Check if process exited naturally.
        match child.try_wait() {
            Ok(Some(status)) => {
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
                let _ = child.kill();
                let _ = child.wait();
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
                reap_child(&mut child);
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
            reap_child(&mut child);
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
            reap_child(&mut child);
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

    // Wait for pipe reader threads to finish draining now that the child is reaped.
    if let Some(handle) = stdout_handle {
        let _ = handle.join();
    }
    if let Some(handle) = stderr_handle {
        let _ = handle.join();
    }
    while let Ok(ev) = rx.try_recv() {
        let _ = handle_event(ev, &mut stdout_buf, &mut stderr_buf, spec.max_output_bytes);
    }

    let duration_ms = u64::try_from(monotonic_start.elapsed().as_millis()).unwrap_or(u64::MAX);
    record.state = final_state;
    record.exit_code = exit_code;
    record.termination_reason = termination_reason;
    record.updated_at_ms = clock.now_ms();
    record.cleanup_completed = true;
    store.save_atomic(&record)?;

    Ok(RunOutcome {
        record,
        stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
        stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
        duration_ms,
        reaped: true,
    })
}

fn reap_child(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn pump_stream<R: Read>(mut reader: R, tx: mpsc::Sender<StreamEvent>, is_stderr: bool) {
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

fn handle_event(
    ev: StreamEvent,
    stdout_buf: &mut Vec<u8>,
    stderr_buf: &mut Vec<u8>,
    max_bytes: usize,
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
        StreamEvent::StdoutClosed | StreamEvent::StderrClosed => false,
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
