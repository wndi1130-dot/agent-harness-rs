//! Process lifecycle supervisor combining RAM admission control, PID+start-time
//! identity verification, bounded timeout racing, and atomic state persistence.

pub mod admission;
pub mod identity;
pub mod runner;
pub mod state;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use crate::clock::Clock;
use crate::error::Result;
use crate::supervisor::admission::{
    evaluate_admission, AdmissionDecision, JobRequest, MemorySnapshot, RunningReservation,
};
use crate::supervisor::identity::{
    terminate_if_verified, terminate_os_process_verified, verify_process_identity, IdentityVerdict,
    ProcessIdentity, ProcessProbe, TerminateOutcome,
};
use crate::supervisor::runner::{run_supervised_with_admission_lock, RunOutcome, RunSpec};
use crate::supervisor::state::{JobRecord, JobState, StateStore};

/// High-level facade coordinating admission, execution, verified kill, and state persistence.
#[derive(Debug, Clone)]
pub struct Supervisor {
    store: StateStore,
    clock_skew_tolerance_ms: u64,
}

impl Supervisor {
    /// Creates a new [`Supervisor`] backed by `store`.
    pub const fn new(store: StateStore) -> Self {
        Self {
            store,
            clock_skew_tolerance_ms: 2_000,
        }
    }

    /// Returns the backing atomic [`StateStore`].
    pub const fn store(&self) -> &StateStore {
        &self.store
    }

    /// Evaluates whether a job should be admitted, queued, or rejected given current RAM headroom.
    pub fn check_admission(
        &self,
        snapshot: &MemorySnapshot,
        request: &JobRequest,
        running: &[RunningReservation],
    ) -> AdmissionDecision {
        evaluate_admission(snapshot, request, running)
    }

    /// Executes `spec` if RAM admission passes under the store admission lock and
    /// merged active reservations; otherwise persists a `Queued` or `Failed` record (`P1-07`).
    pub fn admit_and_run(
        &self,
        snapshot: &MemorySnapshot,
        running: &[RunningReservation],
        spec: &RunSpec,
        clock: &dyn Clock,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<std::result::Result<RunOutcome, AdmissionDecision>> {
        self.admit_and_run_locked(snapshot, running, spec, clock, cancel_flag)
    }

    /// Acquires the persisted state-store admission lock BEFORE sampling host RAM and
    /// evaluating active reservations, preventing lock-wait snapshot staleness (`P1-07`).
    pub fn admit_and_run_sampled<F>(
        &self,
        sample_snapshot: F,
        extra_running: &[RunningReservation],
        spec: &RunSpec,
        clock: &dyn Clock,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<std::result::Result<RunOutcome, AdmissionDecision>>
    where
        F: FnOnce() -> Result<MemorySnapshot>,
    {
        let admission_lock = self.store.acquire_admission_lock()?;
        let snapshot = sample_snapshot()?;
        self.admit_with_lock(
            admission_lock,
            &snapshot,
            extra_running,
            spec,
            clock,
            cancel_flag,
        )
    }

    /// Acquires the persisted state-store admission lock, merges active
    /// on-disk `Running` (and unreaped) reservations with `extra_running`, evaluates admission,
    /// and executes `spec` if admitted (`P1-07`).
    ///
    /// Keeps the lock across spawn + initial `Running` CAS persistence so sibling
    /// processes cannot race past headroom checks, then releases it while the child executes.
    pub fn admit_and_run_locked(
        &self,
        snapshot: &MemorySnapshot,
        extra_running: &[RunningReservation],
        spec: &RunSpec,
        clock: &dyn Clock,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<std::result::Result<RunOutcome, AdmissionDecision>> {
        let admission_lock = self.store.acquire_admission_lock()?;
        self.admit_with_lock(
            admission_lock,
            snapshot,
            extra_running,
            spec,
            clock,
            cancel_flag,
        )
    }

    fn admit_with_lock(
        &self,
        admission_lock: crate::supervisor::state::StateLockGuard,
        snapshot: &MemorySnapshot,
        extra_running: &[RunningReservation],
        spec: &RunSpec,
        clock: &dyn Clock,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<std::result::Result<RunOutcome, AdmissionDecision>> {
        let mut combined = self.store.active_reservations()?;
        for extra in extra_running {
            if let Some(existing) = combined.iter_mut().find(|r| r.job_id == extra.job_id) {
                existing.reserved_mb = existing.reserved_mb.max(extra.reserved_mb);
                existing.current_rss_mb = existing.current_rss_mb.max(extra.current_rss_mb);
            } else {
                combined.push(extra.clone());
            }
        }

        let req = JobRequest {
            job_id: spec.job_id.clone(),
            requested_mem_mb: spec.requested_mem_mb,
        };
        let decision = self.check_admission(snapshot, &req, &combined);
        match decision {
            AdmissionDecision::Admit { .. } => {
                let outcome = run_supervised_with_admission_lock(
                    spec,
                    &self.store,
                    clock,
                    cancel_flag,
                    Some(admission_lock),
                )?;
                Ok(Ok(outcome))
            }
            AdmissionDecision::Queue { ref reason, .. } => {
                let mut rec = JobRecord::new(
                    &spec.job_id,
                    JobState::Queued,
                    spec.requested_mem_mb,
                    clock.now_ms(),
                );
                rec.termination_reason = Some(reason.clone());
                self.store.save_atomic(&rec)?;
                drop(admission_lock);
                Ok(Err(decision))
            }
            AdmissionDecision::Reject { ref reason } => {
                let mut rec = JobRecord::new(
                    &spec.job_id,
                    JobState::Failed,
                    spec.requested_mem_mb,
                    clock.now_ms(),
                );
                rec.termination_reason = Some(reason.clone());
                self.store.save_atomic(&rec)?;
                drop(admission_lock);
                Ok(Err(decision))
            }
        }
    }

    /// Safely terminates a previously recorded process only after verifying PID,
    /// start time, creation metadata, and command fingerprint against `probe`.
    ///
    /// On PID reuse, refuses to signal and atomically reconciles the persisted
    /// record to [`JobState::StalePidReconciled`]. On insufficient identity
    /// (`TerminateOutcome::RefusedInsufficientIdentity`), refuses to signal and
    /// leaves persisted job state untouched rather than falsely marking it terminal.
    pub fn reconcile_and_terminate<F>(
        &self,
        expected: &ProcessIdentity,
        probe: &dyn ProcessProbe,
        clock: &dyn Clock,
        signal_fn: F,
    ) -> Result<TerminateOutcome>
    where
        F: FnOnce(u32) -> Result<()>,
    {
        let outcome =
            terminate_if_verified(expected, probe, self.clock_skew_tolerance_ms, signal_fn)?;
        let now_ms = clock.now_ms();

        let (next_state, reason) = match &outcome {
            TerminateOutcome::Signaled { pid } => (
                JobState::Cancelled,
                format!("terminated verified process pid={pid}"),
            ),
            TerminateOutcome::AlreadyExited => (
                JobState::Failed,
                "process already exited with unknown exit code prior to termination check"
                    .to_string(),
            ),
            TerminateOutcome::RefusedPidReused {
                observed_started_at_ms,
            } => (
                JobState::StalePidReconciled,
                format!(
                    "refused kill on reused pid={} (expected start={}, observed={})",
                    expected.pid, expected.started_at_ms, observed_started_at_ms
                ),
            ),
            TerminateOutcome::RefusedInsufficientIdentity { .. } => {
                return Ok(outcome);
            }
        };

        let _ = self
            .store
            .idempotent_cleanup(&expected.job_id, next_state, reason, now_ms, &[])?;

        Ok(outcome)
    }

    /// Reconciles and terminates an OS process using handle-bound verification
    /// ([`terminate_os_process_verified`]) rather than bare numeric PID signaling (`P1-02`).
    pub fn reconcile_and_terminate_os(
        &self,
        expected: &ProcessIdentity,
        probe: &dyn ProcessProbe,
        clock: &dyn Clock,
    ) -> Result<TerminateOutcome> {
        let pre = probe.inspect(expected.pid);
        let outcome =
            match verify_process_identity(expected, pre.as_ref(), self.clock_skew_tolerance_ms) {
                IdentityVerdict::Matched => terminate_os_process_verified(expected)
                    .map_err(crate::error::HarnessError::Process)?,
                IdentityVerdict::NotRunning => TerminateOutcome::AlreadyExited,
                IdentityVerdict::PidReused {
                    observed_started_at_ms,
                    ..
                } => TerminateOutcome::RefusedPidReused {
                    observed_started_at_ms,
                },
                IdentityVerdict::InsufficientIdentity { reason } => {
                    TerminateOutcome::RefusedInsufficientIdentity { reason }
                }
            };

        let now_ms = clock.now_ms();
        let (next_state, reason) = match &outcome {
            TerminateOutcome::Signaled { pid } => (
                JobState::Cancelled,
                format!("terminated verified OS handle pid={pid}"),
            ),
            TerminateOutcome::AlreadyExited => (
                JobState::Failed,
                "process already exited with unknown exit code prior to OS handle termination check"
                    .to_string(),
            ),
            TerminateOutcome::RefusedPidReused {
                observed_started_at_ms,
            } => (
                JobState::StalePidReconciled,
                format!(
                    "refused OS kill on reused pid={} (expected start={}, observed={})",
                    expected.pid, expected.started_at_ms, observed_started_at_ms
                ),
            ),
            TerminateOutcome::RefusedInsufficientIdentity { .. } => {
                return Ok(outcome);
            }
        };

        let _ = self
            .store
            .idempotent_cleanup(&expected.job_id, next_state, reason, now_ms, &[])?;

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use std::path::Path;
    use std::sync::atomic::Ordering;

    #[test]
    fn admit_and_run_sampled_holds_admission_lock_before_sampling() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-sup-sampled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = StateStore::new(&dir)?;
        let sup = Supervisor::new(store);
        let (program, args) = if cfg!(windows) {
            (
                "cmd".to_string(),
                vec!["/c".to_string(), "exit".to_string(), "0".to_string()],
            )
        } else {
            (
                "sh".to_string(),
                vec!["-c".to_string(), "exit 0".to_string()],
            )
        };
        let mut spec = RunSpec::new("job-sampled-lock", program, args);
        spec.requested_mem_mb = 128;
        spec.wall_timeout_ms = 5_000;
        spec.idle_timeout_ms = 5_000;
        spec.max_output_bytes = 16 * 1024;
        let clock = FakeClock::new(1_000);
        let probe_store = StateStore::new(&dir)?;
        let contender_acquired = Arc::new(AtomicBool::new(false));
        let mut waiter: Option<std::thread::JoinHandle<()>> = None;
        let res = sup.admit_and_run_sampled(
            || {
                // While inside `sample_snapshot`, the store's OS admission lock MUST already be held
                // before sampling live RAM (`P1-07`). Verify both the lock file AND mutual exclusion.
                assert!(
                    Path::new(&dir).join("_admission.os.lock").exists(),
                    "admission OS lock must be created before sampling snapshot"
                );
                let flag = Arc::clone(&contender_acquired);
                let s = probe_store.clone();
                waiter = Some(std::thread::spawn(move || {
                    if let Ok(guard) = s.acquire_admission_lock() {
                        flag.store(true, Ordering::SeqCst);
                        drop(guard);
                    }
                }));
                std::thread::sleep(std::time::Duration::from_millis(30));
                assert!(
                    !contender_acquired.load(Ordering::SeqCst),
                    "contender must remain blocked while sample_snapshot holds admission lock"
                );
                Ok(MemorySnapshot {
                    total_mb: 1024,
                    free_mb: 512,
                    safety_floor_mb: 0,
                })
            },
            &[],
            &spec,
            &clock,
            None,
        )?;
        if let Some(handle) = waiter {
            assert!(handle.join().is_ok(), "waiter thread panicked");
        }
        assert!(contender_acquired.load(Ordering::SeqCst));
        assert!(res.is_ok());
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
