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
    terminate_if_verified, ProcessIdentity, ProcessProbe, TerminateOutcome,
};
use crate::supervisor::runner::{run_supervised, RunOutcome, RunSpec};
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

    /// Executes `spec` if RAM admission passes; otherwise persists a `Queued` or `Failed` record.
    pub fn admit_and_run(
        &self,
        snapshot: &MemorySnapshot,
        running: &[RunningReservation],
        spec: &RunSpec,
        clock: &dyn Clock,
        cancel_flag: Option<Arc<AtomicBool>>,
    ) -> Result<std::result::Result<RunOutcome, AdmissionDecision>> {
        let req = JobRequest {
            job_id: spec.job_id.clone(),
            requested_mem_mb: spec.requested_mem_mb,
        };
        let decision = self.check_admission(snapshot, &req, running);
        match decision {
            AdmissionDecision::Admit { .. } => {
                let outcome = run_supervised(spec, &self.store, clock, cancel_flag)?;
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
                Ok(Err(decision))
            }
        }
    }

    /// Safely terminates a previously recorded process only after verifying PID,
    /// start time, and command fingerprint against `probe`.
    ///
    /// On PID reuse, refuses to signal and atomically reconciles the persisted
    /// record to [`JobState::StalePidReconciled`].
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
                JobState::Succeeded,
                "process already exited prior to termination check".to_string(),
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
        };

        let _ = self
            .store
            .idempotent_cleanup(&expected.job_id, next_state, reason, now_ms, &[])?;

        Ok(outcome)
    }
}
