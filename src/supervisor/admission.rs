//! Memory-headroom admission control for worker spawning.
//!
//! Prevents OOM spirals and runaway helper-process leaks by checking current free
//! RAM against both the requested job's budget and the unrealized growth headroom
//! of all currently running jobs.

use serde::{Deserialize, Serialize};

/// Point-in-time memory snapshot of the host machine in MiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemorySnapshot {
    /// Total installed physical RAM in MiB.
    pub total_mb: u64,
    /// Currently available (free + reclaimable) RAM in MiB.
    pub free_mb: u64,
    /// Minimum safety reserve that must stay free at all times in MiB.
    pub safety_floor_mb: u64,
}

/// Memory reservation held by an already running worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunningReservation {
    /// Unique identifier of the active worker.
    pub job_id: String,
    /// Peak RAM budget reserved when the worker was admitted (MiB).
    pub reserved_mb: u64,
    /// Current measured resident set size (MiB).
    pub current_rss_mb: u64,
}

impl RunningReservation {
    /// Returns how much additional RAM this running worker may still grow into.
    pub const fn unrealized_growth_mb(&self) -> u64 {
        self.reserved_mb.saturating_sub(self.current_rss_mb)
    }
}

/// Resource admission request for a pending worker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRequest {
    /// Unique job identifier.
    pub job_id: String,
    /// Peak RAM budget requested by this worker (MiB).
    pub requested_mem_mb: u64,
}

/// Pure deterministic decision produced by [`evaluate_admission`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum AdmissionDecision {
    /// Host has sufficient headroom; spawn immediately.
    Admit {
        /// Projected free RAM after accounting for the new job and running headroom.
        projected_free_after_mb: u64,
    },
    /// Temporarily queue until running workers finish and release headroom.
    Queue {
        /// Additional MiB required before this job can start.
        deficit_mb: u64,
        /// Sum of unrealized growth across currently running jobs.
        running_growth_headroom_mb: u64,
        /// Human-readable explanation.
        reason: String,
    },
    /// Permanently reject because the request can never fit on this host.
    Reject {
        /// Human-readable explanation.
        reason: String,
    },
}

/// Pure admission evaluator.
///
/// A job is admitted if and only if:
/// `free_mb >= requested_mem_mb + sum(max(0, reserved_mb - current_rss_mb)) + safety_floor_mb`.
pub fn evaluate_admission(
    snapshot: &MemorySnapshot,
    request: &JobRequest,
    running: &[RunningReservation],
) -> AdmissionDecision {
    if request.job_id.trim().is_empty() {
        return AdmissionDecision::Reject {
            reason: "job_id must not be empty".to_string(),
        };
    }

    if request.requested_mem_mb == 0 {
        return AdmissionDecision::Reject {
            reason: "requested_mem_mb must be greater than zero".to_string(),
        };
    }

    if snapshot.total_mb == 0 || snapshot.free_mb > snapshot.total_mb {
        return AdmissionDecision::Reject {
            reason: format!(
                "invalid host memory snapshot (free {} MiB, total {} MiB)",
                snapshot.free_mb, snapshot.total_mb
            ),
        };
    }

    let Some(min_host_required) = request
        .requested_mem_mb
        .checked_add(snapshot.safety_floor_mb)
    else {
        return AdmissionDecision::Reject {
            reason: "requested_mem_mb + safety_floor_mb overflowed u64".to_string(),
        };
    };
    if min_host_required > snapshot.total_mb {
        return AdmissionDecision::Reject {
            reason: format!(
                "requested {} MiB + safety floor {} MiB exceeds total host RAM ({} MiB)",
                request.requested_mem_mb, snapshot.safety_floor_mb, snapshot.total_mb
            ),
        };
    }

    let mut running_growth_headroom_mb = 0u64;
    for res in running {
        let Some(sum) = running_growth_headroom_mb.checked_add(res.unrealized_growth_mb()) else {
            return AdmissionDecision::Reject {
                reason: "running memory headroom overflowed u64".to_string(),
            };
        };
        running_growth_headroom_mb = sum;
    }

    let Some(total_needed_mb) = min_host_required.checked_add(running_growth_headroom_mb) else {
        return AdmissionDecision::Reject {
            reason: "total required memory overflowed u64".to_string(),
        };
    };

    if snapshot.free_mb >= total_needed_mb {
        AdmissionDecision::Admit {
            projected_free_after_mb: snapshot.free_mb.saturating_sub(
                request
                    .requested_mem_mb
                    .saturating_add(running_growth_headroom_mb),
            ),
        }
    } else {
        let deficit_mb = total_needed_mb.saturating_sub(snapshot.free_mb);
        AdmissionDecision::Queue {
            deficit_mb,
            running_growth_headroom_mb,
            reason: format!(
                "queued `{}`: free {} MiB < needed {} MiB (request {} + running growth {} + floor {})",
                request.job_id,
                snapshot.free_mb,
                total_needed_mb,
                request.requested_mem_mb,
                running_growth_headroom_mb,
                snapshot.safety_floor_mb
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queues_when_running_growth_headroom_consumes_free_ram() {
        let snap = MemorySnapshot {
            total_mb: 32_768,
            free_mb: 4_096,
            safety_floor_mb: 1_536,
        };
        let running = vec![RunningReservation {
            job_id: "w-1".to_string(),
            reserved_mb: 2_048,
            current_rss_mb: 512,
        }];
        let req = JobRequest {
            job_id: "w-2".to_string(),
            requested_mem_mb: 1_536,
        };

        // Required: 1536 (req) + 1536 (growth) + 1536 (floor) = 4608 > 4096 free.
        assert!(matches!(
            evaluate_admission(&snap, &req, &running),
            AdmissionDecision::Queue {
                deficit_mb: 512,
                running_growth_headroom_mb: 1_536,
                ..
            }
        ));
    }

    #[test]
    fn admits_when_headroom_fits_and_rejects_impossible_request() {
        let snap = MemorySnapshot {
            total_mb: 16_384,
            free_mb: 6_000,
            safety_floor_mb: 1_024,
        };
        let ok_req = JobRequest {
            job_id: "w-ok".to_string(),
            requested_mem_mb: 2_048,
        };
        assert_eq!(
            evaluate_admission(&snap, &ok_req, &[]),
            AdmissionDecision::Admit {
                projected_free_after_mb: 3_952
            }
        );

        let huge_req = JobRequest {
            job_id: "w-huge".to_string(),
            requested_mem_mb: 20_000,
        };
        assert!(matches!(
            evaluate_admission(&snap, &huge_req, &[]),
            AdmissionDecision::Reject { .. }
        ));
    }
}
