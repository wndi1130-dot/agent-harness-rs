//! Integration tests exercising real OS child processes, timeout reaping,
//! Unicode/spaced paths, concurrent atomic state writes, and PID identity checks.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use agent_harness::clock::{FakeClock, SystemClock};
use agent_harness::error::Result;
use agent_harness::supervisor::admission::{AdmissionDecision, MemorySnapshot, RunningReservation};
use agent_harness::supervisor::identity::{
    ObservedProcess, ProcessIdentity, ProcessProbe, TerminateOutcome,
};
use agent_harness::supervisor::runner::{run_supervised, RunSpec};
use agent_harness::supervisor::state::{CleanupOutcome, JobRecord, JobState, StateStore};
use agent_harness::supervisor::Supervisor;

fn probe_bin() -> String {
    env!("CARGO_BIN_EXE_agent-harness").to_string()
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("agent-harness-it-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn real_child_succeeds_and_captures_stdout_with_unicode_and_spaces_path() -> Result<()> {
    // Failure-path requirement [Q2]/[E16]: test Korean + spaces directory paths.
    let dir = temp_test_dir("한글 공백 경로");
    let store = StateStore::new(&dir)?;

    let mut spec = RunSpec::new(
        "job-unicode-ok",
        probe_bin(),
        vec![
            "probe-child".to_string(),
            "--stdout".to_string(),
            "hello-from-supervised-child".to_string(),
            "--exit-code".to_string(),
            "0".to_string(),
        ],
    );
    spec.cwd = Some(dir.clone());
    spec.wall_timeout_ms = 5_000;
    spec.idle_timeout_ms = 2_000;

    let outcome = run_supervised(&spec, &store, &SystemClock, None)?;
    assert_eq!(outcome.record.state, JobState::Succeeded);
    assert_eq!(outcome.record.exit_code, Some(0));
    assert!(outcome.reaped);
    assert!(outcome.stdout.contains("hello-from-supervised-child"));

    let reloaded = store.load("job-unicode-ok")?;
    assert!(reloaded.is_some());
    if let Some(rec) = reloaded {
        assert_eq!(rec.state, JobState::Succeeded);
        assert!(rec.verify_digest());
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn real_child_wall_clock_timeout_reaps_process_cleanly() -> Result<()> {
    let dir = temp_test_dir("wall-timeout");
    let store = StateStore::new(&dir)?;

    let mut spec = RunSpec::new(
        "job-wall-timeout",
        probe_bin(),
        vec![
            "probe-child".to_string(),
            "--heartbeat-ms".to_string(),
            "20".to_string(),
            "--sleep-ms".to_string(),
            "10000".to_string(),
        ],
    );
    spec.wall_timeout_ms = 120;
    spec.idle_timeout_ms = 2_000;
    spec.poll_interval_ms = 10;

    let outcome = run_supervised(&spec, &store, &SystemClock, None)?;
    assert_eq!(outcome.record.state, JobState::TimedOut);
    assert!(outcome.reaped);
    assert!(outcome.duration_ms < 2_000);
    assert!(outcome
        .record
        .termination_reason
        .as_deref()
        .unwrap_or("")
        .contains("wall-clock"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn real_child_idle_timeout_reaps_silent_hung_process() -> Result<()> {
    let dir = temp_test_dir("idle-timeout");
    let store = StateStore::new(&dir)?;

    let mut spec = RunSpec::new(
        "job-idle-timeout",
        probe_bin(),
        vec![
            "probe-child".to_string(),
            "--sleep-ms".to_string(),
            "10000".to_string(),
        ],
    );
    spec.wall_timeout_ms = 5_000;
    spec.idle_timeout_ms = 100;
    spec.poll_interval_ms = 10;

    let outcome = run_supervised(&spec, &store, &SystemClock, None)?;
    assert_eq!(outcome.record.state, JobState::TimedOut);
    assert!(outcome.reaped);
    assert!(outcome.duration_ms < 1_500);
    assert!(outcome
        .record
        .termination_reason
        .as_deref()
        .unwrap_or("")
        .contains("idle-output"));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn real_child_external_cancellation_reaps_immediately() -> Result<()> {
    let dir = temp_test_dir("cancel");
    let store = StateStore::new(&dir)?;

    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel);
    let trigger_thread = thread::spawn(move || {
        thread::sleep(Duration::from_millis(80));
        cancel_trigger.store(true, Ordering::SeqCst);
    });

    let mut spec = RunSpec::new(
        "job-cancel",
        probe_bin(),
        vec![
            "probe-child".to_string(),
            "--sleep-ms".to_string(),
            "10000".to_string(),
        ],
    );
    spec.wall_timeout_ms = 5_000;
    spec.idle_timeout_ms = 5_000;
    spec.poll_interval_ms = 10;

    let outcome = run_supervised(&spec, &store, &SystemClock, Some(cancel))?;
    let _ = trigger_thread.join();

    assert_eq!(outcome.record.state, JobState::Cancelled);
    assert!(outcome.reaped);
    assert!(outcome.duration_ms < 2_000);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn supervisor_queues_when_ram_tight_and_refuses_pid_reuse_kill() -> Result<()> {
    struct MockProbe(ObservedProcess);
    impl ProcessProbe for MockProbe {
        fn inspect(&self, _pid: u32) -> Option<ObservedProcess> {
            Some(self.0.clone())
        }
    }

    let dir = temp_test_dir("ram-and-pid");
    let store = StateStore::new(&dir)?;
    let sup = Supervisor::new(store.clone());
    let clock = FakeClock::new(10_000);

    let tight_snap = MemorySnapshot {
        total_mb: 32_768,
        free_mb: 2_000,
        safety_floor_mb: 1_500,
    };
    let running = vec![RunningReservation {
        job_id: "existing".to_string(),
        reserved_mb: 1_000,
        current_rss_mb: 400,
    }];
    let mut spec = RunSpec::new("queued-job", probe_bin(), vec!["version".to_string()]);
    spec.requested_mem_mb = 512;

    let decision = sup.admit_and_run(&tight_snap, &running, &spec, &clock, None)?;
    assert!(matches!(decision, Err(AdmissionDecision::Queue { .. })));

    let queued_rec = store.load("queued-job")?;
    assert_eq!(queued_rec.map(|r| r.state), Some(JobState::Queued));

    let expected = ProcessIdentity {
        pid: 12345,
        started_at_ms: 5_000,
        command_fingerprint: ProcessIdentity::fingerprint_command("worker", &[]),
        job_id: "stale-job".to_string(),
    };
    let probe = MockProbe(ObservedProcess {
        pid: 12345,
        started_at_ms: 99_000,
        command_fingerprint: ProcessIdentity::fingerprint_command("other", &[]),
        alive: true,
    });

    let mut killed = false;
    let term = sup.reconcile_and_terminate(&expected, &probe, &clock, |_| {
        killed = true;
        Ok(())
    })?;
    assert!(!killed);
    assert!(matches!(term, TerminateOutcome::RefusedPidReused { .. }));

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn concurrent_atomic_state_writes_preserve_valid_json_and_idempotency() -> Result<()> {
    let dir = temp_test_dir("concurrent-state");
    let store = StateStore::new(&dir)?;

    let mut handles = Vec::new();
    for worker_idx in 0..4u64 {
        let store_clone = store.clone();
        handles.push(thread::spawn(move || -> Result<()> {
            for step in 0..10u64 {
                let rec = JobRecord::new(
                    "shared-job",
                    JobState::Running,
                    256,
                    worker_idx * 100 + step,
                );
                store_clone.save_atomic(&rec)?;
            }
            Ok(())
        }));
    }

    for h in handles {
        if let Ok(inner) = h.join() {
            inner?;
        }
    }

    let loaded = store.load("shared-job")?;
    assert!(loaded.is_some());
    if let Some(rec) = loaded {
        assert!(rec.verify_digest());
    }

    let first = store.idempotent_cleanup("shared-job", JobState::Succeeded, "done", 999, &[])?;
    let second = store.idempotent_cleanup("shared-job", JobState::Succeeded, "done", 1000, &[])?;
    assert_eq!(first, CleanupOutcome::Cleaned { removed_files: 0 });
    assert_eq!(second, CleanupOutcome::AlreadyClean);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
