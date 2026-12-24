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
        created_at_os_ms: None,
        creation_token: None,
    };
    let probe = MockProbe(ObservedProcess {
        pid: 12345,
        started_at_ms: 99_000,
        command_fingerprint: ProcessIdentity::fingerprint_command("other", &[]),
        alive: true,
        created_at_os_ms: None,
        creation_token: None,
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

    // F-02 / P1-05: 4 threads racing `save_atomic` at the SAME generation (0) on a new
    // record must admit exactly 1 creator and reject all conflicting same-gen overwrites.
    let barrier_save = Arc::new(std::sync::Barrier::new(4));
    let mut handles = Vec::new();
    for worker_idx in 0..4u64 {
        let store_clone = store.clone();
        let b = Arc::clone(&barrier_save);
        handles.push(thread::spawn(move || -> std::result::Result<(), String> {
            b.wait();
            let rec = JobRecord::new("shared-job", JobState::Running, 256, 100 + worker_idx);
            store_clone
                .save_atomic(&rec)
                .map(|_| ())
                .map_err(|e| e.to_string())
        }));
    }

    let mut save_ok = 0usize;
    let mut save_err = 0usize;
    for h in handles {
        match h.join() {
            Ok(Ok(())) => save_ok += 1,
            Ok(Err(_)) => save_err += 1,
            Err(_) => {
                return Err(agent_harness::error::HarnessError::InvalidInput(
                    "concurrent worker thread panicked".to_string(),
                ));
            }
        }
    }
    assert_eq!(
        save_ok, 1,
        "exactly one creator wins generation 0; err={save_err}"
    );
    assert_eq!(save_err, 3);

    let loaded = store.load("shared-job")?;
    assert!(loaded.is_some());
    if let Some(rec) = loaded {
        assert!(rec.verify_digest());
    }

    let first = store.idempotent_cleanup("shared-job", JobState::Succeeded, "done", 999, &[])?;
    let second = store.idempotent_cleanup("shared-job", JobState::Succeeded, "done", 1000, &[])?;
    assert_eq!(first, CleanupOutcome::Cleaned { removed_files: 0 });
    assert_eq!(second, CleanupOutcome::AlreadyClean);

    // P1-04 / P1-05: 4 concurrent threads updating one record via `update_locked`
    // must preserve every increment (`generation == 40`, zero lost updates) and
    // reject stale CAS writes.
    let mut cas_handles = Vec::new();
    for worker_idx in 0..4u64 {
        let store_clone = store.clone();
        cas_handles.push(thread::spawn(move || -> Result<()> {
            for step in 0..10u64 {
                let ts = 1_000 + worker_idx * 100 + step;
                let _ = store_clone.update_locked("shared-cas-job", ts, |rec| {
                    rec.state = JobState::Running;
                    rec.requested_mem_mb += 1;
                    rec.updated_at_ms = ts;
                })?;
            }
            Ok(())
        }));
    }
    for h in cas_handles {
        match h.join() {
            Ok(inner) => inner?,
            Err(_) => {
                return Err(agent_harness::error::HarnessError::InvalidInput(
                    "concurrent CAS worker thread panicked".to_string(),
                ));
            }
        }
    }
    let cas_loaded = store.load("shared-cas-job")?;
    assert!(cas_loaded.is_some());
    if let Some(mut rec) = cas_loaded {
        assert_eq!(rec.generation, 40);
        assert_eq!(rec.requested_mem_mb, 40);
        assert!(rec.verify_digest());
        // Stale CAS write against expected_generation=0 must fail closed.
        assert!(store.save_cas(0, &mut rec).is_err());
    }

    // P1-07: locked admission across siblings honors persisted `Running` reservations.
    let sup = Supervisor::new(store.clone());
    let snap = MemorySnapshot {
        total_mb: 4_096,
        free_mb: 900,
        safety_floor_mb: 512,
    };
    let active_dir = temp_test_dir("concurrent-admit-lock");
    let active_store = StateStore::new(&active_dir)?;
    let sup_locked = Supervisor::new(active_store.clone());
    let ready1 = active_dir.join("job1.ready");
    let hold1 = active_dir.join("job1.hold");
    fs::write(&hold1, b"hold\n")
        .map_err(|e| agent_harness::error::HarnessError::InvalidInput(e.to_string()))?;
    let mut spec1 = RunSpec::new(
        "locked-job-1",
        probe_bin(),
        vec![
            "probe-child".to_string(),
            "--ready-file".to_string(),
            ready1.to_string_lossy().into_owned(),
            "--hold-until-removed".to_string(),
            hold1.to_string_lossy().into_owned(),
        ],
    );
    spec1.requested_mem_mb = 256;
    spec1.wall_timeout_ms = 60_000;
    spec1.idle_timeout_ms = 60_000;

    let mut spec2 = RunSpec::new(
        "locked-job-2",
        probe_bin(),
        vec![
            "probe-child".to_string(),
            "--sleep-ms".to_string(),
            "10".to_string(),
        ],
    );
    spec2.requested_mem_mb = 256;

    let sup_bg = sup_locked.clone();
    let h1 =
        thread::spawn(move || sup_bg.admit_and_run_locked(&snap, &[], &spec1, &SystemClock, None));
    // Deterministic handshake (§5 / P2-01): wait until child 1 wrote `ready1` AND persisted Running reservation;
    // child 1 stays alive deterministically until `hold1` is explicitly removed.
    let mut saw_running = false;
    for _ in 0..500 {
        if ready1.exists() && !active_store.active_reservations()?.is_empty() {
            saw_running = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        saw_running,
        "expected first admitted job to signal readiness and persist active reservation"
    );
    let second_res = sup_locked.admit_and_run_locked(&snap, &[], &spec2, &SystemClock, None)?;
    assert!(
        matches!(second_res, Err(AdmissionDecision::Queue { deficit_mb: 124, .. })),
        "sibling job must queue while active Running reservation leaves only 132MB headroom: {second_res:?}"
    );
    fs::remove_file(&hold1).map_err(|e| {
        agent_harness::error::HarnessError::InvalidInput(format!("remove hold1: {e}"))
    })?;
    let first_outcome = match h1.join() {
        Ok(res) => res?,
        Err(_) => {
            return Err(agent_harness::error::HarnessError::InvalidInput(
                "background admit_and_run_locked panicked".to_string(),
            ));
        }
    }
    .map_err(|dec| {
        agent_harness::error::HarnessError::InvalidInput(format!("locked-job-1 denied: {dec:?}"))
    })?;
    assert_eq!(first_outcome.record.state, JobState::Succeeded);
    assert_eq!(first_outcome.record.exit_code, Some(0));
    assert!(first_outcome.reaped);

    // §5 test 5: True simultaneous pre-persistence race (Barrier-synchronized before ANY Running
    // record exists on disk). With 388MB headroom, two 256MB jobs enter `admit_and_run_locked`
    // at the same instant: exactly ONE admits and holds via `race_hold` until the SECOND returns
    // `Queue`, then completes Succeeded + reaped cleanly with zero timeout race.
    let race_dir = temp_test_dir("concurrent-admit-barrier");
    let race_store = StateStore::new(&race_dir)?;
    let sup_race = Supervisor::new(race_store);
    let race_hold = race_dir.join("race.hold");
    fs::write(&race_hold, b"hold\n")
        .map_err(|e| agent_harness::error::HarnessError::InvalidInput(e.to_string()))?;
    let race_barrier = Arc::new(std::sync::Barrier::new(2));
    let (res_tx, res_rx) = std::sync::mpsc::channel();
    let mut r_handles = Vec::new();
    for idx in 1..=2 {
        let sup_c = sup_race.clone();
        let rb = Arc::clone(&race_barrier);
        let tx = res_tx.clone();
        let mut rspec = RunSpec::new(
            format!("race-job-{idx}"),
            probe_bin(),
            vec![
                "probe-child".to_string(),
                "--hold-until-removed".to_string(),
                race_hold.to_string_lossy().into_owned(),
            ],
        );
        rspec.requested_mem_mb = 256;
        rspec.wall_timeout_ms = 60_000;
        rspec.idle_timeout_ms = 60_000;
        r_handles.push(thread::spawn(move || {
            rb.wait();
            let out = sup_c.admit_and_run_locked(&snap, &[], &rspec, &SystemClock, None);
            let _ = tx.send(out);
        }));
    }
    drop(res_tx);
    let first_racer = res_rx.recv_timeout(Duration::from_secs(5)).map_err(|e| {
        agent_harness::error::HarnessError::InvalidInput(format!("race loser timeout: {e}"))
    })??;
    assert!(
        matches!(first_racer, Err(AdmissionDecision::Queue { .. })),
        "first racer to finish while winner holds `race_hold` must Queue: {first_racer:?}"
    );
    fs::remove_file(&race_hold).map_err(|e| {
        agent_harness::error::HarnessError::InvalidInput(format!("remove race_hold: {e}"))
    })?;
    let winner_outcome = res_rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|e| {
            agent_harness::error::HarnessError::InvalidInput(format!("race winner timeout: {e}"))
        })??
        .map_err(|dec| {
            agent_harness::error::HarnessError::InvalidInput(format!("race winner denied: {dec:?}"))
        })?;
    assert_eq!(winner_outcome.record.state, JobState::Succeeded);
    assert_eq!(winner_outcome.record.exit_code, Some(0));
    assert!(winner_outcome.reaped);
    for rh in r_handles {
        let _ = rh.join();
    }
    let _ = fs::remove_dir_all(&race_dir);

    drop(sup);
    let _ = fs::remove_dir_all(&active_dir);
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
