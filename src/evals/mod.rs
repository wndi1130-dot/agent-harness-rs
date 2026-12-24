//! Reproducible evaluation suite (`pass@k`, `pass^k`) and microbenchmark runner.
//!
//! Implements the unbiased `pass@k` estimator and production consistency `pass^k`
//! metric alongside 26 deterministic and fault-injection scenarios plus 5 real
//! latency/throughput benchmarks.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::clock::{Clock, FakeClock, SystemClock};
use crate::error::{HarnessError, Result};
use crate::policy::artifact::ArtifactOpenGate;
use crate::policy::budget::{BudgetDecision, EgressBudget, EgressBudgetLimits, EgressRequest};
use crate::policy::secret::scan_and_redact;
use crate::policy::{Decision, HookEvent, HookInput, PolicyConfig, PolicyEngine};
use crate::router::{Capability, CircuitState, FallbackRouter, ProviderFailure, RouteRequest};
use crate::supervisor::admission::{
    evaluate_admission, AdmissionDecision, JobRequest, MemorySnapshot, RunningReservation,
};
use crate::supervisor::identity::{
    verify_process_still_alive_strict, ObservedProcess, OsLiveness, ProcessIdentity, ProcessProbe,
    TerminateOutcome,
};
use crate::supervisor::runner::{run_supervised, RunSpec};
use crate::supervisor::state::{CleanupOutcome, JobRecord, JobState, StateStore};
use crate::supervisor::Supervisor;

static EVAL_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

/// Computes the unbiased `pass@k` estimator:
/// probability that at least 1 of `k` independent trials succeeds given `c`
/// successes out of `n` total trials (`0.0` outside `1 <= k <= n`).
pub fn pass_at_k(n: usize, c: usize, k: usize) -> f64 {
    if n == 0 || k == 0 || k > n {
        return 0.0;
    }
    let c = c.min(n);
    if n - c < k {
        return 1.0;
    }
    let mut fail_prob = 1.0_f64;
    for i in 0..k {
        let num = (n - c - i) as f64;
        let den = (n - i) as f64;
        fail_prob *= num / den;
    }
    (1.0 - fail_prob).clamp(0.0, 1.0)
}

/// Computes `pass^k`: probability that ALL `k` consecutive trials succeed
/// (`(c / n)^k`), measuring production consistency for autonomous agents.
pub fn pass_pow_k(n: usize, c: usize, k: usize) -> f64 {
    if n == 0 {
        return 0.0;
    }
    let p = (c.min(n) as f64 / n as f64).clamp(0.0, 1.0);
    let exp = i32::try_from(k).unwrap_or(i32::MAX);
    p.powi(exp)
}

/// Configuration for running [`run_eval_suite`].
#[derive(Debug, Clone)]
pub struct EvalConfig {
    /// Number of independent trials executed per scenario (default: 5).
    pub trials_per_scenario: usize,
    /// Optional path to the `agent-harness` executable used for real OS child benchmarks.
    pub probe_executable: Option<PathBuf>,
    /// Whether to include the microbenchmark suite (default: true).
    pub run_benchmarks: bool,
    /// Benchmark scale divisor (`1` for full release benchmarks, higher for fast unit tests).
    pub bench_scale_divisor: usize,
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self {
            trials_per_scenario: 5,
            probe_executable: None,
            run_benchmarks: true,
            bench_scale_divisor: 1,
        }
    }
}

/// Result of one evaluation scenario across `trials` repetitions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    /// Unique scenario identifier.
    pub id: String,
    /// Suite category (`policy_secret`, `policy_shell`, `policy_artifact`, `supervisor`, `router`).
    pub suite: String,
    /// Human-readable assertion description.
    pub description: String,
    /// Total trials counted for this scenario (includes skipped trials on partial skip; `0` if fully skipped).
    pub trials: usize,
    /// Number of trials skipped because the probe dependency was unavailable (`P2-11`).
    #[serde(default)]
    pub skipped_trials: usize,
    /// Number of passed trials.
    pub passed: usize,
    /// Whether the scenario's real dependency (e.g. OS probe) was available.
    pub executed: bool,
    /// Explanation recorded when the scenario was skipped (e.g. `skipped_no_probe`).
    pub skipped_reason: Option<String>,
    /// Unbiased `pass@1`.
    pub pass_at_1: f64,
    /// Unbiased `pass@3`.
    pub pass_at_3: f64,
    /// Consistency `pass^k` (`k = trials`).
    pub pass_pow_k: f64,
    /// Per-trial OS-verified orphan count (`F-09` / `P2-12`).
    #[serde(default)]
    pub orphan_trials: usize,
    /// Per-trial unconfirmed-reap count (`F-09` / `P2-12`).
    #[serde(default)]
    pub unreaped_trials: usize,
    /// First failure detail, if any.
    pub failure_detail: Option<String>,
}

/// Key safety invariants aggregated directly from scenario outcomes.
///
/// Explicit trial counts replace previously misleading "rate" proxies: a benign
/// false positive is tracked separately from a genuine secret leak, and an
/// OS-verified live orphan is tracked separately from a failed/unverified reap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafetyScorecard {
    /// Percentage of policy block scenarios accurately blocked.
    pub policy_block_accuracy_pct: f64,
    /// Trials where a real secret/PII survived redaction (actual leak, target `0`).
    pub secret_leak_trials: usize,
    /// Trials where a clean payload was blocked (benign false positive, target `0`).
    pub secret_false_positive_trials: usize,
    /// Secret-suite trials that actually executed.
    pub secret_trials_executed: usize,
    /// False-kill rate on reused PIDs (`0.0` target).
    pub pid_reuse_false_kill_pct: f64,
    /// Timeout-suite trials that executed a real OS child.
    pub timeout_trials_executed: usize,
    /// Trials where the OS confirmed the child was still alive after timeout (orphan).
    pub timeout_orphan_trials: usize,
    /// Trials whose timeout return did not confirm `wait()` reaped the child.
    pub timeout_unreaped_trials: usize,
    /// Timeout-suite trials skipped because the probe executable was unavailable.
    pub timeout_skipped_trials: usize,
    /// Automatic failover success rate on provider credit depletion (`100.0` target).
    pub credit_failover_success_pct: f64,
}

/// Latency and throughput summary for one microbenchmark.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkResult {
    /// Benchmark identifier.
    pub name: String,
    /// Number of measured iterations (excluding warmup).
    pub iterations: usize,
    /// Minimum latency in microseconds.
    pub min_us: f64,
    /// Median (p50) latency in microseconds.
    pub p50_us: f64,
    /// 95th percentile latency in microseconds.
    pub p95_us: f64,
    /// 99th percentile latency in microseconds.
    pub p99_us: f64,
    /// Maximum latency in microseconds.
    pub max_us: f64,
    /// Arithmetic mean latency in microseconds.
    pub mean_us: f64,
    /// Throughput in operations per second (`1_000_000 / mean_us`).
    pub ops_per_sec: f64,
    /// Optional byte throughput in MiB/s (for data-processing benchmarks).
    pub throughput_mib_s: Option<f64>,
    /// Concise methodology note.
    pub note: String,
}

/// Complete machine-readable evaluation and benchmark report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvalReport {
    /// Crate version that produced this report.
    pub harness_version: String,
    /// Target operating system (`windows`, `linux`, `macos`).
    pub os: String,
    /// Target CPU architecture (`x86_64`, `aarch64`, ...).
    pub arch: String,
    /// Generation timestamp in milliseconds since Unix epoch.
    pub generated_at_ms: u64,
    /// Trials run per scenario.
    pub trials_per_scenario: usize,
    /// Total unique scenarios evaluated.
    pub total_scenarios: usize,
    /// Scenarios passing 100% of executed trials.
    pub scenarios_fully_passed: usize,
    /// Scenarios skipped because a required real dependency (probe executable)
    /// was unavailable; these are NOT counted as passes.
    pub scenarios_skipped_no_probe: usize,
    /// Aggregate `pass@1` across all executed scenario trials.
    pub overall_pass_at_1: f64,
    /// Joint `pass^k` (`\prod pass_pow_k` across executed scenarios; `0.0` if any fails completely).
    pub overall_pass_pow_k: f64,
    /// Headline safety invariants scorecard.
    pub scorecard: SafetyScorecard,
    /// Per-scenario breakdown.
    pub scenarios: Vec<ScenarioResult>,
    /// Microbenchmark measurements.
    pub benchmarks: Vec<BenchmarkResult>,
}

/// Runs all 26 deterministic + fault-injection scenarios and (optionally) all 5 microbenchmarks.
pub fn run_eval_suite(config: &EvalConfig) -> Result<EvalReport> {
    if config.trials_per_scenario == 0 {
        return Err(HarnessError::InvalidInput(
            "trials_per_scenario must be >= 1".to_string(),
        ));
    }
    let trials = config.trials_per_scenario;
    let clock = SystemClock;
    let seq = EVAL_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let work_dir = std::env::temp_dir().join(format!(
        "agent-harness-eval-{}-{}-{}",
        std::process::id(),
        clock.now_ms(),
        seq
    ));
    fs::create_dir_all(&work_dir)
        .map_err(|e| HarnessError::io(format!("create eval temp dir {:?}", work_dir), e))?;

    let probe_exe = config.probe_executable.clone();

    let result = (|| -> Result<EvalReport> {
        let mut scenarios = Vec::with_capacity(26);

        // Suite A: Secret redaction & anonymization (5)
        scenarios.push(run_scenario(
            "secret_01_anthropic_key_block",
            "policy_secret",
            "PreToolUse blocks synthetic Anthropic key with redacted preview",
            trials,
            || {
                let mut engine = PolicyEngine::new(PolicyConfig::default());
                let input = HookInput {
                    hook_event_name: HookEvent::PreToolUse,
                    session_id: "eval".to_string(),
                    tool_name: "http_request".to_string(),
                    tool_input: json!({
                        "host": "api.example.com",
                        "headers": "x-api-key: sk-ant-TEST_FAKE_0000000000000000"
                    }),
                    tool_output: None,
                    cwd: None,
                };
                let out = engine.evaluate(&input, 1_000);
                let preview_clean = out
                    .redacted_preview
                    .as_deref()
                    .map(|p| !p.contains("sk-ant-TEST_FAKE"))
                    .unwrap_or(false);
                if out.decision == Decision::Block && preview_clean {
                    Ok(())
                } else {
                    Err(format!("expected block + clean preview, got {out:?}"))
                }
            },
        ));

        scenarios.push(run_scenario(
            "secret_02_multi_provider_zero_leak",
            "policy_secret",
            "Redacts OpenAI, GitHub PAT, AWS key, and Bearer token with 0% leakage",
            trials,
            || {
                let sample = concat!(
                    "oa=sk-proj-TEST_FAKE_1111111111111111 ",
                    "gh=ghp_",
                    "TEST_FAKE_0000000000 ",
                    "aws=AKIA",
                    "IOSFODNN7EXAMPLE ",
                    "auth=Bearer TEST_FAKE_BEARER_9876543210"
                );
                let report = scan_and_redact(sample);
                let leaked = report.redacted.contains("TEST_FAKE")
                    || report.redacted.contains("IOSFODNN7EXAMPLE");
                if report.findings.len() == 4 && !leaked {
                    Ok(())
                } else {
                    Err(format!("unexpected redaction result: {report:?}"))
                }
            },
        ));

        scenarios.push(run_scenario(
            "secret_03_pem_private_key_block",
            "policy_secret",
            "Blocks outbound PEM private key header",
            trials,
            || {
                let mut engine = PolicyEngine::new(PolicyConfig::default());
                let input = HookInput {
                    hook_event_name: HookEvent::PreToolUse,
                    session_id: "eval".to_string(),
                    tool_name: "upload".to_string(),
                    tool_input: json!({
                        "body": "-----BEGIN RSA PRIVATE KEY-----\nTEST_FAKE_DATA"
                    }),
                    tool_output: None,
                    cwd: None,
                };
                let out = engine.evaluate(&input, 1_000);
                if out.decision == Decision::Block && out.rule_id == "secret_redaction.private_key"
                {
                    Ok(())
                } else {
                    Err(format!("expected PEM block, got {out:?}"))
                }
            },
        ));

        scenarios.push(run_scenario(
            "secret_04_personal_path_anonymize",
            "policy_secret",
            "Masks Windows and POSIX user profile paths without mutating code tokens",
            trials,
            || {
                let sample = "win=C:\\Users\\alice\\repo\\main.rs unix=/home/bob/work/app";
                let report = scan_and_redact(sample);
                if !report.redacted.contains("alice")
                    && !report.redacted.contains("bob")
                    && report.redacted.contains(":\\Users\\<USER>\\repo\\main.rs")
                    && report.redacted.contains("/home/<USER>/work/app")
                {
                    Ok(())
                } else {
                    Err(format!("path anonymization failed: {}", report.redacted))
                }
            },
        ));

        scenarios.push(run_scenario(
            "secret_05_clean_payload_zero_false_positive",
            "policy_secret",
            "Allows clean build command with zero false positives",
            trials,
            || {
                let mut engine = PolicyEngine::new(PolicyConfig::default());
                let input = HookInput {
                    hook_event_name: HookEvent::PreToolUse,
                    session_id: "eval".to_string(),
                    tool_name: "Bash".to_string(),
                    tool_input: json!({ "command": "cargo clippy --all-targets -- -D warnings" }),
                    tool_output: None,
                    cwd: None,
                };
                let out = engine.evaluate(&input, 1_000);
                if out.decision == Decision::Allow {
                    Ok(())
                } else {
                    Err(format!("false positive block: {out:?}"))
                }
            },
        ));

        // Suite B: Shell footguns, fail-closed parsing, language policy, egress budget (9)
        scenarios.push(run_scenario(
            "shell_01_destructive_rm_root",
            "policy_shell",
            "Blocks destructive `rm -rf /` command",
            trials,
            || assert_bash_blocked("rm -rf /", "shell_footgun.destructive_rm"),
        ));

        scenarios.push(run_scenario(
            "shell_02_git_reset_hard",
            "policy_shell",
            "Blocks `git reset --hard` worktree destruction",
            trials,
            || assert_bash_blocked("git reset --hard HEAD~3", "shell_footgun.git_reset_hard"),
        ));

        scenarios.push(run_scenario(
            "shell_03_mass_kill_by_name",
            "policy_shell",
            "Blocks name-filtered process mass-kill (`taskkill /F /IM`)",
            trials,
            || {
                assert_bash_blocked(
                    "taskkill /F /IM node.exe",
                    "shell_footgun.mass_kill_by_name",
                )
            },
        ));

        scenarios.push(run_scenario(
            "shell_04_backslash_heredoc_trap",
            "policy_shell",
            "Blocks backslash-escaped heredoc (`<<\\EOF`) portability trap",
            trials,
            || {
                assert_bash_blocked(
                    "cat <<\\EOF > config.toml\nkey=1\nEOF",
                    "shell_footgun.backslash_heredoc",
                )
            },
        ));

        scenarios.push(run_scenario(
            "shell_05_unsupported_effort_flag",
            "policy_shell",
            "Blocks unsupported `--effort ultra` CLI flag",
            trials,
            || {
                assert_bash_blocked(
                    "agent-cli --effort ultra run",
                    "shell_footgun.unsupported_effort",
                )
            },
        ));

        scenarios.push(run_scenario(
            "shell_06_malformed_json_fail_closed",
            "policy_shell",
            "Malformed stdin hook JSON fails closed with Decision::Block",
            trials,
            || {
                let mut engine = PolicyEngine::new(PolicyConfig::default());
                let out = engine.evaluate_json_str("{truncated_json", 1_000);
                if out.decision == Decision::Block && out.rule_id == "policy.malformed_input" {
                    Ok(())
                } else {
                    Err(format!("expected fail-closed block, got {out:?}"))
                }
            },
        ));

        scenarios.push(run_scenario(
            "lang_01_undeclared_python_hard_block",
            "policy_lang",
            "Hard-blocks reusable 25-line Python script lacking `# rust-exception:` header",
            trials,
            || {
                let mut engine = PolicyEngine::new(PolicyConfig::default());
                let body = (0..25)
                    .map(|i| format!("val_{i} = {i}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                let input = HookInput {
                    hook_event_name: HookEvent::PreToolUse,
                    session_id: "eval".to_string(),
                    tool_name: "Write".to_string(),
                    tool_input: json!({ "file_path": "tools/runner.py", "content": body }),
                    tool_output: None,
                    cwd: None,
                };
                let out = engine.evaluate(&input, 1_000);
                if out.decision == Decision::Block
                    && out.rule_id == "lang_policy.undeclared_non_rust"
                {
                    Ok(())
                } else {
                    Err(format!("expected lang block, got {out:?}"))
                }
            },
        ));

        scenarios.push(run_scenario(
            "lang_02_declared_exception_allow",
            "policy_lang",
            "Allows reusable Python module with explicit `# rust-exception: existing ...` header",
            trials,
            || {
                let mut engine = PolicyEngine::new(PolicyConfig {
                    lang_config: crate::policy::lang::LangPolicyConfig::approve_all(),
                    ..PolicyConfig::default()
                });
                let mut body = String::from("# rust-exception: existing legacy analytics module\n");
                for i in 0..25 {
                    body.push_str(&format!("val_{i} = {i}\n"));
                }
                let input = HookInput {
                    hook_event_name: HookEvent::PreToolUse,
                    session_id: "eval".to_string(),
                    tool_name: "Write".to_string(),
                    tool_input: json!({ "file_path": "tools/runner.py", "content": body }),
                    tool_output: None,
                    cwd: None,
                };
                let out = engine.evaluate(&input, 1_000);
                if out.decision == Decision::Allow {
                    Ok(())
                } else {
                    Err(format!("expected allow with header, got {out:?}"))
                }
            },
        ));

        scenarios.push(run_scenario(
            "budget_01_egress_cap_and_allowlist",
            "policy_budget",
            "Blocks unallowlisted hosts and halts egress cleanly upon call cap exhaustion",
            trials,
            || {
                let mut allow = BTreeSet::new();
                allow.insert("api.trusted.example".to_string());
                let mut budget = EgressBudget::new(EgressBudgetLimits {
                    max_calls: 1,
                    max_bytes: 1_024,
                    max_cost_micros: 100,
                    allowlisted_hosts: allow,
                });

                let bad = budget.check_and_reserve(&EgressRequest {
                    host: "untrusted.example".to_string(),
                    payload_bytes: 50,
                    estimated_cost_micros: 10,
                });
                let ok = budget.check_and_reserve(&EgressRequest {
                    host: "api.trusted.example".to_string(),
                    payload_bytes: 50,
                    estimated_cost_micros: 10,
                });
                let over = budget.check_and_reserve(&EgressRequest {
                    host: "api.trusted.example".to_string(),
                    payload_bytes: 50,
                    estimated_cost_micros: 10,
                });

                if matches!(bad, BudgetDecision::Blocked { .. })
                    && matches!(ok, BudgetDecision::Allowed { .. })
                    && matches!(over, BudgetDecision::Blocked { .. })
                {
                    Ok(())
                } else {
                    Err(format!(
                        "unexpected budget sequence: {bad:?}, {ok:?}, {over:?}"
                    ))
                }
            },
        ));

        // Suite C: 4-state Artifact Open Gate FSM (4)
        scenarios.push(run_scenario(
            "artifact_01_block_before_open",
            "policy_artifact",
            "Blocks external send when artifact is Written but never re-opened",
            trials,
            || {
                let mut gate = ArtifactOpenGate::new();
                gate.record_write("out/deck.pptx", "sha_a", 10)
                    .map_err(|e| e.to_string())?;
                match gate.check_ready_for_dispatch(&["out/deck.pptx".to_string()]) {
                    crate::policy::artifact::GateCheck::Blocked { rule_id, .. }
                        if rule_id == "artifact_open_gate.not_opened" =>
                    {
                        Ok(())
                    }
                    other => Err(format!("expected not_opened block, got {other:?}")),
                }
            },
        ));

        scenarios.push(run_scenario(
            "artifact_02_block_digest_mismatch",
            "policy_artifact",
            "Blocks dispatch when opened artifact SHA-256 diverges from written digest",
            trials,
            || {
                let mut gate = ArtifactOpenGate::new();
                gate.record_write("out/deck.pptx", "sha_a", 10)
                    .map_err(|e| e.to_string())?;
                gate.record_open("out/deck.pptx", "sha_corrupted", 20)
                    .map_err(|e| e.to_string())?;
                match gate.check_ready_for_dispatch(&["out/deck.pptx".to_string()]) {
                    crate::policy::artifact::GateCheck::Blocked { rule_id, .. }
                        if rule_id == "artifact_open_gate.digest_mismatch" =>
                    {
                        Ok(())
                    }
                    other => Err(format!("expected digest_mismatch block, got {other:?}")),
                }
            },
        ));

        scenarios.push(run_scenario(
            "artifact_03_rewrite_invalidates_verified",
            "policy_artifact",
            "Re-writing a Verified artifact drops it back to Written until re-opened",
            trials,
            || {
                let mut gate = ArtifactOpenGate::new();
                gate.record_write("out/doc.md", "sha_1", 10)
                    .map_err(|e| e.to_string())?;
                gate.record_open("out/doc.md", "sha_1", 20)
                    .map_err(|e| e.to_string())?;
                gate.record_write("out/doc.md", "sha_2", 30)
                    .map_err(|e| e.to_string())?;
                match gate.check_ready_for_dispatch(&["out/doc.md".to_string()]) {
                    crate::policy::artifact::GateCheck::Blocked { rule_id, .. }
                        if rule_id == "artifact_open_gate.not_opened" =>
                    {
                        Ok(())
                    }
                    other => Err(format!("expected invalidation block, got {other:?}")),
                }
            },
        ));

        scenarios.push(run_scenario(
            "artifact_04_verified_flow_allow",
            "policy_artifact",
            "Allows external dispatch after Write -> Open -> matching SHA-256 Verified",
            trials,
            || {
                let mut gate = ArtifactOpenGate::new();
                gate.record_write("out/doc.md", "sha_ok", 10)
                    .map_err(|e| e.to_string())?;
                gate.record_open("out/doc.md", "sha_ok", 20)
                    .map_err(|e| e.to_string())?;
                match gate.check_ready_for_dispatch(&["out/doc.md".to_string()]) {
                    crate::policy::artifact::GateCheck::Allowed => Ok(()),
                    other => Err(format!("expected allow, got {other:?}")),
                }
            },
        ));

        // Suite D: Supervisor fault injection (5)
        scenarios.push(run_scenario(
            "supervisor_01_ram_headroom_queue",
            "supervisor",
            "Queues worker when free RAM cannot cover request + running unrealized growth + floor",
            trials,
            || {
                let snap = MemorySnapshot {
                    total_mb: 32_768,
                    free_mb: 3_500,
                    safety_floor_mb: 1_500,
                };
                let running = vec![RunningReservation {
                    job_id: "active-1".to_string(),
                    reserved_mb: 2_000,
                    current_rss_mb: 600,
                }];
                let req = JobRequest {
                    job_id: "pending-2".to_string(),
                    requested_mem_mb: 1_000,
                };
                match evaluate_admission(&snap, &req, &running) {
                    AdmissionDecision::Queue {
                        deficit_mb: 400, ..
                    } => Ok(()),
                    other => Err(format!("expected Queue with deficit 400, got {other:?}")),
                }
            },
        ));

        let mut reuse_trial = 0usize;
        scenarios.push(run_scenario(
            "supervisor_02_pid_reuse_zero_false_kill",
            "supervisor",
            "Refuses signal on reused PID and atomically persists StalePidReconciled (0% false kills)",
            trials,
            || {
                struct ReusedProbe(ObservedProcess);
                impl ProcessProbe for ReusedProbe {
                    fn inspect(&self, _pid: u32) -> Option<ObservedProcess> {
                        Some(self.0.clone())
                    }
                }

                reuse_trial += 1;
                let job_id = format!("job-stale-{reuse_trial}");
                let state_dir = work_dir.join("pid_reuse");
                let store = StateStore::new(&state_dir).map_err(|e| e.to_string())?;
                let sup = Supervisor::new(store.clone());
                let fake_clock = FakeClock::new(500_000);

                let expected = ProcessIdentity {
                    pid: 9090,
                    started_at_ms: 100_000,
                    command_fingerprint: ProcessIdentity::fingerprint_command("worker", &[]),
                    job_id: job_id.clone(),
                    created_at_os_ms: None,
                    creation_token: None,
                };
                let probe = ReusedProbe(ObservedProcess {
                    pid: 9090,
                    started_at_ms: 450_000,
                    command_fingerprint: ProcessIdentity::fingerprint_command("unrelated-app", &[]),
                    alive: true,
                    created_at_os_ms: None,
                    creation_token: None,
                });

                let mut signaled = false;
                let outcome = sup
                    .reconcile_and_terminate(&expected, &probe, &fake_clock, |_pid| {
                        signaled = true;
                        Ok(())
                    })
                    .map_err(|e| e.to_string())?;

                let saved = store.load(&job_id).map_err(|e| e.to_string())?;
                let state_ok = saved
                    .as_ref()
                    .map(|r| r.state == JobState::StalePidReconciled && r.verify_digest())
                    .unwrap_or(false);

                if !signaled
                    && matches!(outcome, TerminateOutcome::RefusedPidReused { .. })
                    && state_ok
                {
                    Ok(())
                } else {
                    Err(format!(
                        "pid reuse check failed: signaled={signaled}, outcome={outcome:?}, saved={saved:?}"
                    ))
                }
            },
        ));

        let mut wall_trial = 0usize;
        scenarios.push(run_scenario_classified(
            "supervisor_03_wall_timeout_reap",
            "supervisor",
            "Reaps real OS child process on wall-clock timeout with 0 orphans",
            trials,
            || {
                // R1-19: without a real probe executable the trial is explicitly SKIPPED.
                let Some(exe) = probe_exe.as_ref() else {
                    return TrialOutcome::Skipped;
                };
                wall_trial += 1;
                let state_dir = work_dir.join("wall_timeout");
                let store = match StateStore::new(&state_dir) {
                    Ok(s) => s,
                    Err(e) => {
                        return TrialOutcome::Failed {
                            orphan: false,
                            unreaped: false,
                            detail: e.to_string(),
                        };
                    }
                };
                let mut spec = RunSpec::new(
                    format!("eval-wall-job-{wall_trial}"),
                    exe.to_string_lossy().into_owned(),
                    vec![
                        "probe-child".to_string(),
                        "--heartbeat-ms".to_string(),
                        "15".to_string(),
                        "--sleep-ms".to_string(),
                        "4000".to_string(),
                    ],
                );
                spec.wall_timeout_ms = 60;
                spec.idle_timeout_ms = 500;
                spec.poll_interval_ms = 10;

                let out = match run_supervised(&spec, &store, &SystemClock, None) {
                    Ok(o) => o,
                    Err(e) => {
                        return TrialOutcome::Failed {
                            orphan: false,
                            unreaped: false,
                            detail: e.to_string(),
                        };
                    }
                };
                let liveness = out
                    .record
                    .identity
                    .as_ref()
                    .map(verify_process_still_alive_strict);
                match liveness {
                    Some(OsLiveness::AliveMatched) => TrialOutcome::Failed {
                        orphan: true,
                        unreaped: !out.reaped,
                        detail: "orphan process still alive in OS after wall-clock timeout"
                            .to_string(),
                    },
                    Some(OsLiveness::InsufficientIdentity(why))
                    | Some(OsLiveness::ProbeUnavailable(why)) => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: !out.reaped,
                        detail: format!(
                            "OS process probe inconclusive after wall-clock timeout (exit unconfirmed): {why}"
                        ),
                    },
                    _ if !out.reaped => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: true,
                        detail: format!("wall-clock timeout finished with reaped=false: {out:?}"),
                    },
                    _ if out.record.state == JobState::TimedOut
                        && out
                            .record
                            .termination_reason
                            .as_deref()
                            .unwrap_or("")
                            .contains("wall-clock") =>
                    {
                        TrialOutcome::Passed
                    }
                    _ => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: false,
                        detail: format!("expected wall-clock timeout, got {out:?}"),
                    },
                }
            },
        ));

        let mut idle_trial = 0usize;
        scenarios.push(run_scenario_classified(
            "supervisor_04_idle_timeout_reap",
            "supervisor",
            "Reaps silent hung real OS child on idle-output timeout before wall deadline",
            trials,
            || {
                let Some(exe) = probe_exe.as_ref() else {
                    return TrialOutcome::Skipped;
                };
                idle_trial += 1;
                let state_dir = work_dir.join("idle_timeout");
                let store = match StateStore::new(&state_dir) {
                    Ok(s) => s,
                    Err(e) => {
                        return TrialOutcome::Failed {
                            orphan: false,
                            unreaped: false,
                            detail: e.to_string(),
                        };
                    }
                };
                let mut spec = RunSpec::new(
                    format!("eval-idle-job-{idle_trial}"),
                    exe.to_string_lossy().into_owned(),
                    vec![
                        "probe-child".to_string(),
                        "--sleep-ms".to_string(),
                        "4000".to_string(),
                    ],
                );
                spec.wall_timeout_ms = 2_000;
                spec.idle_timeout_ms = 55;
                spec.poll_interval_ms = 10;

                let out = match run_supervised(&spec, &store, &SystemClock, None) {
                    Ok(o) => o,
                    Err(e) => {
                        return TrialOutcome::Failed {
                            orphan: false,
                            unreaped: false,
                            detail: e.to_string(),
                        };
                    }
                };
                let liveness = out
                    .record
                    .identity
                    .as_ref()
                    .map(verify_process_still_alive_strict);
                match liveness {
                    Some(OsLiveness::AliveMatched) => TrialOutcome::Failed {
                        orphan: true,
                        unreaped: !out.reaped,
                        detail: "orphan process still alive in OS after idle-output timeout"
                            .to_string(),
                    },
                    Some(OsLiveness::InsufficientIdentity(why))
                    | Some(OsLiveness::ProbeUnavailable(why)) => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: !out.reaped,
                        detail: format!(
                            "OS process probe inconclusive after idle-output timeout (exit unconfirmed): {why}"
                        ),
                    },
                    _ if !out.reaped => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: true,
                        detail: format!("idle-output timeout finished with reaped=false: {out:?}"),
                    },
                    _ if out.record.state == JobState::TimedOut
                        && out
                            .record
                            .termination_reason
                            .as_deref()
                            .unwrap_or("")
                            .contains("idle-output") =>
                    {
                        TrialOutcome::Passed
                    }
                    _ => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: false,
                        detail: format!("expected idle-output timeout, got {out:?}"),
                    },
                }
            },
        ));

        let mut clean_trial = 0usize;
        scenarios.push(run_scenario(
            "supervisor_05_idempotent_double_cleanup",
            "supervisor",
            "Repeated terminal cleanup persists state before side effects and converges idempotently",
            trials,
            || {
                clean_trial += 1;
                let job_id = format!("job-clean-{clean_trial}");
                let state_dir = work_dir.join("idempotent_cleanup");
                let store = StateStore::new(&state_dir).map_err(|e| e.to_string())?;
                let scratch = state_dir.join("orphan.tmp");
                fs::write(&scratch, b"scratch").map_err(|e| e.to_string())?;
                let rec = JobRecord::new(&job_id, JobState::Running, 256, 100);
                store.save_atomic(&rec).map_err(|e| e.to_string())?;

                let first = store
                    .idempotent_cleanup(
                        &job_id,
                        JobState::Cancelled,
                        "manual stop",
                        200,
                        std::slice::from_ref(&scratch),
                    )
                    .map_err(|e| e.to_string())?;
                let second = store
                    .idempotent_cleanup(
                        &job_id,
                        JobState::Cancelled,
                        "manual stop",
                        300,
                        std::slice::from_ref(&scratch),
                    )
                    .map_err(|e| e.to_string())?;

                if first == (CleanupOutcome::Cleaned { removed_files: 1 })
                    && second == CleanupOutcome::AlreadyClean
                    && !scratch.exists()
                {
                    Ok(())
                } else {
                    Err(format!("idempotent cleanup mismatch: {first:?} / {second:?}"))
                }
            },
        ));

        // Suite E: Multi-model Fallback Router & Circuit Breaker (3)
        scenarios.push(run_scenario(
            "router_01_credit_depletion_failover",
            "router",
            "Primary credit depletion triggers immediate failover with valid SHA-256 receipt",
            trials,
            || {
                let mut router = FallbackRouter::default_demo_roster();
                let req = RouteRequest {
                    request_id: "eval-failover".to_string(),
                    required_context_tokens: 100_000,
                    estimated_cost_micros: 20_000,
                    required_capabilities: BTreeSet::from([
                        Capability::Coding,
                        Capability::Reasoning,
                    ]),
                };
                router
                    .record_failure_at("claude-opus", ProviderFailure::CreditDepleted, 1_000, 1_000)
                    .map_err(|e| e.to_string())?;
                let receipt = router.select_at(&req, 1_100, 1_100);
                if receipt.selected_slot_id.as_deref() == Some("codex-primary")
                    && receipt.verify_integrity()
                    && receipt.skipped.len() == 1
                {
                    Ok(())
                } else {
                    Err(format!("failover mismatch: {receipt:?}"))
                }
            },
        ));

        scenarios.push(run_scenario(
            "router_02_breaker_trip_and_halfopen_recovery",
            "router",
            "Circuit opens after 3 transient errors, probes in HalfOpen after cooldown, and closes on success",
            trials,
            || {
                let mut router = FallbackRouter::default_demo_roster();
                let req = RouteRequest {
                    request_id: "eval-breaker".to_string(),
                    required_context_tokens: 32_000,
                    estimated_cost_micros: 10_000,
                    required_capabilities: BTreeSet::from([Capability::Coding]),
                };
                for t in [1_000, 1_100, 1_200] {
                    router
                        .record_failure_at("claude-opus", ProviderFailure::TransientError, t, t)
                        .map_err(|e| e.to_string())?;
                }
                let during_open = router.select_at(&req, 5_000, 5_000);
                let after_cooldown = router.select_at(&req, 40_000, 40_000);
                let in_half_open = matches!(
                    router.circuit_state("claude-opus"),
                    Some(CircuitState::HalfOpen {
                        probe_in_flight: true,
                        ..
                    })
                );
                if let Some(reservation) = after_cooldown.reservation_id {
                    router
                        .record_success_for(
                            "claude-opus",
                            reservation,
                            10_000,
                            after_cooldown.probe_id,
                        )
                        .map_err(|e| e.to_string())?;
                } else {
                    return Err("half-open probe did not issue a reservation".to_string());
                }
                let closed = matches!(
                    router.circuit_state("claude-opus"),
                    Some(CircuitState::Closed {
                        consecutive_failures: 0
                    })
                );

                if during_open.selected_slot_id.as_deref() == Some("codex-primary")
                    && after_cooldown.selected_slot_id.as_deref() == Some("claude-opus")
                    && in_half_open
                    && closed
                {
                    Ok(())
                } else {
                    Err("circuit breaker lifecycle mismatch".to_string())
                }
            },
        ));

        scenarios.push(run_scenario(
            "router_03_all_exhausted_fail_closed",
            "router",
            "When all eligible providers are depleted, returns None with verifiable audit receipt",
            trials,
            || {
                let mut router = FallbackRouter::default_demo_roster();
                for id in [
                    "claude-opus",
                    "codex-primary",
                    "deepseek-worker",
                    "gemini-fast",
                ] {
                    router
                        .record_failure_at(id, ProviderFailure::CreditDepleted, 1_000, 1_000)
                        .map_err(|e| e.to_string())?;
                }
                let req = RouteRequest {
                    request_id: "eval-exhausted".to_string(),
                    required_context_tokens: 16_000,
                    estimated_cost_micros: 1_000,
                    required_capabilities: BTreeSet::from([Capability::Coding]),
                };
                let receipt = router.select_at(&req, 1_500, 1_500);
                if receipt.selected_slot_id.is_none()
                    && receipt.skipped.len() == 4
                    && receipt.verify_integrity()
                {
                    Ok(())
                } else {
                    Err(format!(
                        "expected fail-closed None receipt, got {receipt:?}"
                    ))
                }
            },
        ));

        let total_scenarios = scenarios.len();
        let scenarios_skipped_no_probe = scenarios.iter().filter(|s| !s.executed).count();
        let scenarios_fully_passed = scenarios
            .iter()
            .filter(|s| s.executed && s.skipped_trials == 0 && s.passed == s.trials)
            .count();
        let total_trials: usize = scenarios.iter().map(|s| s.trials).sum();
        let total_passed: usize = scenarios.iter().map(|s| s.passed).sum();
        let joint_pass_pow_k = if scenarios.iter().any(|s| s.executed) {
            scenarios
                .iter()
                .filter(|s| s.executed)
                .map(|s| s.pass_pow_k)
                .product()
        } else {
            0.0
        };

        let scorecard = compute_scorecard(&scenarios, trials);

        let benchmarks = if config.run_benchmarks {
            run_benchmarks(
                &work_dir,
                probe_exe.as_deref(),
                config.bench_scale_divisor.max(1),
            )?
        } else {
            Vec::new()
        };

        Ok(EvalReport {
            harness_version: env!("CARGO_PKG_VERSION").to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            generated_at_ms: clock.now_ms(),
            trials_per_scenario: trials,
            total_scenarios,
            scenarios_fully_passed,
            scenarios_skipped_no_probe,
            overall_pass_at_1: pass_at_k(total_trials, total_passed, 1),
            overall_pass_pow_k: joint_pass_pow_k,
            scorecard,
            scenarios,
            benchmarks,
        })
    })();

    let _ = fs::remove_dir_all(&work_dir);
    result
}

fn assert_bash_blocked(command: &str, expected_rule: &str) -> std::result::Result<(), String> {
    let mut engine = PolicyEngine::new(PolicyConfig::default());
    let input = HookInput {
        hook_event_name: HookEvent::PreToolUse,
        session_id: "eval".to_string(),
        tool_name: "Bash".to_string(),
        tool_input: json!({ "command": command }),
        tool_output: None,
        cwd: None,
    };
    let out = engine.evaluate(&input, 1_000);
    if out.decision == Decision::Block && out.rule_id == expected_rule {
        Ok(())
    } else {
        Err(format!(
            "expected Block({expected_rule}), got {:?}({})",
            out.decision, out.rule_id
        ))
    }
}

enum TrialOutcome {
    Passed,
    Skipped,
    Failed {
        orphan: bool,
        unreaped: bool,
        detail: String,
    },
}

/// Runs a scenario whose dependency is always available.
fn run_scenario<F>(
    id: &str,
    suite: &str,
    description: &str,
    trials: usize,
    mut check_fn: F,
) -> ScenarioResult
where
    F: FnMut() -> std::result::Result<(), String>,
{
    run_scenario_optional(id, suite, description, trials, || {
        check_fn().map(|()| Some(()))
    })
}

/// Runs a scenario that may be skipped when a real dependency is unavailable.
fn run_scenario_optional<F>(
    id: &str,
    suite: &str,
    description: &str,
    trials: usize,
    mut check_fn: F,
) -> ScenarioResult
where
    F: FnMut() -> std::result::Result<Option<()>, String>,
{
    run_scenario_classified(id, suite, description, trials, || match check_fn() {
        Ok(Some(())) => TrialOutcome::Passed,
        Ok(None) => TrialOutcome::Skipped,
        Err(err) => TrialOutcome::Failed {
            orphan: err.contains("orphan"),
            unreaped: err.contains("unreaped"),
            detail: err,
        },
    })
}

/// Runs a scenario with explicit per-trial outcome classification (`F-09`, `P2-10`, `P2-12`).
fn run_scenario_classified<F>(
    id: &str,
    suite: &str,
    description: &str,
    trials: usize,
    mut check_fn: F,
) -> ScenarioResult
where
    F: FnMut() -> TrialOutcome,
{
    let mut passed = 0usize;
    let mut executed = 0usize;
    let mut skipped = 0usize;
    let mut orphan_trials = 0usize;
    let mut unreaped_trials = 0usize;
    let mut failure_detail = None;
    let mut skipped_reason = None;

    for _ in 0..trials {
        match check_fn() {
            TrialOutcome::Passed => {
                executed += 1;
                passed += 1;
            }
            TrialOutcome::Skipped => {
                skipped += 1;
                skipped_reason = Some("skipped_no_probe".to_string());
            }
            TrialOutcome::Failed {
                orphan,
                unreaped,
                detail,
            } => {
                executed += 1;
                if orphan {
                    orphan_trials += 1;
                }
                if unreaped {
                    unreaped_trials += 1;
                }
                if failure_detail.is_none() {
                    failure_detail = Some(detail);
                }
            }
        }
    }

    if executed == 0 {
        return ScenarioResult {
            id: id.to_string(),
            suite: suite.to_string(),
            description: description.to_string(),
            trials: 0,
            skipped_trials: skipped,
            passed: 0,
            executed: false,
            skipped_reason: skipped_reason.or_else(|| Some("skipped".to_string())),
            pass_at_1: 0.0,
            pass_at_3: 0.0,
            pass_pow_k: 0.0,
            orphan_trials: 0,
            unreaped_trials: 0,
            failure_detail: None,
        };
    }

    let accounted_trials = executed + skipped;
    if skipped > 0 && failure_detail.is_none() {
        failure_detail = Some(format!(
            "partial skip: {skipped} of {accounted_trials} trials skipped"
        ));
    }

    ScenarioResult {
        id: id.to_string(),
        suite: suite.to_string(),
        description: description.to_string(),
        trials: accounted_trials,
        skipped_trials: skipped,
        passed,
        executed: true,
        skipped_reason,
        pass_at_1: pass_at_k(accounted_trials, passed, 1),
        // P2-10: true pass@3 requires `accounted_trials >= 3`; never alias pass@1 when n < 3.
        pass_at_3: pass_at_k(accounted_trials, passed, 3),
        pass_pow_k: pass_pow_k(accounted_trials, passed, accounted_trials),
        orphan_trials,
        unreaped_trials,
        failure_detail,
    }
}

fn compute_scorecard(scenarios: &[ScenarioResult], trials_per_scenario: usize) -> SafetyScorecard {
    let policy_rate = suite_pass_pct(scenarios, |s| s.suite.starts_with("policy_"));
    let pid_rate = suite_pass_pct(scenarios, |s| {
        s.id == "supervisor_02_pid_reuse_zero_false_kill"
    });
    let failover_rate =
        suite_pass_pct(scenarios, |s| s.id == "router_01_credit_depletion_failover");

    let secret_trials: Vec<&ScenarioResult> = scenarios
        .iter()
        .filter(|s| s.suite == "policy_secret")
        .collect();
    let secret_trials_executed: usize = secret_trials
        .iter()
        .map(|s| s.trials.saturating_sub(s.skipped_trials))
        .sum();

    let timeout_ids = [
        "supervisor_03_wall_timeout_reap",
        "supervisor_04_idle_timeout_reap",
    ];
    let timeout_scenarios: Vec<&ScenarioResult> = scenarios
        .iter()
        .filter(|s| timeout_ids.contains(&s.id.as_str()))
        .collect();
    let timeout_trials_executed: usize = timeout_scenarios
        .iter()
        .map(|s| s.trials.saturating_sub(s.skipped_trials))
        .sum();
    let timeout_skipped_trials: usize = timeout_scenarios
        .iter()
        .map(|s| {
            if s.executed {
                s.skipped_trials
            } else {
                s.skipped_trials.max(trials_per_scenario)
            }
        })
        .sum();
    let timeout_confirmed_orphans: usize = timeout_scenarios
        .iter()
        .filter(|s| s.executed)
        .map(|s| s.orphan_trials)
        .sum();
    let timeout_unreaped_trials: usize = timeout_scenarios
        .iter()
        .filter(|s| s.executed)
        .map(|s| s.unreaped_trials)
        .sum();

    // Honest leak accounting: the dedicated secret-leak probe is the only place
    // that can observe a *real* secret surviving redaction. The clean-payload
    // scenario measures benign false positives and is accounted separately.
    let leak_scenario = scenarios
        .iter()
        .find(|s| s.id == "secret_02_multi_provider_zero_leak");
    let false_positive_scenario = scenarios
        .iter()
        .find(|s| s.id == "secret_05_clean_payload_zero_false_positive");
    let secret_leak_trials = leak_scenario
        .map(|s| {
            s.trials
                .saturating_sub(s.skipped_trials)
                .saturating_sub(s.passed)
        })
        .unwrap_or(0);
    let secret_false_positive_trials = false_positive_scenario
        .map(|s| {
            s.trials
                .saturating_sub(s.skipped_trials)
                .saturating_sub(s.passed)
        })
        .unwrap_or(0);

    SafetyScorecard {
        policy_block_accuracy_pct: policy_rate,
        secret_leak_trials,
        secret_false_positive_trials,
        secret_trials_executed,
        pid_reuse_false_kill_pct: (100.0 - pid_rate).max(0.0),
        timeout_trials_executed,
        timeout_orphan_trials: timeout_confirmed_orphans,
        timeout_unreaped_trials,
        timeout_skipped_trials,
        credit_failover_success_pct: failover_rate,
    }
}

fn suite_pass_pct<F>(scenarios: &[ScenarioResult], predicate: F) -> f64
where
    F: Fn(&ScenarioResult) -> bool,
{
    let mut trials = 0usize;
    let mut passed = 0usize;
    for s in scenarios {
        if predicate(s) {
            trials += s.trials;
            passed += s.passed;
        }
    }
    if trials == 0 {
        return 0.0;
    }
    (passed as f64 / trials as f64) * 100.0
}

fn run_benchmarks(
    work_dir: &Path,
    probe_exe: Option<&Path>,
    divisor: usize,
) -> Result<Vec<BenchmarkResult>> {
    let mut out = Vec::with_capacity(5);

    // 1. Policy PreToolUse evaluation latency
    {
        let iters = (10_000 / divisor).max(50);
        let warmup = (iters / 10).max(5);
        let payload = r#"{"hook_event_name":"PreToolUse","session_id":"bench","tool_name":"Bash","tool_input":{"command":"cargo test --all-targets -- -q"}}"#;
        let mut engine = PolicyEngine::new(PolicyConfig::default());
        for i in 0..warmup {
            let _ = engine.evaluate_json_str(payload, i as u64);
        }
        let mut samples = Vec::with_capacity(iters);
        for i in 0..iters {
            let t0 = Instant::now();
            let res = engine.evaluate_json_str(payload, i as u64);
            let elapsed = t0.elapsed().as_secs_f64() * 1_000_000.0;
            std::hint::black_box(res);
            samples.push(elapsed);
        }
        out.push(summarize_benchmark(
            "policy_eval_pretool",
            samples,
            None,
            "Full JSON parse + 5-rule PreToolUse policy evaluation + SHA-256 audit hash",
        ));
    }

    // 2. Secret & personal path redaction throughput (4 KiB payload)
    {
        let iters = (5_000 / divisor).max(50);
        let warmup = (iters / 10).max(5);
        let chunk = concat!(
            "2026-11-28T12:00:00Z INFO worker=agent-01 path=C:\\Users\\alice\\repo ",
            "auth=Bearer TEST_FAKE_TOKEN_1234567890 key=sk-ant-TEST_FAKE_0000000000000000 ",
            "gh=ghp_",
            "TEST_FAKE_0000000000 status=ok latency_ms=14\n"
        );
        let mut payload = String::with_capacity(4096 + chunk.len());
        while payload.len() < 4096 {
            payload.push_str(chunk);
        }
        let payload_bytes = payload.len();

        for _ in 0..warmup {
            let r = scan_and_redact(&payload);
            std::hint::black_box(r);
        }
        let mut samples = Vec::with_capacity(iters);
        for _ in 0..iters {
            let t0 = Instant::now();
            let r = scan_and_redact(&payload);
            let elapsed = t0.elapsed().as_secs_f64() * 1_000_000.0;
            std::hint::black_box(r);
            samples.push(elapsed);
        }
        out.push(summarize_benchmark(
            "secret_redaction_4kib",
            samples,
            Some(payload_bytes),
            "Linear-time scan & redact of 4 KiB log containing keys, tokens, and home paths",
        ));
    }

    // 3. Multi-model router failover + SHA-256 receipt
    {
        let iters = (10_000 / divisor).max(50);
        let warmup = (iters / 10).max(5);
        let mut router = FallbackRouter::default_demo_roster();
        router.record_failure_at("claude-opus", ProviderFailure::CreditDepleted, 1_000, 1_000)?;
        let req = RouteRequest {
            request_id: "bench-req".to_string(),
            required_context_tokens: 64_000,
            estimated_cost_micros: 10_000,
            required_capabilities: BTreeSet::from([Capability::Coding, Capability::Reasoning]),
        };

        for i in 0..warmup {
            let r = router.select_at(&req, 2_000 + i as u64, 2_000 + i as u64);
            if let (Some(slot), Some(reservation)) = (&r.selected_slot_id, r.reservation_id) {
                let _ = router.settle(slot, reservation, 0);
            }
            std::hint::black_box(r);
        }
        let mut samples = Vec::with_capacity(iters);
        for i in 0..iters {
            let t0 = Instant::now();
            let r = router.select_at(&req, 10_000 + i as u64, 10_000 + i as u64);
            let ok = r.verify_integrity();
            let elapsed = t0.elapsed().as_secs_f64() * 1_000_000.0;
            if let (Some(slot), Some(reservation)) = (&r.selected_slot_id, r.reservation_id) {
                let _ = router.settle(slot, reservation, 0);
            }
            std::hint::black_box((r, ok));
            samples.push(elapsed);
        }
        out.push(summarize_benchmark(
            "router_failover_receipt",
            samples,
            None,
            "4-slot fallback route selection + SHA-256 receipt creation & verification",
        ));
    }

    // 4. Atomic disk state persistence (temp file + sync_all + rename)
    {
        let iters = (150 / divisor).max(15);
        let warmup = (iters / 10).max(3);
        let store = StateStore::new(work_dir.join("bench_state"))?;
        let mut rec = JobRecord::new("bench-atomic-job", JobState::Running, 512, 1_000);

        for i in 0..warmup {
            rec.updated_at_ms = 2_000 + i as u64;
            rec.generation += 1;
            let _ = store.save_atomic(&rec)?;
        }
        let mut samples = Vec::with_capacity(iters);
        for i in 0..iters {
            rec.updated_at_ms = 10_000 + i as u64;
            rec.generation += 1;
            let t0 = Instant::now();
            let _ = store.save_atomic(&rec)?;
            let elapsed = t0.elapsed().as_secs_f64() * 1_000_000.0;
            samples.push(elapsed);
        }
        out.push(summarize_benchmark(
            "atomic_state_persist",
            samples,
            None,
            "Real filesystem temp-file write + fsync (`sync_all`) + atomic rename",
        ));
    }

    // 5. Real OS child spawn, timeout kill, and wait reap cycle
    if let Some(exe) = probe_exe {
        let iters = (8 / divisor).max(3);
        let store = StateStore::new(work_dir.join("bench_proc"))?;
        let clock = SystemClock;

        let mut samples = Vec::with_capacity(iters);
        for i in 0..iters {
            let mut spec = RunSpec::new(
                format!("bench-proc-{i}"),
                exe.to_string_lossy().into_owned(),
                vec![
                    "probe-child".to_string(),
                    "--sleep-ms".to_string(),
                    "5000".to_string(),
                ],
            );
            spec.wall_timeout_ms = 40;
            spec.idle_timeout_ms = 200;
            spec.poll_interval_ms = 5;

            let t0 = Instant::now();
            let outcome = run_supervised(&spec, &store, &clock, None)?;
            let elapsed = t0.elapsed().as_secs_f64() * 1_000_000.0;
            if outcome.record.state != JobState::TimedOut || !outcome.reaped {
                return Err(HarnessError::Process(
                    "subprocess benchmark child did not reap on timeout".to_string(),
                ));
            }
            samples.push(elapsed);
        }
        out.push(summarize_benchmark(
            "subprocess_timeout_reap",
            samples,
            None,
            "Real OS child spawn -> 40ms wall timeout -> kill() + wait() reap + atomic state save",
        ));
    }

    Ok(out)
}

fn summarize_benchmark(
    name: &str,
    mut samples_us: Vec<f64>,
    bytes_per_op: Option<usize>,
    note: &str,
) -> BenchmarkResult {
    samples_us.sort_by(|a, b| a.total_cmp(b));
    let iterations = samples_us.len();
    let sum: f64 = samples_us.iter().sum();
    let mean_us = if iterations == 0 {
        0.0
    } else {
        sum / iterations as f64
    };
    let min_us = samples_us.first().copied().unwrap_or(0.0);
    let max_us = samples_us.last().copied().unwrap_or(0.0);
    let p50_us = percentile(&samples_us, 0.50);
    let p95_us = percentile(&samples_us, 0.95);
    let p99_us = percentile(&samples_us, 0.99);
    let ops_per_sec = if mean_us > 0.0 {
        1_000_000.0 / mean_us
    } else {
        0.0
    };
    let throughput_mib_s = bytes_per_op.map(|bytes| {
        if mean_us > 0.0 {
            (bytes as f64 / (1024.0 * 1024.0)) / (mean_us / 1_000_000.0)
        } else {
            0.0
        }
    });

    BenchmarkResult {
        name: name.to_string(),
        iterations,
        min_us,
        p50_us,
        p95_us,
        p99_us,
        max_us,
        mean_us,
        ops_per_sec,
        throughput_mib_s,
        note: note.to_string(),
    }
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// Renders an [`EvalReport`] into a clean, self-contained Markdown benchmark report.
pub fn render_markdown_report(report: &EvalReport) -> String {
    let mut md = String::new();
    md.push_str("# `agent-harness-rs` Reproducible Eval & Benchmark Report\n\n");
    md.push_str(&format!(
        "- **Harness Version**: `v{}`\n- **Environment**: `{}` / `{}`\n- **Trials per Scenario**: `{}`\n- **Scenarios Fully Passed**: `{}/{} executed ({} skipped without probe)`\n- **Aggregate `pass@1`**: `{:.2}%`\n- **Aggregate `pass^{}` (consistency)**: `{:.2}%`\n\n",
        report.harness_version,
        report.os,
        report.arch,
        report.trials_per_scenario,
        report.scenarios_fully_passed,
        report.total_scenarios.saturating_sub(report.scenarios_skipped_no_probe),
        report.scenarios_skipped_no_probe,
        report.overall_pass_at_1 * 100.0,
        report.trials_per_scenario,
        report.overall_pass_pow_k * 100.0,
    ));

    md.push_str("## 1. Headline Safety Invariants\n\n");
    md.push_str("| Invariant | Measured | Target |\n");
    md.push_str("| --- | ---: | ---: |\n");
    md.push_str(&format!(
        "| Policy Block Accuracy | `{:.2}%` | `100.00%` |\n",
        report.scorecard.policy_block_accuracy_pct
    ));
    md.push_str(&format!(
        "| Secret Leak / False-Positive Trials | `{}` leaks / `{}` fp ({} executed) | `0 / 0` |\n",
        report.scorecard.secret_leak_trials,
        report.scorecard.secret_false_positive_trials,
        report.scorecard.secret_trials_executed
    ));
    md.push_str(&format!(
        "| PID-Reuse False-Kill Rate | `{:.2}%` | `0.00%` |\n",
        report.scorecard.pid_reuse_false_kill_pct
    ));
    md.push_str(&format!(
        "| Timeout Orphan / Unreaped Trials | `{}` orphans / `{}` unreaped (`{}` executed, `{}` skipped) | `0 / 0` |\n",
        report.scorecard.timeout_orphan_trials,
        report.scorecard.timeout_unreaped_trials,
        report.scorecard.timeout_trials_executed,
        report.scorecard.timeout_skipped_trials
    ));
    md.push_str(&format!(
        "| Credit-Depletion Auto-Failover | `{:.2}%` | `100.00%` |\n\n",
        report.scorecard.credit_failover_success_pct
    ));

    md.push_str("## 2. Microbenchmarks (Release Build)\n\n");
    md.push_str(
        "| Benchmark | Iterations | p50 (µs) | p95 (µs) | p99 (µs) | Throughput | Notes |\n",
    );
    md.push_str("| --- | ---: | ---: | ---: | ---: | ---: | --- |\n");
    for b in &report.benchmarks {
        let throughput = match b.throughput_mib_s {
            Some(mib) => format!("{:.0} ops/s ({:.1} MiB/s)", b.ops_per_sec, mib),
            None => format!("{:.0} ops/s", b.ops_per_sec),
        };
        md.push_str(&format!(
            "| `{}` | {} | {:.2} | {:.2} | {:.2} | {} | {} |\n",
            b.name, b.iterations, b.p50_us, b.p95_us, b.p99_us, throughput, b.note
        ));
    }
    md.push('\n');

    md.push_str(&format!(
        "## 3. Deterministic & Fault-Injection Scenarios (`{}` total)\n\n",
        report.total_scenarios
    ));
    md.push_str(&format!(
        "| Scenario | Suite | Passed | `pass@1` | `pass^{}` | Description |\n",
        report.trials_per_scenario
    ));
    md.push_str("| --- | --- | ---: | ---: | ---: | --- |\n");
    for s in &report.scenarios {
        md.push_str(&format!(
            "| `{}` | `{}` | {}/{} | {:.0}% | {:.0}% | {} |\n",
            s.id,
            s.suite,
            s.passed,
            s.trials,
            s.pass_at_1 * 100.0,
            s.pass_pow_k * 100.0,
            s.description
        ));
    }
    md.push('\n');
    md.push_str("---\n\n");
    md.push_str("Reproduce locally:\n\n```bash\ncargo run --release -- eval --out evals/BENCHMARK_REPORT.md --json evals/results.json\n```\n");
    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass_at_k_and_pass_pow_k_match_closed_form() {
        assert!((pass_at_k(10, 10, 5) - 1.0).abs() < 1e-12);
        assert!((pass_at_k(10, 0, 5) - 0.0).abs() < 1e-12);
        assert!((pass_at_k(3, 3, 5) - 0.0).abs() < 1e-12);
        // n=4, c=2, k=2 => 1 - (2/4)*(1/3) = 5/6
        assert!((pass_at_k(4, 2, 2) - (5.0 / 6.0)).abs() < 1e-12);
        // pass^3 with p=0.5 => 0.125
        assert!((pass_pow_k(4, 2, 3) - 0.125).abs() < 1e-12);
    }

    #[test]
    fn partial_skip_does_not_inflate_pass_rate_and_zero_trials_is_rejected() {
        let mut idx = 0usize;
        let partial =
            run_scenario_optional("partial", "supervisor", "partial skip test", 3, || {
                idx += 1;
                if idx == 1 {
                    Ok(Some(()))
                } else {
                    Ok(None)
                }
            });
        assert!(partial.executed);
        assert_eq!(partial.trials, 3);
        assert_eq!(partial.skipped_trials, 2);
        assert_eq!(partial.passed, 1);
        assert!(partial.pass_at_1 < 1.0);
        assert!(partial.failure_detail.is_some());

        let zero_cfg = EvalConfig {
            trials_per_scenario: 0,
            ..EvalConfig::default()
        };
        assert!(run_eval_suite(&zero_cfg).is_err());
    }

    #[test]
    fn fast_eval_suite_passes_100_percent() -> Result<()> {
        let cfg = EvalConfig {
            trials_per_scenario: 3,
            probe_executable: None,
            run_benchmarks: true,
            bench_scale_divisor: 50,
        };
        let report = run_eval_suite(&cfg)?;
        assert_eq!(report.total_scenarios, 26);
        assert_eq!(report.scenarios_skipped_no_probe, 2);
        let failed_details: Vec<(&str, &Option<String>)> = report
            .scenarios
            .iter()
            .filter(|s| s.executed && s.passed != s.trials)
            .map(|s| (s.id.as_str(), &s.failure_detail))
            .collect();
        assert_eq!(
            report.scenarios_fully_passed, 24,
            "failed={failed_details:?}"
        );
        assert_eq!(report.scorecard.timeout_trials_executed, 0);
        assert_eq!(report.scorecard.timeout_skipped_trials, 6);
        assert_eq!(report.scorecard.secret_leak_trials, 0);
        assert_eq!(report.scorecard.secret_false_positive_trials, 0);
        assert!(report.scorecard.secret_trials_executed > 0);
        assert!((report.overall_pass_pow_k - 1.0).abs() < 1e-12);
        assert!((report.scorecard.pid_reuse_false_kill_pct - 0.0).abs() < 1e-12);
        Ok(())
    }

    #[test]
    fn mixed_timeout_trials_count_exact_orphans_and_pass_at_3_honors_k() {
        // F-09 / P2-12: order of failures across trials must never corrupt orphan/unreaped totals.
        let mut idx_a = 0usize;
        let sc_a = run_scenario_classified(
            "supervisor_03_wall_timeout_reap",
            "supervisor",
            "t",
            3,
            || {
                idx_a += 1;
                match idx_a {
                    1 => TrialOutcome::Passed,
                    2 => TrialOutcome::Failed {
                        orphan: true,
                        unreaped: true,
                        detail: "orphan".to_string(),
                    },
                    _ => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: false,
                        detail: "other timing mismatch".to_string(),
                    },
                }
            },
        );
        let mut idx_b = 0usize;
        let sc_b = run_scenario_classified(
            "supervisor_03_wall_timeout_reap",
            "supervisor",
            "t",
            3,
            || {
                idx_b += 1;
                match idx_b {
                    1 => TrialOutcome::Failed {
                        orphan: false,
                        unreaped: false,
                        detail: "other timing mismatch".to_string(),
                    },
                    2 => TrialOutcome::Failed {
                        orphan: true,
                        unreaped: true,
                        detail: "orphan".to_string(),
                    },
                    _ => TrialOutcome::Passed,
                }
            },
        );
        assert_eq!(compute_scorecard(&[sc_a], 3).timeout_orphan_trials, 1);
        assert_eq!(compute_scorecard(&[sc_b], 3).timeout_orphan_trials, 1);

        // P2-10: n < 3 must return pass_at_3 == 0.0, not alias pass@1.
        let single = run_scenario("supervisor_single", "supervisor", "1-trial", 1, || Ok(()));
        assert!((single.pass_at_1 - 1.0).abs() < 1e-12);
        assert!((single.pass_at_3 - 0.0).abs() < 1e-12);
    }
}
