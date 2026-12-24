//! CLI entrypoint for `agent-harness`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use agent_harness::clock::SystemClock;
use agent_harness::evals::{render_markdown_report, run_eval_suite, EvalConfig};
use agent_harness::policy::lang::{ExceptionCategory, LangPolicyConfig};
use agent_harness::policy::secret::scan_and_redact;
use agent_harness::policy::state::SessionStateStore;
use agent_harness::policy::{
    internal_error_output, malformed_input_output, Decision, HookEvent, HookInput, HookOutput,
    PolicyConfig, PolicyEngine,
};
use agent_harness::router::{Capability, FallbackRouter, ProviderFailure, RouteRequest};
use agent_harness::supervisor::admission::MemorySnapshot;
use agent_harness::supervisor::runner::RunSpec;
use agent_harness::supervisor::state::StateStore;
use agent_harness::supervisor::Supervisor;
use agent_harness::Clock;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match dispatch(&args) {
        Ok(code) => code,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn dispatch(args: &[String]) -> Result<ExitCode, String> {
    let Some(cmd) = args.first().map(String::as_str) else {
        print_usage();
        return Ok(ExitCode::SUCCESS);
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(ExitCode::SUCCESS)
        }
        "-V" | "--version" | "version" => {
            println!("agent-harness {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        "hook" => cmd_hook(&args[1..]),
        "redact" => cmd_redact(&args[1..]),
        "route" => cmd_route(&args[1..]),
        "supervise" => cmd_supervise(&args[1..]),
        "eval" => cmd_eval(&args[1..]),
        "probe-child" => cmd_probe_child(&args[1..]),
        other => Err(format!(
            "unknown subcommand `{other}`. Run `agent-harness --help` for usage."
        )),
    }
}

fn cmd_hook(args: &[String]) -> Result<ExitCode, String> {
    let now_ms = SystemClock.now_ms();
    match evaluate_hook_cli(args, now_ms) {
        Ok((out, exit_code)) => {
            if let Ok(json) = serde_json::to_string_pretty(&out) {
                println!("{json}");
                let _ = io::stdout().flush();
                emit_block_stderr(&out);
                Ok(exit_code)
            } else {
                Ok(emit_hook_internal_block(
                    "serialize hook output failed",
                    now_ms,
                ))
            }
        }
        // Every internal failure (stdin read, state dir/lock, corrupted state load,
        // state save, flag parsing) crosses the ADR-001 boundary: emit a structured
        // `Decision::Block` and exit 2, never fall through to the generic exit 1.
        Err(detail) => Ok(emit_hook_internal_block(&detail, now_ms)),
    }
}

/// Claude Code shows the model stderr, not stdout, when a hook exits 2. Without this line a
/// blocked call looks like a hook that failed for no reason.
fn emit_block_stderr(out: &HookOutput) {
    if out.decision != Decision::Block {
        return;
    }
    let reason = scan_and_redact(&out.reason)
        .redacted
        .replace(char::is_control, " ");
    let _ = writeln!(
        io::stderr(),
        "agent-harness: blocked [{}] {reason}",
        out.rule_id
    );
}

fn evaluate_hook_cli(args: &[String], now_ms: u64) -> Result<(HookOutput, ExitCode), String> {
    let mut state_dir: Option<PathBuf> = None;
    let mut approved_exceptions: BTreeSet<String> = BTreeSet::new();
    let mut allowed_tools: BTreeSet<String> = BTreeSet::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--state-dir requires a path".to_string())?;
                state_dir = Some(PathBuf::from(raw));
            }
            "--allow-lang-exception" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--allow-lang-exception requires a category".to_string())?
                    .trim()
                    .to_ascii_lowercase();
                let valid = matches!(
                    raw.as_str(),
                    cat if cat == ExceptionCategory::User.as_str()
                        || cat == ExceptionCategory::Existing.as_str()
                        || cat == ExceptionCategory::Platform.as_str()
                );
                if !valid {
                    return Err(format!(
                        "invalid `--allow-lang-exception` category `{raw}` (expected user|existing|platform)"
                    ));
                }
                approved_exceptions.insert(raw);
            }
            "--allow-tool" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--allow-tool requires a tool name".to_string())?
                    .trim();
                let prefix = raw.strip_suffix('*').unwrap_or(raw);
                if prefix.is_empty() || prefix.starts_with('-') || prefix.contains('*') {
                    return Err(format!(
                        "invalid `--allow-tool` value `{raw}` (expected a tool name, or a prefix ending in one `*`)"
                    ));
                }
                allowed_tools.insert(raw.to_string());
            }
            other => return Err(format!("unknown flag for `hook`: {other}")),
        }
        i += 1;
    }

    // Read raw bytes so malformed UTF-8 fails closed instead of aborting the process.
    let mut buf = Vec::new();
    io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading stdin: {e}"))?;

    // Hook CLI denies self-declared exception headers unless explicitly granted by operator flag.
    let config = PolicyConfig {
        lang_config: LangPolicyConfig {
            approved_exception_categories: approved_exceptions,
        },
        allowed_tools,
        ..PolicyConfig::default()
    };

    // Decode UTF-8 and parse JSON, emitting structured fail-closed output either way.
    let parsed: std::result::Result<HookInput, String> = std::str::from_utf8(&buf)
        .map_err(|e| e.to_string())
        .and_then(|raw| serde_json::from_str::<HookInput>(raw).map_err(|e| e.to_string()));

    let out = match parsed {
        Err(detail) => malformed_input_output(&detail, now_ms),
        Ok(input) => {
            let session_id = input.session_id.trim().to_string();
            let needs_persisted_state = !session_id.is_empty() && is_stateful_hook(&input);
            if needs_persisted_state {
                let root = SessionStateStore::resolve_root(state_dir.as_deref());
                let store =
                    SessionStateStore::new(&root).map_err(|e| format!("policy state: {e}"))?;
                let (output, _) = store
                    .with_locked_state(&session_id, config, now_ms, |engine| {
                        engine.evaluate(&input, now_ms)
                    })
                    .map_err(|e| format!("policy state: {e}"))?;
                output
            } else {
                let mut engine = PolicyEngine::new(config);
                engine.evaluate(&input, now_ms)
            }
        }
    };

    // Exit code 2 signals an explicit fail-closed block to Claude Code / Codex hooks.
    let exit_code = match out.decision {
        Decision::Allow => ExitCode::SUCCESS,
        Decision::Block => ExitCode::from(2),
    };
    Ok((out, exit_code))
}

/// Emits a structured fail-closed `Decision::Block` for any internal hook failure
/// and always returns exit code `2` (ADR-001), never `1` or `0`.
fn emit_hook_internal_block(detail: &str, now_ms: u64) -> ExitCode {
    let out = internal_error_output(detail, HookEvent::PreToolUse, now_ms);
    match serde_json::to_string_pretty(&out) {
        Ok(json) => println!("{json}"),
        Err(_) => println!(
            "{{\"decision\":\"block\",\"hook_event_name\":\"PreToolUse\",\"rule_id\":\"policy.hook_internal_error\",\"reason\":\"Fail-closed: internal hook execution error\",\"audit_sha256\":\"{:064x}\"}}",
            now_ms
        ),
    }
    let _ = io::stdout().flush();
    emit_block_stderr(&out);
    ExitCode::from(2)
}

/// Returns `true` when the hook persists cross-process session state for `input`,
/// matching the engine's stateful-tool contract.
fn is_stateful_hook(input: &HookInput) -> bool {
    let tool = input.tool_name.trim().to_ascii_lowercase();
    const STATEFUL: &[&str] = &[
        "write",
        "write_file",
        "edit",
        "edit_file",
        "create_file",
        "apply_patch",
        "multi_edit",
        "notebook_edit",
        "replace_in_file",
        "create",
        "write_text_file",
        "read",
        "read_file",
        "view_file",
        "open_artifact",
        "inspect",
        "open_file",
        "read_text_file",
        "view",
        "cat",
        "head",
        "tail",
        "list_files",
        "send_email",
        "mail_dispatch",
        "upload",
        "publish",
        "gh_release",
        "slack_post",
        "claim_complete",
        "dispatch_deliverable",
        "send_message",
        "email_send",
        "notify",
        "post_message",
        "http_request",
        "fetch",
        "webhook",
        "external_api",
        "worker_dispatch",
        "http_get",
        "http_post",
        "call_api",
    ];
    STATEFUL.contains(&tool.as_str())
}

fn cmd_redact(args: &[String]) -> Result<ExitCode, String> {
    let mut json_mode = false;
    let mut inline_input: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--input" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--input requires a value".to_string())?;
                inline_input = Some(val.clone());
            }
            other => return Err(format!("unknown flag for `redact`: {other}")),
        }
        i += 1;
    }

    let text = match inline_input {
        Some(s) => s,
        None => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed reading stdin: {e}"))?;
            buf
        }
    };

    let report = scan_and_redact(&text);
    if report.truncated {
        // R4-09: never emit partial/unverified output or exit 0 when JSON scan truncated/malformed.
        return Err(
            "Fail-closed: malformed or truncated JSON exceeded safe secret scan; refusing output"
                .to_string(),
        );
    }
    if json_mode {
        let rendered = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("serialize redaction report: {e}"))?;
        println!("{rendered}");
    } else {
        print!("{}", report.redacted);
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_route(args: &[String]) -> Result<ExitCode, String> {
    let mut router = FallbackRouter::default_demo_roster();
    let mut request_id = "cli-route-001".to_string();
    let mut required_context_tokens: u32 = 64_000;
    let mut estimated_cost_micros: u64 = 20_000;
    let now_ms = SystemClock.now_ms();
    let mono_ms = SystemClock.monotonic_ms();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--request-id" => {
                i += 1;
                request_id = args
                    .get(i)
                    .ok_or_else(|| "--request-id requires a value".to_string())?
                    .clone();
            }
            "--context" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--context requires an integer".to_string())?;
                required_context_tokens = raw
                    .parse()
                    .map_err(|e| format!("invalid --context `{raw}`: {e}"))?;
            }
            "--cost-micros" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--cost-micros requires an integer".to_string())?;
                estimated_cost_micros = raw
                    .parse()
                    .map_err(|e| format!("invalid --cost-micros `{raw}`: {e}"))?;
            }
            "--deplete-slot" => {
                i += 1;
                let slot = args
                    .get(i)
                    .ok_or_else(|| "--deplete-slot requires a slot id".to_string())?;
                router
                    .record_failure_at(slot, ProviderFailure::CreditDepleted, now_ms, mono_ms)
                    .map_err(|e| e.to_string())?;
            }
            "--rate-limit-slot" => {
                i += 1;
                let slot = args
                    .get(i)
                    .ok_or_else(|| "--rate-limit-slot requires a slot id".to_string())?;
                router
                    .record_failure_at(slot, ProviderFailure::RateLimited, now_ms, mono_ms)
                    .map_err(|e| e.to_string())?;
            }
            other => return Err(format!("unknown flag for `route`: {other}")),
        }
        i += 1;
    }

    let req = RouteRequest {
        request_id,
        required_context_tokens,
        estimated_cost_micros,
        required_capabilities: BTreeSet::from([Capability::Coding, Capability::Reasoning]),
    };
    // Wall-clock timestamps go in the receipt; cooldown arithmetic uses the
    // monotonic clock so system time changes cannot distort breaker recovery.
    let receipt = router.select_at(&req, now_ms, mono_ms);
    let json = serde_json::to_string_pretty(&receipt)
        .map_err(|e| format!("serialize routing receipt: {e}"))?;
    println!("{json}");

    if receipt.selected_slot_id.is_some() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(3))
    }
}

#[cfg(target_os = "windows")]
fn query_windows_ram_mb() -> (Option<u64>, Option<u64>) {
    let out = match std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$os = Get-CimInstance Win32_OperatingSystem; if ($os) { \"$($os.TotalVisibleMemorySize) $($os.FreePhysicalMemory)\" }",
        ])
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return (None, None),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut parts = text.split_whitespace();
    let total_kb = parts.next().and_then(|s| s.parse::<u64>().ok());
    let free_kb = parts.next().and_then(|s| s.parse::<u64>().ok());
    (
        total_kb.map(|kb| (kb / 1024).max(1)),
        free_kb.map(|kb| kb / 1024),
    )
}

#[cfg(not(target_os = "windows"))]
fn query_proc_meminfo_mb() -> (Option<u64>, Option<u64>) {
    let Ok(meminfo) = fs::read_to_string("/proc/meminfo") else {
        return (None, None);
    };
    let mut total_mb = None;
    let mut free_mb = None;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_mb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .map(|kb| (kb / 1024).max(1));
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            free_mb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .map(|kb| kb / 1024);
        }
    }
    (total_mb, free_mb)
}

fn default_memory_snapshot(
    total_override: Option<u64>,
    free_override: Option<u64>,
    floor_mb: u64,
) -> Result<MemorySnapshot, String> {
    let (os_total_mb, os_free_mb) = if total_override.is_some() && free_override.is_some() {
        (None, None)
    } else {
        #[cfg(target_os = "windows")]
        {
            query_windows_ram_mb()
        }
        #[cfg(not(target_os = "windows"))]
        {
            query_proc_meminfo_mb()
        }
    };
    let total_mb = total_override
        .or(os_total_mb)
        .ok_or_else(|| "unable to determine host total RAM; pass --total-ram-mb".to_string())?;
    let free_mb = free_override
        .or(os_free_mb)
        .ok_or_else(|| "unable to determine host free RAM; pass --free-ram-mb".to_string())?;
    Ok(MemorySnapshot {
        total_mb,
        free_mb,
        safety_floor_mb: floor_mb,
    })
}

fn cmd_supervise(args: &[String]) -> Result<ExitCode, String> {
    let mut job_id = "supervised-job".to_string();
    let mut state_dir = std::env::temp_dir().join("agent-harness-state");
    let mut wall_ms: u64 = 30_000;
    let mut idle_ms: u64 = 15_000;
    let mut mem_mb: u64 = 256;
    let mut total_ram_mb: Option<u64> = None;
    let mut free_ram_mb: Option<u64> = None;
    let mut safety_floor_mb: u64 = 512;
    let mut cmd_start: Option<usize> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cmd_start = Some(i + 1);
                break;
            }
            "--job-id" => {
                i += 1;
                job_id = args
                    .get(i)
                    .ok_or_else(|| "--job-id requires a value".to_string())?
                    .clone();
            }
            "--state-dir" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--state-dir requires a path".to_string())?;
                state_dir = PathBuf::from(raw);
            }
            "--wall-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--wall-ms requires an integer".to_string())?;
                wall_ms = raw
                    .parse()
                    .map_err(|e| format!("invalid --wall-ms `{raw}`: {e}"))?;
            }
            "--idle-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--idle-ms requires an integer".to_string())?;
                idle_ms = raw
                    .parse()
                    .map_err(|e| format!("invalid --idle-ms `{raw}`: {e}"))?;
            }
            "--mem-mb" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--mem-mb requires an integer".to_string())?;
                mem_mb = raw
                    .parse()
                    .map_err(|e| format!("invalid --mem-mb `{raw}`: {e}"))?;
            }
            "--total-ram-mb" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--total-ram-mb requires an integer".to_string())?;
                total_ram_mb = Some(
                    raw.parse()
                        .map_err(|e| format!("invalid --total-ram-mb `{raw}`: {e}"))?,
                );
            }
            "--free-ram-mb" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--free-ram-mb requires an integer".to_string())?;
                free_ram_mb = Some(
                    raw.parse()
                        .map_err(|e| format!("invalid --free-ram-mb `{raw}`: {e}"))?,
                );
            }
            "--safety-floor-mb" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--safety-floor-mb requires an integer".to_string())?;
                safety_floor_mb = raw
                    .parse()
                    .map_err(|e| format!("invalid --safety-floor-mb `{raw}`: {e}"))?;
            }
            other => return Err(format!("unknown flag for `supervise`: {other}")),
        }
        i += 1;
    }

    let start = cmd_start.ok_or_else(|| "expected `-- <PROGRAM> [ARGS...]`".to_string())?;
    let program = args
        .get(start)
        .ok_or_else(|| "missing `<PROGRAM>` after `--`".to_string())?
        .clone();
    let child_args = args[start + 1..].to_vec();

    let store = StateStore::new(state_dir).map_err(|e| e.to_string())?;
    let mut spec = RunSpec::new(job_id, program, child_args);
    spec.wall_timeout_ms = wall_ms;
    spec.idle_timeout_ms = idle_ms;
    spec.requested_mem_mb = mem_mb;

    let supervisor = Supervisor::new(store);
    match supervisor
        .admit_and_run_sampled(
            || {
                default_memory_snapshot(total_ram_mb, free_ram_mb, safety_floor_mb)
                    .map_err(agent_harness::error::HarnessError::InvalidInput)
            },
            &[],
            &spec,
            &SystemClock,
            None,
        )
        .map_err(|e| e.to_string())?
    {
        Ok(outcome) => {
            let json = serde_json::to_string_pretty(&outcome)
                .map_err(|e| format!("serialize supervise outcome: {e}"))?;
            println!("{json}");
            if outcome.reaped {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(4))
            }
        }
        Err(decision) => {
            let json = serde_json::to_string_pretty(&decision)
                .map_err(|e| format!("serialize admission decision: {e}"))?;
            println!("{json}");
            Ok(ExitCode::from(3))
        }
    }
}

fn cmd_eval(args: &[String]) -> Result<ExitCode, String> {
    let mut trials: usize = 5;
    let mut md_out: Option<PathBuf> = None;
    let mut json_out: Option<PathBuf> = None;
    let mut skip_benchmarks = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trials" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--trials requires an integer".to_string())?;
                trials = raw
                    .parse()
                    .map_err(|e| format!("invalid --trials `{raw}`: {e}"))?;
            }
            "--out" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--out requires a file path".to_string())?;
                md_out = Some(PathBuf::from(raw));
            }
            "--json" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--json requires a file path".to_string())?;
                json_out = Some(PathBuf::from(raw));
            }
            "--no-bench" => skip_benchmarks = true,
            other => return Err(format!("unknown flag for `eval`: {other}")),
        }
        i += 1;
    }

    let current_exe = std::env::current_exe().ok();
    let cfg = EvalConfig {
        trials_per_scenario: trials,
        probe_executable: current_exe,
        run_benchmarks: !skip_benchmarks,
        bench_scale_divisor: 1,
    };

    let report = run_eval_suite(&cfg).map_err(|e| e.to_string())?;
    let md = render_markdown_report(&report);
    let json =
        serde_json::to_string_pretty(&report).map_err(|e| format!("serialize eval report: {e}"))?;

    if let Some(path) = &md_out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create dir {:?}: {e}", parent))?;
            }
        }
        fs::write(path, &md).map_err(|e| format!("write {:?}: {e}", path))?;
    }

    if let Some(path) = &json_out {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create dir {:?}: {e}", parent))?;
            }
        }
        fs::write(path, &json).map_err(|e| format!("write {:?}: {e}", path))?;
    }

    println!(
        "eval complete: {}/{} scenarios passed (pass@1={:.2}%, pass^{}={:.2}%), {} benchmarks measured",
        report.scenarios_fully_passed,
        report.total_scenarios,
        report.overall_pass_at_1 * 100.0,
        report.trials_per_scenario,
        report.overall_pass_pow_k * 100.0,
        report.benchmarks.len()
    );

    if report.scenarios_fully_passed == report.total_scenarios {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(1))
    }
}

/// Deterministic cross-platform helper child used for integration tests and
/// real subprocess lifecycle benchmarks without external shell dependencies.
fn cmd_probe_child(args: &[String]) -> Result<ExitCode, String> {
    let mut sleep_ms: u64 = 0;
    let mut exit_code: u8 = 0;
    let mut stdout_msg: Option<String> = None;
    let mut heartbeat_ms: Option<u64> = None;
    let mut ready_file: Option<PathBuf> = None;
    let mut hold_until_removed: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sleep-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--sleep-ms requires an integer".to_string())?;
                sleep_ms = raw
                    .parse()
                    .map_err(|e| format!("invalid --sleep-ms `{raw}`: {e}"))?;
            }
            "--exit-code" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--exit-code requires u8".to_string())?;
                exit_code = raw
                    .parse()
                    .map_err(|e| format!("invalid --exit-code `{raw}`: {e}"))?;
            }
            "--stdout" => {
                i += 1;
                stdout_msg = Some(
                    args.get(i)
                        .ok_or_else(|| "--stdout requires text".to_string())?
                        .clone(),
                );
            }
            "--heartbeat-ms" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--heartbeat-ms requires an integer".to_string())?;
                heartbeat_ms = Some(
                    raw.parse()
                        .map_err(|e| format!("invalid --heartbeat-ms `{raw}`: {e}"))?,
                );
            }
            "--ready-file" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--ready-file requires a path".to_string())?;
                ready_file = Some(PathBuf::from(raw));
            }
            "--hold-until-removed" => {
                i += 1;
                let raw = args
                    .get(i)
                    .ok_or_else(|| "--hold-until-removed requires a path".to_string())?;
                hold_until_removed = Some(PathBuf::from(raw));
            }
            other => return Err(format!("unknown flag for `probe-child`: {other}")),
        }
        i += 1;
    }

    if let Some(ref rf) = ready_file {
        fs::write(rf, b"ready\n").map_err(|e| format!("write ready-file: {e}"))?;
    }

    if let Some(msg) = stdout_msg {
        println!("{msg}");
        let _ = io::stdout().flush();
    }

    if let Some(ref hold_path) = hold_until_removed {
        let cap_ms = if sleep_ms > 0 { sleep_ms } else { 60_000 };
        let start = Instant::now();
        let limit = Duration::from_millis(cap_ms);
        while hold_path.exists() {
            if start.elapsed() >= limit {
                return Err(format!(
                    "probe-child hold-until-removed timed out after {cap_ms}ms while `{}` still existed",
                    hold_path.display()
                ));
            }
            thread::sleep(Duration::from_millis(10));
        }
        return Ok(ExitCode::from(exit_code));
    }

    if sleep_ms > 0 {
        if let Some(hb) = heartbeat_ms {
            let hb = hb.max(5);
            let start = Instant::now();
            let target = Duration::from_millis(sleep_ms);
            let mut tick = 0u64;
            while start.elapsed() < target {
                tick += 1;
                println!("heartbeat-{tick}");
                let _ = io::stdout().flush();
                let remaining = target.saturating_sub(start.elapsed());
                thread::sleep(Duration::from_millis(hb).min(remaining));
            }
        } else {
            thread::sleep(Duration::from_millis(sleep_ms));
        }
    }

    Ok(ExitCode::from(exit_code))
}

fn print_usage() {
    println!(
        "agent-harness {} — fail-closed policy guard, supervisor, router, and eval harness\n\n\
         USAGE:\n\
         \x20 agent-harness hook                                     Evaluate PreToolUse/PostToolUse JSON on stdin\n\
         \x20     [--state-dir DIR]                                  Where per-session state is kept\n\
         \x20     [--allow-tool NAME]...                             Permit a read-only tool; `mcp__x__*` matches by prefix\n\
         \x20     [--allow-lang-exception user|existing|platform]    Accept that `# rust-exception:` header\n\
         \x20 agent-harness redact [--json] [--input TEXT]           Scan and redact secrets & personal paths\n\
         \x20 agent-harness route [--deplete-slot ID] [--context N]  Select fallback model slot + SHA-256 receipt\n\
         \x20 agent-harness supervise [OPTS] -- <PROGRAM> [ARGS...]  Run supervised process with timeout reaping\n\
         \x20 agent-harness eval [--trials N] [--out MD] [--json J]  Run 26 fault-injection evals & 5 benchmarks\n\
         \x20 agent-harness version                                  Print version",
        env!("CARGO_PKG_VERSION")
    );
}
