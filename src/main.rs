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
use agent_harness::policy::secret::scan_and_redact;
use agent_harness::policy::{Decision, PolicyConfig, PolicyEngine};
use agent_harness::router::{Capability, FallbackRouter, ProviderFailure, RouteRequest};
use agent_harness::supervisor::runner::{run_supervised, RunSpec};
use agent_harness::supervisor::state::StateStore;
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

fn cmd_hook(_args: &[String]) -> Result<ExitCode, String> {
    let mut raw = String::new();
    io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed reading stdin: {e}"))?;

    let mut engine = PolicyEngine::new(PolicyConfig::default());
    let out = engine.evaluate_json_str(&raw, SystemClock.now_ms());
    let json =
        serde_json::to_string_pretty(&out).map_err(|e| format!("serialize hook output: {e}"))?;
    println!("{json}");

    // Exit code 2 signals an explicit fail-closed block to Claude Code / Codex hooks.
    match out.decision {
        Decision::Allow => Ok(ExitCode::SUCCESS),
        Decision::Block => Ok(ExitCode::from(2)),
    }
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
                router.record_failure(slot, ProviderFailure::CreditDepleted, now_ms);
            }
            "--rate-limit-slot" => {
                i += 1;
                let slot = args
                    .get(i)
                    .ok_or_else(|| "--rate-limit-slot requires a slot id".to_string())?;
                router.record_failure(slot, ProviderFailure::RateLimited, now_ms);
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
    let receipt = router.select(&req, now_ms);
    let json = serde_json::to_string_pretty(&receipt)
        .map_err(|e| format!("serialize routing receipt: {e}"))?;
    println!("{json}");

    if receipt.selected_slot_id.is_some() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::from(3))
    }
}

fn cmd_supervise(args: &[String]) -> Result<ExitCode, String> {
    let mut job_id = "supervised-job".to_string();
    let mut state_dir = std::env::temp_dir().join("agent-harness-state");
    let mut wall_ms: u64 = 30_000;
    let mut idle_ms: u64 = 15_000;
    let mut mem_mb: u64 = 256;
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

    let outcome = run_supervised(&spec, &store, &SystemClock, None).map_err(|e| e.to_string())?;
    let json = serde_json::to_string_pretty(&outcome)
        .map_err(|e| format!("serialize supervise outcome: {e}"))?;
    println!("{json}");
    Ok(ExitCode::SUCCESS)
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
            other => return Err(format!("unknown flag for `probe-child`: {other}")),
        }
        i += 1;
    }

    if let Some(msg) = stdout_msg {
        println!("{msg}");
        let _ = io::stdout().flush();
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
         \x20 agent-harness redact [--json] [--input TEXT]           Scan and redact secrets & personal paths\n\
         \x20 agent-harness route [--deplete-slot ID] [--context N]  Select fallback model slot + SHA-256 receipt\n\
         \x20 agent-harness supervise [OPTS] -- <PROGRAM> [ARGS...]  Run supervised process with timeout reaping\n\
         \x20 agent-harness eval [--trials N] [--out MD] [--json J]  Run 26 fault-injection evals & 5 benchmarks\n\
         \x20 agent-harness version                                  Print version",
        env!("CARGO_PKG_VERSION")
    );
}
