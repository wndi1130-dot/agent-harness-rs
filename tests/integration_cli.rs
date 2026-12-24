//! End-to-end CLI tests verifying hook stdin/stdout exit codes, redaction,
//! fallback routing, and reproducible eval JSON/Markdown generation.

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-harness")
}

#[test]
fn hook_cli_blocks_destructive_command_with_exit_code_2() -> Result<(), Box<dyn std::error::Error>>
{
    let mut child = Command::new(bin())
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(
            br#"{"hook_event_name":"PreToolUse","session_id":"cli-1","tool_name":"Bash","tool_input":{"command":"git reset --hard HEAD~1"}}"#,
        )?;
    }

    let output = child.wait_with_output()?;
    assert_eq!(output.status.code(), Some(2));
    let parsed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(parsed["decision"], "block");
    assert_eq!(parsed["rule_id"], "shell_footgun.git_reset_hard");
    Ok(())
}

/// Runs `agent-harness hook` and returns `(exit code, stdout JSON, stderr)`.
fn run_hook(
    args: &[&str],
    tool_name: &str,
    tool_input: Value,
) -> Result<(Option<i32>, Value, String), Box<dyn std::error::Error>> {
    let mut child = Command::new(bin())
        .arg("hook")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let event = serde_json::json!({
            "hook_event_name": "PreToolUse",
            "session_id": "",
            "tool_name": tool_name,
            "tool_input": tool_input,
        });
        // An argument error ends the process before it reads stdin.
        let _ = stdin.write_all(event.to_string().as_bytes());
    }
    let output = child.wait_with_output()?;
    Ok((
        output.status.code(),
        serde_json::from_slice(&output.stdout)?,
        String::from_utf8(output.stderr)?,
    ))
}

#[test]
fn hook_cli_explains_a_block_on_stderr_and_stays_quiet_on_allow(
) -> Result<(), Box<dyn std::error::Error>> {
    let (code, json, stderr) = run_hook(
        &[],
        "Bash",
        serde_json::json!({ "command": "git reset --hard HEAD~1" }),
    )?;
    assert_eq!(code, Some(2));
    assert_eq!(json["decision"], "block");
    assert!(
        stderr.starts_with("agent-harness: blocked [shell_footgun.git_reset_hard] "),
        "{stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr}");

    let (code, _, stderr) = run_hook(
        &[],
        "Bash",
        serde_json::json!({ "command": "git status --short" }),
    )?;
    assert_eq!(code, Some(0));
    assert_eq!(stderr, "");
    Ok(())
}

#[test]
fn hook_cli_allow_tool_opens_only_the_named_tools() -> Result<(), Box<dyn std::error::Error>> {
    let glob = || serde_json::json!({ "pattern": "**/*.rs" });
    let (code, json, stderr) = run_hook(&[], "Glob", glob())?;
    assert_eq!(code, Some(2));
    assert_eq!(json["rule_id"], "policy.unregistered_tool");
    assert!(stderr.contains("--allow-tool Glob"), "{stderr}");

    let flags = ["--allow-tool", "Glob", "--allow-tool", "mcp__x__*"];
    assert_eq!(run_hook(&flags, "Glob", glob())?.0, Some(0));
    assert_eq!(run_hook(&flags, "mcp__x__get", glob())?.0, Some(0));
    assert_eq!(run_hook(&flags, "mcp__y__get", glob())?.0, Some(2));

    let reset = serde_json::json!({ "command": "git reset --hard" });
    let (code, json, _) = run_hook(&["--allow-tool", "Bash"], "Bash", reset)?;
    assert_eq!(code, Some(2));
    assert_eq!(json["rule_id"], "shell_footgun.git_reset_hard");

    for bad in [
        &["--allow-tool"][..],
        &["--allow-tool", ""],
        &["--allow-tool", "*"],
    ] {
        let (code, json, stderr) = run_hook(bad, "Glob", glob())?;
        assert_eq!(code, Some(2), "{bad:?}");
        assert_eq!(json["rule_id"], "policy.hook_internal_error", "{bad:?}");
        assert!(stderr.contains("--allow-tool"), "{stderr}");
    }
    Ok(())
}

#[test]
fn hook_cli_fails_closed_on_malformed_json() -> Result<(), Box<dyn std::error::Error>> {
    let mut child = Command::new(bin())
        .arg("hook")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(b"{invalid")?;
    }

    let output = child.wait_with_output()?;
    assert_eq!(output.status.code(), Some(2));
    let parsed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(parsed["decision"], "block");
    assert_eq!(parsed["rule_id"], "policy.malformed_input");
    Ok(())
}

#[test]
fn redact_and_route_cli_work_end_to_end() -> Result<(), Box<dyn std::error::Error>> {
    let redact_out = Command::new(bin())
        .args([
            "redact",
            "--json",
            "--input",
            "key=sk-ant-TEST_FAKE_0000000000000000 path=C:\\Users\\alice\\app",
        ])
        .output()?;
    assert!(redact_out.status.success());
    let redact_json: Value = serde_json::from_slice(&redact_out.stdout)?;
    let text = redact_json["redacted"]
        .as_str()
        .ok_or("missing `redacted` string in redact CLI JSON output")?;
    assert!(!text.contains("sk-ant-TEST_FAKE"));
    assert!(!text.contains("alice"));

    // R4-09 (R7): Unclosed/malformed JSON input MUST fail closed on CLI (`redact --json`) and NEVER leak input.
    let bad_redact = Command::new(bin())
        .args(["redact", "--json", "--input", r#"{"\u0070in":12345678"#])
        .output()?;
    assert!(
        !bad_redact.status.success(),
        "truncated/malformed JSON redact MUST exit non-zero"
    );
    let bad_stdout = String::from_utf8_lossy(&bad_redact.stdout);
    assert!(
        !bad_stdout.contains("12345678"),
        "truncated redact stdout must never contain raw secret: {bad_stdout}"
    );

    let route_out = Command::new(bin())
        .args(["route", "--deplete-slot", "claude-opus"])
        .output()?;
    assert!(route_out.status.success());
    let route_json: Value = serde_json::from_slice(&route_out.stdout)?;
    assert_eq!(route_json["selected_slot_id"], "codex-primary");
    assert!(route_json["receipt_sha256"]
        .as_str()
        .map(|s| s.len() == 64)
        .unwrap_or(false));
    Ok(())
}

#[test]
fn eval_cli_writes_markdown_and_json_artifacts() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!("agent-harness-cli-eval-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let md_path = dir.join("report.md");
    let json_path = dir.join("results.json");

    let out = Command::new(bin())
        .args([
            "eval",
            "--trials",
            "2",
            "--no-bench",
            "--out",
            &md_path.to_string_lossy(),
            "--json",
            &json_path.to_string_lossy(),
        ])
        .output()?;

    assert!(out.status.success());
    let md = fs::read_to_string(&md_path)?;
    assert!(md.contains("Headline Safety Invariants"));

    let json_bytes = fs::read(&json_path)?;
    let report: Value = serde_json::from_slice(&json_bytes)?;
    assert_eq!(report["total_scenarios"], 26);
    assert_eq!(report["scenarios_fully_passed"], 26);

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn hook_cli_internal_error_emits_block_and_exits_2() -> Result<(), Box<dyn std::error::Error>> {
    let dir =
        std::env::temp_dir().join(format!("agent-harness-cli-hook-err-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir)?;
    // Regular file at --state-dir makes SessionStateStore creation fail internally.
    let blocking_file = dir.join("not-a-dir");
    fs::write(&blocking_file, b"file-blocks-state-dir")?;

    let mut child = Command::new(bin())
        .args(["hook", "--state-dir", &blocking_file.to_string_lossy()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(
            br#"{"hook_event_name":"PreToolUse","session_id":"cli-err","tool_name":"Read","tool_input":{"file_path":"a.txt"}}"#,
        )?;
    }

    let output = child.wait_with_output()?;
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        output.status.code(),
        Some(2),
        "internal hook error must exit 2, stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(parsed["decision"], "block");
    Ok(())
}

#[test]
fn supervise_cli_enforces_ram_admission_budget() -> Result<(), Box<dyn std::error::Error>> {
    let dir =
        std::env::temp_dir().join(format!("agent-harness-cli-sup-ram-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let out = Command::new(bin())
        .args([
            "supervise",
            "--job-id",
            "ram-deny-1",
            "--state-dir",
            &dir.to_string_lossy(),
            "--total-ram-mb",
            "4096",
            "--free-ram-mb",
            "600",
            "--safety-floor-mb",
            "512",
            "--mem-mb",
            "256",
            "--",
            bin(),
            "probe-child",
            "--sleep-ms",
            "10",
        ])
        .output()?;

    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        out.status.code(),
        Some(3),
        "supervise CLI must exit 3 when RAM admission denies launch: stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(parsed["outcome"], "queue");
    assert_eq!(parsed["deficit_mb"], 168);
    assert_eq!(parsed["running_growth_headroom_mb"], 0);
    Ok(())
}

#[test]
fn probe_child_hold_until_removed_timeout_fails_closed() -> Result<(), Box<dyn std::error::Error>> {
    let hold_path = std::env::temp_dir().join(format!(
        "agent-harness-hold-timeout-{}.hold",
        std::process::id()
    ));
    fs::write(&hold_path, b"hold\n")?;
    let out = Command::new(bin())
        .args([
            "probe-child",
            "--hold-until-removed",
            &hold_path.to_string_lossy(),
            "--sleep-ms",
            "60",
        ])
        .output()?;
    let _ = fs::remove_file(&hold_path);
    assert!(
        !out.status.success(),
        "probe-child --hold-until-removed MUST fail closed when hold file still exists at cap (code={:?}, stderr={})",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(())
}
