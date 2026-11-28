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
    let text = redact_json["redacted"].as_str().unwrap_or("");
    assert!(!text.contains("sk-ant-TEST_FAKE"));
    assert!(!text.contains("alice"));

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
