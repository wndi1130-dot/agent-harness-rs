//! Fail-closed PreToolUse / PostToolUse policy evaluation engine compatible with
//! Claude Code and Codex hook JSON contracts.

pub mod artifact;
pub mod budget;
pub mod lang;
pub mod secret;
pub mod shell;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hash::sha256_hex;
use crate::policy::artifact::{ArtifactOpenGate, GateCheck};
use crate::policy::budget::{BudgetDecision, EgressBudget, EgressBudgetLimits, EgressRequest};
use crate::policy::lang::{check_language_policy, LangPolicyDecision};
use crate::policy::secret::scan_and_redact;
use crate::policy::shell::check_shell_command;

/// Hook lifecycle phase matching Claude Code / Codex hook events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HookEvent {
    /// Executed before a tool call runs; can block execution.
    PreToolUse,
    /// Executed after a tool call finishes; redacts outputs and records verification.
    PostToolUse,
}

/// JSON input contract received on stdin by hook binaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookInput {
    /// Hook phase (`PreToolUse` or `PostToolUse`).
    pub hook_event_name: HookEvent,
    /// Optional session identifier for correlation.
    #[serde(default)]
    pub session_id: String,
    /// Name of the tool being invoked (e.g. `Bash`, `Write`, `Read`, `SendEmail`).
    pub tool_name: String,
    /// Tool arguments JSON object.
    #[serde(default)]
    pub tool_input: Value,
    /// Optional tool output payload (populated on `PostToolUse`).
    #[serde(default)]
    pub tool_output: Option<String>,
    /// Optional working directory of the tool call.
    #[serde(default)]
    pub cwd: Option<String>,
}

/// Deterministic decision emitted by [`PolicyEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// Tool call is permitted.
    Allow,
    /// Tool call is denied (fail-closed).
    Block,
}

/// Structured hook output emitted as JSON on stdout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookOutput {
    /// Final policy decision (`allow` or `block`).
    pub decision: Decision,
    /// Echoed hook phase.
    pub hook_event_name: HookEvent,
    /// Rule identifier responsible for the verdict.
    pub rule_id: String,
    /// Human-readable rationale.
    pub reason: String,
    /// Redacted preview of sensitive text when redaction occurred.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redacted_preview: Option<String>,
    /// Deterministic SHA-256 digest of the decision record for audit trails.
    pub audit_sha256: String,
}

/// Toggleable configuration for [`PolicyEngine`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyConfig {
    /// Block outbound/tool payloads containing raw credentials.
    pub block_raw_secrets: bool,
    /// Block shell footguns (destructive rm/git, mass-kill, heredoc traps, unsupported effort).
    pub block_shell_footguns: bool,
    /// Enforce 4-state `Empty -> Written -> Opened -> Verified` gate on external dispatch tools.
    pub enforce_artifact_open_gate: bool,
    /// Enforce per-task external egress budget.
    pub enforce_egress_budget: bool,
    /// Enforce hard-block Rust-first language policy on reusable scripts.
    pub enforce_lang_policy: bool,
    /// Per-task egress budget limits.
    pub egress_limits: EgressBudgetLimits,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            block_raw_secrets: true,
            block_shell_footguns: true,
            enforce_artifact_open_gate: true,
            enforce_egress_budget: true,
            enforce_lang_policy: true,
            egress_limits: EgressBudgetLimits::default(),
        }
    }
}

/// Stateful fail-closed policy guard combining all five deterministic rules.
#[derive(Debug, Clone)]
pub struct PolicyEngine {
    config: PolicyConfig,
    artifact_gate: ArtifactOpenGate,
    egress_budget: EgressBudget,
}

impl PolicyEngine {
    /// Constructs a new [`PolicyEngine`] with the supplied configuration.
    pub fn new(config: PolicyConfig) -> Self {
        let egress_budget = EgressBudget::new(config.egress_limits.clone());
        Self {
            config,
            artifact_gate: ArtifactOpenGate::new(),
            egress_budget,
        }
    }

    /// Returns a reference to the artifact open-gate state machine.
    pub fn artifact_gate(&self) -> &ArtifactOpenGate {
        &self.artifact_gate
    }

    /// Returns a mutable reference to the artifact open-gate state machine.
    pub fn artifact_gate_mut(&mut self) -> &mut ArtifactOpenGate {
        &mut self.artifact_gate
    }

    /// Returns a reference to the egress budget tracker.
    pub fn egress_budget(&self) -> &EgressBudget {
        &self.egress_budget
    }

    /// Parses raw JSON stdin bytes and evaluates them fail-closed.
    ///
    /// Malformed JSON NEVER fails open; it returns a structured `Decision::Block`
    /// with rule ID `policy.malformed_input`.
    pub fn evaluate_json_str(&mut self, raw_json: &str, now_ms: u64) -> HookOutput {
        match serde_json::from_str::<HookInput>(raw_json) {
            Ok(input) => self.evaluate(&input, now_ms),
            Err(err) => make_output(
                Decision::Block,
                HookEvent::PreToolUse,
                "policy.malformed_input",
                format!("Fail-closed: malformed hook JSON ({err})"),
                None,
                now_ms,
            ),
        }
    }

    /// Evaluates a parsed [`HookInput`] across all enabled deterministic rules.
    pub fn evaluate(&mut self, input: &HookInput, now_ms: u64) -> HookOutput {
        if input.tool_name.trim().is_empty() {
            return make_output(
                Decision::Block,
                input.hook_event_name,
                "policy.missing_tool_name",
                "Fail-closed: empty `tool_name` is not permitted".to_string(),
                None,
                now_ms,
            );
        }

        match input.hook_event_name {
            HookEvent::PreToolUse => self.evaluate_pre_tool(input, now_ms),
            HookEvent::PostToolUse => self.evaluate_post_tool(input, now_ms),
        }
    }

    fn evaluate_pre_tool(&mut self, input: &HookInput, now_ms: u64) -> HookOutput {
        let tool_lower = input.tool_name.to_ascii_lowercase();

        // 1. Secret redaction / egress secret guard
        if self.config.block_raw_secrets {
            let serialized = serde_json::to_string(&input.tool_input).unwrap_or_default();
            let report = scan_and_redact(&serialized);
            if report.has_credentials() {
                let first_rule = report
                    .findings
                    .first()
                    .map(|f| f.rule_id.as_str())
                    .unwrap_or("secret_redaction.credential");
                return make_output(
                    Decision::Block,
                    HookEvent::PreToolUse,
                    first_rule,
                    format!(
                        "Blocked tool `{}`: detected {} raw credential(s) in tool input",
                        input.tool_name,
                        report.findings.len()
                    ),
                    Some(report.redacted),
                    now_ms,
                );
            }
        }

        // 2. Shell footgun guard
        if self.config.block_shell_footguns && is_shell_tool(&tool_lower) {
            let cmd = extract_string_field(&input.tool_input, &["command", "cmd", "script"]);
            match cmd {
                None => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        "shell_footgun.missing_command",
                        "Fail-closed: shell tool invocation missing `command` field".to_string(),
                        None,
                        now_ms,
                    );
                }
                Some(command) => {
                    if let Some(hit) = check_shell_command(&command) {
                        return make_output(
                            Decision::Block,
                            HookEvent::PreToolUse,
                            &hit.rule_id,
                            hit.reason,
                            None,
                            now_ms,
                        );
                    }
                }
            }
        }

        // 3. Language policy guard on file writes
        if self.config.enforce_lang_policy && is_write_tool(&tool_lower) {
            if let (Some(path), Some(content)) = (
                extract_string_field(&input.tool_input, &["file_path", "path", "target"]),
                extract_string_field(&input.tool_input, &["content", "text", "body"]),
            ) {
                if let LangPolicyDecision::Blocked { rule_id, reason } =
                    check_language_policy(&path, &content)
                {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        &rule_id,
                        reason,
                        None,
                        now_ms,
                    );
                }
            }
        }

        // 4. Artifact open-gate guard on external dispatch / completion tools
        if self.config.enforce_artifact_open_gate && is_dispatch_tool(&tool_lower) {
            let targets = extract_target_paths(&input.tool_input);
            if let GateCheck::Blocked {
                rule_id,
                path,
                reason,
            } = self.artifact_gate.check_ready_for_dispatch(&targets)
            {
                let detail = if path.is_empty() {
                    reason
                } else {
                    format!("{reason} (`{path}`)")
                };
                return make_output(
                    Decision::Block,
                    HookEvent::PreToolUse,
                    &rule_id,
                    detail,
                    None,
                    now_ms,
                );
            }
        }

        // 5. Per-task egress budget guard on outbound tools
        if self.config.enforce_egress_budget && is_egress_tool(&tool_lower) {
            let host = extract_string_field(&input.tool_input, &["host", "url", "endpoint"])
                .map(|raw| extract_host(&raw))
                .unwrap_or_default();
            let payload_bytes = serde_json::to_string(&input.tool_input)
                .map(|s| s.len() as u64)
                .unwrap_or(0);
            let estimated_cost_micros = input
                .tool_input
                .get("estimated_cost_micros")
                .and_then(Value::as_u64)
                .unwrap_or(0);

            let req = EgressRequest {
                host,
                payload_bytes,
                estimated_cost_micros,
            };
            if let BudgetDecision::Blocked { rule_id, reason } =
                self.egress_budget.check_and_reserve(&req)
            {
                return make_output(
                    Decision::Block,
                    HookEvent::PreToolUse,
                    &rule_id,
                    reason,
                    None,
                    now_ms,
                );
            }
        }

        make_output(
            Decision::Allow,
            HookEvent::PreToolUse,
            "policy.allow",
            format!(
                "Allowed `{}` after all fail-closed checks passed",
                input.tool_name
            ),
            None,
            now_ms,
        )
    }

    fn evaluate_post_tool(&mut self, input: &HookInput, now_ms: u64) -> HookOutput {
        let tool_lower = input.tool_name.to_ascii_lowercase();

        // Update ArtifactOpenGate transitions on Write / Read observations.
        if is_write_tool(&tool_lower) {
            if let (Some(path), Some(content)) = (
                extract_string_field(&input.tool_input, &["file_path", "path", "target"]),
                extract_string_field(&input.tool_input, &["content", "text", "body"]),
            ) {
                let digest = sha256_hex(content.as_bytes());
                let _ = self.artifact_gate.record_write(&path, digest, now_ms);
            }
        } else if is_read_tool(&tool_lower) {
            if let Some(path) =
                extract_string_field(&input.tool_input, &["file_path", "path", "target"])
            {
                if let Some(observed) = &input.tool_output {
                    let digest = sha256_hex(observed.as_bytes());
                    let _ = self.artifact_gate.record_open(&path, digest, now_ms);
                }
            }
        }

        // Redact any secrets/personal paths observed in tool output.
        if let Some(output_text) = &input.tool_output {
            let report = scan_and_redact(output_text);
            if report.has_findings() {
                return make_output(
                    Decision::Allow,
                    HookEvent::PostToolUse,
                    "secret_redaction.output_sanitized",
                    format!(
                        "Sanitized {} sensitive span(s) from `{}` output",
                        report.findings.len(),
                        input.tool_name
                    ),
                    Some(report.redacted),
                    now_ms,
                );
            }
        }

        make_output(
            Decision::Allow,
            HookEvent::PostToolUse,
            "policy.post_ok",
            format!("PostToolUse recorded for `{}`", input.tool_name),
            None,
            now_ms,
        )
    }
}

fn make_output(
    decision: Decision,
    hook_event_name: HookEvent,
    rule_id: &str,
    reason: String,
    redacted_preview: Option<String>,
    now_ms: u64,
) -> HookOutput {
    let canonical = format!("{decision:?}|{hook_event_name:?}|{rule_id}|{reason}|{now_ms}");
    let audit_sha256 = sha256_hex(canonical.as_bytes());
    HookOutput {
        decision,
        hook_event_name,
        rule_id: rule_id.to_string(),
        reason,
        redacted_preview,
        audit_sha256,
    }
}

fn is_shell_tool(tool_lower: &str) -> bool {
    matches!(
        tool_lower,
        "bash" | "shell" | "run_command" | "powershell" | "terminal" | "exec"
    )
}

fn is_write_tool(tool_lower: &str) -> bool {
    matches!(
        tool_lower,
        "write" | "write_file" | "edit" | "edit_file" | "create_file"
    )
}

fn is_read_tool(tool_lower: &str) -> bool {
    matches!(
        tool_lower,
        "read" | "read_file" | "view_file" | "open_artifact" | "inspect"
    )
}

fn is_dispatch_tool(tool_lower: &str) -> bool {
    matches!(
        tool_lower,
        "send_email"
            | "mail_dispatch"
            | "upload"
            | "publish"
            | "gh_release"
            | "slack_post"
            | "claim_complete"
            | "dispatch_deliverable"
    )
}

fn is_egress_tool(tool_lower: &str) -> bool {
    is_dispatch_tool(tool_lower)
        || matches!(
            tool_lower,
            "http_request" | "fetch" | "webhook" | "external_api" | "worker_dispatch"
        )
}

fn extract_string_field(val: &Value, keys: &[&str]) -> Option<String> {
    let obj = val.as_object()?;
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(Value::as_str) {
            return Some(s.to_string());
        }
    }
    None
}

fn extract_target_paths(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let Some(obj) = val.as_object() else {
        return out;
    };
    if let Some(arr) = obj
        .get("artifacts")
        .or_else(|| obj.get("attachments"))
        .and_then(Value::as_array)
    {
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push(s.to_string());
            }
        }
    }
    for key in ["artifact_path", "file_path", "path"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            out.push(s.to_string());
        }
    }
    out
}

fn extract_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    without_scheme
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fails_closed_on_malformed_json() {
        let mut engine = PolicyEngine::new(PolicyConfig::default());
        let out = engine.evaluate_json_str("{not valid json", 1_000);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "policy.malformed_input");
    }

    #[test]
    fn enforces_write_open_verify_before_dispatch() {
        let mut engine = PolicyEngine::new(PolicyConfig::default());
        let write_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s1".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "out/brief.md", "content": "# Verified Brief" }),
            tool_output: None,
            cwd: None,
        };
        assert_eq!(engine.evaluate(&write_post, 10).decision, Decision::Allow);

        let send_before_open = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({ "host": "smtp.example.com", "artifact_path": "out/brief.md" }),
            tool_output: None,
            cwd: None,
        };
        let blocked = engine.evaluate(&send_before_open, 20);
        assert_eq!(blocked.decision, Decision::Block);
        assert_eq!(blocked.rule_id, "artifact_open_gate.not_opened");

        let read_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s1".to_string(),
            tool_name: "Read".to_string(),
            tool_input: json!({ "file_path": "out/brief.md" }),
            tool_output: Some("# Verified Brief".to_string()),
            cwd: None,
        };
        assert_eq!(engine.evaluate(&read_post, 30).decision, Decision::Allow);

        let send_after_verify = engine.evaluate(&send_before_open, 40);
        assert_eq!(send_after_verify.decision, Decision::Allow);
    }
}
