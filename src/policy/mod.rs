//! Fail-closed PreToolUse / PostToolUse policy evaluation engine compatible with
//! Claude Code and Codex hook JSON contracts.

pub mod artifact;
pub mod budget;
pub mod lang;
pub mod secret;
pub mod shell;
pub mod state;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::hash::sha256_hex;
use crate::policy::artifact::{normalize_tool_path, ArtifactOpenGate, GateCheck};
use crate::policy::budget::{BudgetDecision, EgressBudget, EgressBudgetLimits, EgressRequest};
use crate::policy::lang::{
    check_language_policy_with_config, LangPolicyConfig, LangPolicyDecision,
};
use crate::policy::secret::scan_and_redact;
use crate::policy::shell::{check_shell_argv, check_shell_command, ShellFootgunHit};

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

impl Decision {
    fn as_token(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Block => "block",
        }
    }
}

impl HookEvent {
    fn as_token(self) -> &'static str {
        match self {
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
        }
    }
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
    /// Explicit allowlist of additional read-only analysis tools considered safe.
    /// A trailing `*` matches by prefix (`mcp__github__*`); a bare `*` matches nothing.
    #[serde(default)]
    pub allowed_tools: BTreeSet<String>,
    /// Operator-approved `rust-exception` grants for the language policy.
    #[serde(default)]
    pub lang_config: LangPolicyConfig,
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
            allowed_tools: BTreeSet::new(),
            lang_config: LangPolicyConfig::default(),
        }
    }
}

/// Persistable per-session policy state (artifact gate + egress budget usage).
///
/// Derived purely from `serde`, so the entire state can be atomically written to
/// disk between independent hook CLI invocations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyState {
    /// Artifact open-gate FSM state.
    pub artifact_gate: ArtifactOpenGate,
    /// Egress budget usage counters.
    pub egress_budget: EgressBudget,
}

/// Resolved tool taxonomy used for fail-closed registry dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ToolKind {
    /// Shell command execution.
    Shell,
    /// File write / edit.
    Write,
    /// File read / inspection.
    Read,
    /// External dispatch or completion claim.
    Dispatch,
    /// Outbound network egress.
    Egress,
    /// Explicitly allowlisted read-only analysis tool.
    SafeAnalysis,
}

impl ToolKind {
    /// Returns `true` when evaluating this tool mutates persistent session state.
    const fn is_stateful(self) -> bool {
        matches!(
            self,
            Self::Write | Self::Read | Self::Dispatch | Self::Egress
        )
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

    /// Constructs an engine restored from persisted [`PolicyState`], re-applying
    /// the current configuration limits while preserving usage counters.
    pub fn with_state(config: PolicyConfig, state: PolicyState) -> Self {
        let egress_budget = EgressBudget::with_usage(
            config.egress_limits.clone(),
            state.egress_budget.calls_used(),
            state.egress_budget.bytes_used(),
            state.egress_budget.cost_used_micros(),
        );
        Self {
            config,
            artifact_gate: state.artifact_gate,
            egress_budget,
        }
    }

    /// Exports the persistable portion of the engine state.
    pub fn export_state(&self) -> PolicyState {
        PolicyState {
            artifact_gate: self.artifact_gate.clone(),
            egress_budget: self.egress_budget.clone(),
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
        self.evaluate_json_bytes(raw_json.as_bytes(), now_ms)
    }

    /// Parses raw UTF-8 stdin bytes (validated by the caller) and evaluates them.
    pub fn evaluate_json_bytes(&mut self, raw_bytes: &[u8], now_ms: u64) -> HookOutput {
        let parsed = std::str::from_utf8(raw_bytes)
            .map_err(|err| err.to_string())
            .and_then(|raw| serde_json::from_str::<HookInput>(raw).map_err(|err| err.to_string()));
        match parsed {
            Ok(input) => self.evaluate(&input, now_ms),
            Err(err) => malformed_input_output(err.as_str(), now_ms),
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

        let tool_lower = input.tool_name.trim().to_ascii_lowercase();
        let Some(kind) = classify_tool(&tool_lower, &self.config.allowed_tools) else {
            return make_output(
                Decision::Block,
                input.hook_event_name,
                "policy.unregistered_tool",
                format!(
                    "Fail-closed: tool `{0}` is not in the registered taxonomy and is not allowlisted \
                     (the operator can permit it with `agent-harness hook --allow-tool {0}`)",
                    input.tool_name
                ),
                None,
                now_ms,
            );
        };

        if kind.is_stateful() && input.session_id.trim().is_empty() {
            return make_output(
                Decision::Block,
                input.hook_event_name,
                "policy.missing_session_id",
                "Fail-closed: stateful tool evaluation requires a non-empty `session_id`"
                    .to_string(),
                None,
                now_ms,
            );
        }

        match input.hook_event_name {
            HookEvent::PreToolUse => self.evaluate_pre_tool(input, kind, now_ms),
            HookEvent::PostToolUse => self.evaluate_post_tool(input, kind, now_ms),
        }
    }

    fn evaluate_pre_tool(&mut self, input: &HookInput, kind: ToolKind, now_ms: u64) -> HookOutput {
        let cwd = input.cwd.as_deref();

        // 1. Secret redaction / egress secret guard (F-08, R4-09: fail-closed and consistent scan_budget_exceeded priority)
        if self.config.block_raw_secrets {
            let serialized = serde_json::to_string(&input.tool_input).unwrap_or_default();
            let report = scan_and_redact(&serialized);
            let mut scan_truncated = report.truncated;
            if !scan_truncated && report.has_credentials() && kind == ToolKind::Write {
                if let Ok(write_targets) =
                    extract_write_payloads(&input.tool_name, &input.tool_input, cwd, false)
                {
                    for (_, content) in &write_targets {
                        if scan_and_redact(content).truncated {
                            scan_truncated = true;
                            break;
                        }
                    }
                }
            }
            if report.has_credentials() || scan_truncated {
                let first_rule = if scan_truncated {
                    "secret_redaction.scan_budget_exceeded"
                } else {
                    report
                        .findings
                        .first()
                        .map(|f| f.rule_id.as_str())
                        .unwrap_or("secret_redaction.credential")
                };
                let safe_preview = if scan_truncated {
                    None
                } else {
                    Some(report.redacted)
                };
                return make_output(
                    Decision::Block,
                    HookEvent::PreToolUse,
                    first_rule,
                    format!(
                        "Blocked tool `{}`: detected {} raw credential(s) in tool input (scan_truncated={})",
                        input.tool_name,
                        report.findings.len(),
                        scan_truncated
                    ),
                    safe_preview,
                    now_ms,
                );
            }
        }

        // 2. Shell footgun guard (command string or structured argv)
        if self.config.block_shell_footguns && kind == ToolKind::Shell {
            match shell_hit_for_input(&input.tool_input) {
                Err(reason) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        "shell_footgun.missing_command",
                        reason,
                        None,
                        now_ms,
                    );
                }
                Ok(Some(hit)) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        &hit.rule_id,
                        hit.reason,
                        None,
                        now_ms,
                    );
                }
                Ok(None) => {}
            }
        }

        // 3. Post-edit structural/file/secret validation (always enforced on Write tools, even if
        // `enforce_lang_policy` is disabled) + optional language policy guard (`R4-03`).
        if kind == ToolKind::Write {
            let write_targets =
                match extract_write_payloads(&input.tool_name, &input.tool_input, cwd, false) {
                    Ok(fields) => fields,
                    Err(reason) => {
                        return make_output(
                            Decision::Block,
                            HookEvent::PreToolUse,
                            "policy.invalid_write_fields",
                            reason,
                            None,
                            now_ms,
                        );
                    }
                };
            for (path, content) in write_targets {
                if self.config.block_raw_secrets {
                    let post_edit_report = scan_and_redact(&content);
                    if post_edit_report.has_credentials() || post_edit_report.truncated {
                        let first_rule = if post_edit_report.truncated {
                            "secret_redaction.scan_budget_exceeded"
                        } else {
                            post_edit_report
                                .findings
                                .first()
                                .map(|f| f.rule_id.as_str())
                                .unwrap_or("secret_redaction.credential")
                        };
                        let safe_preview = if post_edit_report.truncated {
                            None
                        } else {
                            Some(post_edit_report.redacted)
                        };
                        return make_output(
                            Decision::Block,
                            HookEvent::PreToolUse,
                            first_rule,
                            format!(
                                "Blocked tool `{}`: assembled content for `{path}` contains credential or exceeded scan budget",
                                input.tool_name
                            ),
                            safe_preview,
                            now_ms,
                        );
                    }
                }
                if self.config.enforce_lang_policy {
                    if let LangPolicyDecision::Blocked { rule_id, reason } =
                        check_language_policy_with_config(&path, &content, &self.config.lang_config)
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
        }

        // 4. Artifact open-gate guard on external dispatch / completion tools
        let targets = match extract_target_paths_with_cwd(&input.tool_input, cwd) {
            TargetExtraction::Paths(paths) => Some(paths),
            TargetExtraction::Malformed(detail) => {
                if kind == ToolKind::Dispatch || kind == ToolKind::Egress {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        "artifact_open_gate.malformed_targets",
                        format!("Fail-closed: unparseable target/attachment entry ({detail})"),
                        None,
                        now_ms,
                    );
                }
                None
            }
        };

        if self.config.enforce_artifact_open_gate && kind == ToolKind::Dispatch {
            let raw_targets = match &targets {
                Some(paths) => paths.clone(),
                None => Vec::new(),
            };
            let normalized: Vec<String> = raw_targets
                .iter()
                .map(|path| normalize_tool_path(path, cwd))
                .collect();
            let cwd_path = cwd.map(PathBuf::from);
            if let GateCheck::Blocked {
                rule_id,
                path,
                reason,
            } = self
                .artifact_gate
                .check_ready_for_dispatch_in(&normalized, cwd_path.as_deref())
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
        if self.config.enforce_egress_budget
            && matches!(kind, ToolKind::Egress | ToolKind::Dispatch)
        {
            let requested_host = match extract_unique_string_field(
                &input.tool_input,
                &[
                    "host",
                    "url",
                    "endpoint",
                    "target_host",
                    "webhook_url",
                    "destination",
                ],
                "egress host/url",
            ) {
                Ok(val) => val.unwrap_or_default(),
                Err(reason) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        "egress_budget.invalid_host",
                        reason,
                        None,
                        now_ms,
                    );
                }
            };
            // Pass raw `requested_host` directly into `EgressBudget::check_and_reserve` so
            // `normalize_egress_host` runs strictly ONCE without lossy double-normalization (`F-06`).
            let host = requested_host;

            let mut payload_bytes = match serde_json::to_string(&input.tool_input) {
                Ok(serialized) => serialized.len() as u64,
                Err(_) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        "egress_budget.unserializable_payload",
                        "Fail-closed: tool input could not be serialized for byte accounting"
                            .to_string(),
                        None,
                        now_ms,
                    );
                }
            };
            let attachment_paths = targets.clone().unwrap_or_default();
            let attachment_total = match attachment_bytes(&attachment_paths, cwd) {
                Ok(total) => total,
                Err(detail) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        "egress_budget.attachment_unreadable",
                        format!("Fail-closed: {detail}"),
                        None,
                        now_ms,
                    );
                }
            };
            payload_bytes = match payload_bytes.checked_add(attachment_total) {
                Some(total) => total,
                None => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        "egress_budget.byte_overflow",
                        "Fail-closed: egress payload byte count overflowed".to_string(),
                        None,
                        now_ms,
                    );
                }
            };

            let estimated_cost_micros = match parse_estimated_cost(&input.tool_input) {
                Ok(cost) => cost,
                Err((rule_id, reason)) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PreToolUse,
                        rule_id,
                        reason,
                        None,
                        now_ms,
                    );
                }
            };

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

    fn evaluate_post_tool(&mut self, input: &HookInput, kind: ToolKind, now_ms: u64) -> HookOutput {
        let cwd = input.cwd.as_deref();

        // Update ArtifactOpenGate transitions on Write / Read observations.
        // A failed Write/Read observation is a policy violation, never `Allow`:
        // recording must not be skipped silently, or the FSM would stay stale.
        if kind == ToolKind::Write {
            match extract_write_payloads(&input.tool_name, &input.tool_input, cwd, true) {
                Err(reason) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PostToolUse,
                        "policy.invalid_write_fields",
                        reason,
                        None,
                        now_ms,
                    );
                }
                Ok(write_targets) => {
                    for (path, content) in write_targets {
                        let key = normalize_tool_path(&path, cwd);
                        let digest = sha256_hex(content.as_bytes());
                        if let Err(err) = self.artifact_gate.record_write(&key, digest, now_ms) {
                            return fsm_error_output(
                                HookEvent::PostToolUse,
                                "policy.artifact_record_write_failed",
                                err,
                                now_ms,
                            );
                        }
                    }
                }
            }
        } else if kind == ToolKind::Read {
            match required_read_path(&input.tool_input) {
                Err(reason) => {
                    return make_output(
                        Decision::Block,
                        HookEvent::PostToolUse,
                        "policy.invalid_read_fields",
                        reason,
                        None,
                        now_ms,
                    );
                }
                Ok(path) => match &input.tool_output {
                    Some(observed) => {
                        let key = normalize_tool_path(&path, cwd);
                        let digest = sha256_hex(observed.as_bytes());
                        if let Err(err) = self.artifact_gate.record_open(&key, digest, now_ms) {
                            return fsm_error_output(
                                HookEvent::PostToolUse,
                                "policy.artifact_record_open_failed",
                                err,
                                now_ms,
                            );
                        }
                    }
                    None => {
                        return make_output(
                            Decision::Block,
                            HookEvent::PostToolUse,
                            "policy.invalid_read_fields",
                            "Fail-closed: Read observation missing `tool_output`; cannot verify artifact"
                                .to_string(),
                            None,
                            now_ms,
                        );
                    }
                },
            }
        }

        // Redact any secrets/personal paths observed in tool output (`F-08`: block if truncated).
        if let Some(output_text) = &input.tool_output {
            let report = scan_and_redact(output_text);
            if report.truncated {
                return make_output(
                    Decision::Block,
                    HookEvent::PostToolUse,
                    "secret_redaction.scan_budget_exceeded",
                    format!(
                        "Fail-closed: JSON secret scan limit exceeded on `{}` output",
                        input.tool_name
                    ),
                    None,
                    now_ms,
                );
            }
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

/// Builds a fail-closed output for non-UTF-8 or otherwise unparseable stdin.
pub fn malformed_input_output(detail: &str, now_ms: u64) -> HookOutput {
    make_output(
        Decision::Block,
        HookEvent::PreToolUse,
        "policy.malformed_input",
        format!("Fail-closed: malformed hook input ({detail})"),
        None,
        now_ms,
    )
}

/// Builds the structured fail-closed output emitted for any internal hook failure
/// (stdin read, state directory, lock acquisition, corrupted state load, or save).
///
/// The CLI must translate this into exit code `2`, never `1` (ADR-001).
pub fn internal_error_output(detail: &str, hook_event_name: HookEvent, now_ms: u64) -> HookOutput {
    let redacted = crate::policy::secret::scan_and_redact(detail).redacted;
    make_output(
        Decision::Block,
        hook_event_name,
        "policy.hook_internal_error",
        format!("Fail-closed: internal hook execution error: {redacted}"),
        Some(redacted),
        now_ms,
    )
}

/// Returns `true` when `preview` was audited into `audit_sha256` (used by tests
/// and downstream verifiers to confirm the preview is bound).
pub fn audit_binds_preview(preview: &str, audit_sha256: &str) -> bool {
    let mut canonical = String::new();
    length_prefixed_append(&mut canonical, "decision", "allow");
    length_prefixed_append(&mut canonical, "hook_event_name", "PreToolUse");
    length_prefixed_append(&mut canonical, "rule_id", "policy.allow");
    length_prefixed_append(&mut canonical, "reason", "");
    length_prefixed_append(&mut canonical, "redacted_preview_present", "1");
    length_prefixed_append(&mut canonical, "redacted_preview", preview);
    length_prefixed_append(&mut canonical, "now_ms", "0");
    sha256_hex(canonical.as_bytes()) == audit_sha256
}

fn length_prefixed_append(buffer: &mut String, label: &str, value: &str) {
    buffer.push_str(&label.len().to_string());
    buffer.push(':');
    buffer.push_str(label);
    buffer.push(':');
    buffer.push_str(&value.len().to_string());
    buffer.push(':');
    buffer.push_str(value);
    buffer.push(';');
}

fn make_output(
    decision: Decision,
    hook_event_name: HookEvent,
    rule_id: &str,
    reason: String,
    redacted_preview: Option<String>,
    now_ms: u64,
) -> HookOutput {
    // Length-prefixed canonical encoding prevents delimiter-injection ambiguity
    // across every audited field, including the optional redacted preview.
    let mut canonical = String::new();
    length_prefixed_append(&mut canonical, "decision", decision.as_token());
    length_prefixed_append(
        &mut canonical,
        "hook_event_name",
        hook_event_name.as_token(),
    );
    length_prefixed_append(&mut canonical, "rule_id", rule_id);
    length_prefixed_append(&mut canonical, "reason", &reason);
    match &redacted_preview {
        Some(preview) => {
            length_prefixed_append(&mut canonical, "redacted_preview_present", "1");
            length_prefixed_append(&mut canonical, "redacted_preview", preview);
        }
        None => {
            length_prefixed_append(&mut canonical, "redacted_preview_present", "0");
            length_prefixed_append(&mut canonical, "redacted_preview", "");
        }
    }
    length_prefixed_append(&mut canonical, "now_ms", &now_ms.to_string());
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

const SHELL_TOOLS: &[&str] = &[
    "bash",
    "shell",
    "run_command",
    "powershell",
    "terminal",
    "exec",
    "sh",
    "zsh",
    "cmd",
    "command",
    "run_shell",
    "shell_command",
    "execute_command",
    "pwsh",
];

const WRITE_TOOLS: &[&str] = &[
    "write",
    "write_file",
    "edit",
    "edit_file",
    "create_file",
    "apply_patch",
    "create",
    "write_text_file",
    "multi_edit",
    "notebook_edit",
    "replace_in_file",
];

const READ_TOOLS: &[&str] = &[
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
];

const DISPATCH_TOOLS: &[&str] = &[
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
];

const EGRESS_TOOLS: &[&str] = &[
    "http_request",
    "fetch",
    "webhook",
    "external_api",
    "worker_dispatch",
    "http_get",
    "http_post",
    "call_api",
];

fn classify_tool(tool_lower: &str, allowed_tools: &BTreeSet<String>) -> Option<ToolKind> {
    if SHELL_TOOLS.contains(&tool_lower) {
        return Some(ToolKind::Shell);
    }
    if WRITE_TOOLS.contains(&tool_lower) {
        return Some(ToolKind::Write);
    }
    if READ_TOOLS.contains(&tool_lower) {
        return Some(ToolKind::Read);
    }
    if DISPATCH_TOOLS.contains(&tool_lower) {
        return Some(ToolKind::Dispatch);
    }
    if EGRESS_TOOLS.contains(&tool_lower) {
        return Some(ToolKind::Egress);
    }
    let allowed = allowed_tools.iter().any(|entry| {
        let entry = entry.trim().to_ascii_lowercase();
        match entry.strip_suffix('*') {
            Some(prefix) => !prefix.is_empty() && tool_lower.starts_with(prefix),
            None => entry == tool_lower,
        }
    });
    if allowed {
        return Some(ToolKind::SafeAnalysis);
    }
    None
}

/// Extracts a shell hazard from either a `command` string or structured `argv`,
/// failing closed if `argv` coexists with command strings or aliases conflict.
fn shell_hit_for_input(tool_input: &Value) -> Result<Option<ShellFootgunHit>, String> {
    let Some(obj) = tool_input.as_object() else {
        return Err("Fail-closed: shell tool invocation missing `command` field".to_string());
    };

    let cmd_str = unique_string_field(obj, &["command", "cmd", "script"], "shell command")?;

    if let Some(argv_val) = obj.get("argv") {
        if cmd_str.is_some() {
            return Err(
                "Fail-closed: shell invocation cannot specify both `argv` and `command`/`cmd`/`script`"
                    .to_string(),
            );
        }
        let Some(arr) = argv_val.as_array() else {
            return Err("Fail-closed: shell `argv` must be an array of strings".to_string());
        };
        let mut argv = Vec::with_capacity(arr.len());
        for item in arr {
            match item.as_str() {
                Some(s) => argv.push(s.to_string()),
                None => {
                    return Err(
                        "Fail-closed: shell `argv` contains a non-string element".to_string()
                    );
                }
            }
        }
        return Ok(check_shell_argv(&argv));
    }

    if let Some(command) = cmd_str {
        return Ok(check_shell_command(&command));
    }

    Err("Fail-closed: shell tool invocation missing `command` field".to_string())
}

enum TargetExtraction {
    Paths(Vec<String>),
    Malformed(String),
}

/// Single-path scalar keys recognized at any nesting depth.
const TARGET_PATH_KEYS: &[&str] = &["file_path", "path", "target", "artifact_path"];

/// Keys whose value is an array of attachment paths/objects.
const NESTED_TARGET_KEYS: &[&str] = &["attachments", "artifacts", "files", "targets"];

#[cfg(test)]
fn extract_target_paths(val: &Value) -> TargetExtraction {
    extract_target_paths_with_cwd(val, None)
}

fn push_declared_target(raw_str: &str, field: &str, out: &mut Vec<String>) -> Result<(), String> {
    if raw_str.is_empty() {
        return Err(format!("`{field}` must not be an empty path string"));
    }
    if cfg!(windows) && raw_str.trim().is_empty() {
        return Err(format!(
            "`{field}` whitespace-only path is invalid on Windows"
        ));
    }
    out.push(raw_str.to_string());
    Ok(())
}

fn extract_target_paths_with_cwd(val: &Value, cwd: Option<&str>) -> TargetExtraction {
    let Some(obj) = val.as_object() else {
        return TargetExtraction::Paths(Vec::new());
    };
    let mut raw: Vec<String> = Vec::new();
    for key in TARGET_PATH_KEYS {
        if let Some(value) = obj.get(*key) {
            match value.as_str() {
                Some(s) => {
                    if let Err(detail) = push_declared_target(s, key, &mut raw) {
                        return TargetExtraction::Malformed(detail);
                    }
                }
                None => {
                    return TargetExtraction::Malformed(format!("`{key}` must be a string path"));
                }
            }
        }
    }

    if let Err(detail) = collect_nested_targets(val, "", false, &mut raw) {
        return TargetExtraction::Malformed(detail);
    }

    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for entry in raw {
        // R4-08: resolve symlinks/junctions against `cwd` BEFORE deduplicating keys so
        // `link/../secret.txt` and `secret.txt` never collapse unless they denote the same inode.
        let resolved_key = crate::policy::artifact::artifact_store_key(
            &crate::policy::artifact::normalize_tool_path(&entry, cwd),
        );
        if seen.insert(resolved_key) {
            out.push(entry);
        }
    }
    TargetExtraction::Paths(out)
}

/// Recursively walks nested JSON values collecting every declared attachment path,
/// so `payload.attachments[*]` and nested objects/arrays cannot hide deliverable paths
/// from the artifact gate or the egress byte accounting (`F-06`, `R4-07`, `R4-08`).
fn collect_nested_targets(
    val: &Value,
    prefix: &str,
    in_attachment_tree: bool,
    out: &mut Vec<String>,
) -> Result<(), String> {
    match val {
        Value::Object(map) => {
            for (key, child) in map {
                let here = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                if NESTED_TARGET_KEYS.contains(&key.as_str()) {
                    collect_target_list(child, &here, out)?;
                } else if TARGET_PATH_KEYS.contains(&key.as_str()) {
                    match child {
                        Value::String(s) => push_declared_target(s, &here, out)?,
                        other => {
                            return Err(format!(
                                "`{here}` must be a string attachment path, got {}",
                                json_type_name(other)
                            ));
                        }
                    }
                } else {
                    collect_nested_targets(child, &here, in_attachment_tree, out)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            if in_attachment_tree {
                return collect_target_list(val, prefix, out);
            }
            for (idx, item) in items.iter().enumerate() {
                collect_nested_targets(item, &format!("{prefix}[{idx}]"), in_attachment_tree, out)?;
            }
            Ok(())
        }
        Value::String(s) if in_attachment_tree => push_declared_target(s, prefix, out),
        Value::Number(_) | Value::Bool(_) if in_attachment_tree => Err(format!(
            "`{prefix}` inside attachment object must be a string, array, or object, got {}",
            json_type_name(val)
        )),
        _ => Ok(()),
    }
}

fn collect_target_list(value: &Value, key: &str, out: &mut Vec<String>) -> Result<(), String> {
    if value.is_object() {
        return collect_nested_targets(value, key, true, out);
    }
    let Some(arr) = value.as_array() else {
        return Err(format!("`{key}` must be an array or object"));
    };
    for (idx, item) in arr.iter().enumerate() {
        let item_field = format!("{key}[{idx}]");
        if let Some(s) = item.as_str() {
            push_declared_target(s, &item_field, out)?;
            continue;
        }
        if item.is_array() {
            collect_target_list(item, &item_field, out)?;
            continue;
        }
        if let Some(item_obj) = item.as_object() {
            let resolved = unique_string_field(
                item_obj,
                &["path", "file_path", "artifact_path", "value", "name"],
                &format!("{item_field} path"),
            )?;
            if let Some(path) = resolved {
                push_declared_target(&path, &format!("{item_field} path"), out)?;
            } else {
                let before_nested = out.len();
                collect_nested_targets(item, &item_field, true, out)?;
                if out.len() == before_nested {
                    return Err(format!("`{item_field}` object has no string path field"));
                }
                continue;
            }
            for (member_key, member_val) in item_obj {
                if ["path", "file_path", "artifact_path", "value", "name"]
                    .contains(&member_key.as_str())
                {
                    continue;
                }
                collect_nested_targets(
                    member_val,
                    &format!("{item_field}.{member_key}"),
                    true,
                    out,
                )?;
            }
            continue;
        }
        return Err(format!(
            "`{item_field}` is neither a path string nor an object"
        ));
    }
    Ok(())
}

fn json_type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Sums the on-disk sizes of every attachment path.
///
/// Fails closed (`Err`) when `fs::metadata` cannot be read for one of the declared
/// attachments, so an unreadable or missing deliverable can never shrink the
/// counted payload below its real size.
fn attachment_bytes(paths: &[String], cwd: Option<&str>) -> Result<u64, String> {
    let mut total = 0u64;
    for raw in paths {
        let normalized = normalize_tool_path(raw, cwd);
        if normalized.is_empty() {
            return Err(format!(
                "attachment path `{}` normalizes to an empty path",
                raw.trim()
            ));
        }
        let path = Path::new(&normalized);
        let metadata = fs::metadata(path)
            .map_err(|err| format!("cannot stat attachment `{normalized}`: {err}"))?;
        if metadata.is_file() {
            total = total
                .checked_add(metadata.len())
                .ok_or_else(|| "attachment byte total overflowed".to_string())?;
        } else {
            return Err(format!("attachment `{normalized}` is not a regular file"));
        }
    }
    Ok(total)
}

fn parse_estimated_cost(tool_input: &Value) -> Result<u64, (&'static str, String)> {
    let obj = tool_input.as_object();

    // `priced` must be a JSON boolean when present; a string like `"true"` is a
    // malformed contract and must fail closed rather than defaulting to unpriced.
    if let Some(value) = obj.and_then(|o| o.get("priced")) {
        if !matches!(value, Value::Bool(_)) {
            return Err((
                "egress_budget.invalid_cost",
                "Fail-closed: `priced` must be a boolean when present".to_string(),
            ));
        }
    }

    let mut seen: Option<(&'static str, u64)> = None;
    for key in ["estimated_cost_micros", "estimated_cost"] {
        if let Some(value) = obj.and_then(|o| o.get(key)) {
            let parsed = match value.as_u64() {
                Some(parsed) => parsed,
                None => {
                    return Err((
                        "egress_budget.invalid_cost",
                        format!("Fail-closed: `{key}` must be a non-negative integer"),
                    ));
                }
            };
            if let Some((prev_key, prev_val)) = seen {
                if prev_val != parsed {
                    return Err((
                        "egress_budget.invalid_cost",
                        format!(
                            "Fail-closed: conflicting `{prev_key}` ({prev_val}) and `{key}` ({parsed})"
                        ),
                    ));
                }
            } else {
                seen = Some((key, parsed));
            }
        }
    }

    if let Some((_, cost)) = seen {
        return Ok(cost);
    }

    let priced = obj
        .and_then(|o| o.get("priced"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if priced {
        return Err((
            "egress_budget.missing_cost",
            "Fail-closed: priced egress requires `estimated_cost_micros`".to_string(),
        ));
    }
    Ok(0)
}

fn extract_unique_string_field(
    val: &Value,
    keys: &[&str],
    label: &str,
) -> Result<Option<String>, String> {
    let Some(obj) = val.as_object() else {
        return Ok(None);
    };
    unique_string_field(obj, keys, label)
}

const WRITE_PATH_KEYS: &[&str] = &["file_path", "path", "target", "notebook_path"];
const WRITE_CONTENT_KEYS: &[&str] = &["content", "text", "body"];

fn resolve_tool_path_buf(raw: &str, cwd: Option<&str>) -> PathBuf {
    let normalized = normalize_tool_path(raw, cwd);
    PathBuf::from(normalized)
}

fn apply_single_edit_preview(
    path: &str,
    cwd: Option<&str>,
    old_s: Option<&str>,
    new_s: &str,
    post_tool: bool,
) -> Result<String, String> {
    let resolved = resolve_tool_path_buf(path, cwd);
    if post_tool {
        return fs::read_to_string(&resolved).map_err(|err| {
            format!(
                "Fail-closed: failed reading post-edit target `{}`: {err}",
                resolved.display()
            )
        });
    }
    let Some(old_pat) = old_s.filter(|p| !p.is_empty()) else {
        return Err(format!(
            "Fail-closed: Edit on `{}` requires non-empty `old_string`",
            resolved.display()
        ));
    };
    match fs::read_to_string(&resolved) {
        Ok(existing) => {
            if let Some(pos) = existing.find(old_pat) {
                let mut out = String::with_capacity(existing.len() - old_pat.len() + new_s.len());
                out.push_str(&existing[..pos]);
                out.push_str(new_s);
                out.push_str(&existing[pos + old_pat.len()..]);
                return Ok(out);
            }
            Err(format!(
                "Fail-closed: Edit `old_string` did not match `{}`",
                resolved.display()
            ))
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(format!(
            "Fail-closed: Edit target `{}` does not exist",
            resolved.display()
        )),
        Err(err) => Err(format!(
            "Fail-closed: unable to read Edit target `{}`: {err}",
            resolved.display()
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchSectionOp {
    Add,
    Update,
    Delete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PatchEnvelopeMode {
    Undecided,
    CosEnvelope,
    UnifiedDiff,
    BareHunks,
}

struct ParsedHunk {
    expected: Vec<String>,
    replacement: Vec<String>,
}

fn strip_directive_path_for(rest: &str, windows_mode: bool) -> &str {
    if windows_mode {
        rest.trim()
    } else {
        rest
    }
}

fn is_git_diff_meta_line(trimmed_start: &str) -> bool {
    [
        "diff --git ",
        "index ",
        "old mode ",
        "new mode ",
        "deleted file mode ",
        "new file mode ",
        "copy from ",
        "copy to ",
        "rename from ",
        "rename to ",
        "similarity index ",
        "dissimilarity index ",
    ]
    .iter()
    .any(|prefix| trimmed_start.starts_with(prefix))
}

fn is_cos_directive_line(trimmed_start: &str) -> bool {
    trimmed_start == "*** Begin Patch"
        || trimmed_start == "*** End Patch"
        || trimmed_start.starts_with("*** Add File:")
        || trimmed_start.starts_with("*** Update File:")
        || trimmed_start.starts_with("*** Delete File:")
        || trimmed_start.starts_with("*** Move to:")
}

fn parse_patch_header_path_for(
    raw_trimmed_start: &str,
    windows_mode: bool,
) -> Option<(String, PatchSectionOp)> {
    for (prefix, op) in [
        ("*** Add File: ", PatchSectionOp::Add),
        ("*** Update File: ", PatchSectionOp::Update),
        ("*** Delete File: ", PatchSectionOp::Delete),
    ] {
        if let Some(rest) = raw_trimmed_start.strip_prefix(prefix) {
            let candidate = strip_directive_path_for(rest, windows_mode);
            if !candidate.trim().is_empty() && candidate != "/dev/null" {
                return Some((candidate.to_string(), op));
            }
        }
    }
    None
}

/// Extracts every modified file in a multi-file patch together with its computed
/// final/post-edit content so language AND credential guards inspect all targets (`F-05`, `R4-03`, `R10`).
fn extract_patch_payloads(
    patch: &str,
    explicit_path: Option<String>,
    cwd: Option<&str>,
    post_tool: bool,
) -> Result<Vec<(String, String)>, String> {
    struct PatchSection {
        path: String,
        op: PatchSectionOp,
        move_to: Option<String>,
        lines: Vec<String>,
        hunk_started: bool,
        from_cos_envelope: bool,
    }

    let mut sections: Vec<PatchSection> = Vec::new();
    let mut pending_old_header: Option<String> = None;
    let mut mode = PatchEnvelopeMode::Undecided;
    let mut saw_end_patch = false;
    let mut saw_pre_header_stray = false;
    let mut awaiting_git_headers = false;

    for line in patch.lines() {
        let raw_no_cr = line.trim_end_matches('\r');
        let trimmed_start = raw_no_cr.trim_start();
        let trimmed = raw_no_cr.trim();

        if saw_end_patch {
            if !trimmed.is_empty() {
                return Err(format!(
                    "Fail-closed: unexpected trailing content `{trimmed}` after `*** End Patch`"
                ));
            }
            continue;
        }

        if let Some(orphan) = pending_old_header.take() {
            if let Some(new_rest) = trimmed_start.strip_prefix("+++ ") {
                if trimmed == "+++ /dev/null" {
                    if orphan == "/dev/null" || orphan.is_empty() {
                        return Err("Fail-closed: invalid `---` before `+++ /dev/null`".to_string());
                    }
                    sections.push(PatchSection {
                        path: orphan,
                        op: PatchSectionOp::Delete,
                        move_to: None,
                        lines: Vec::new(),
                        hunk_started: false,
                        from_cos_envelope: false,
                    });
                    awaiting_git_headers = false;
                    continue;
                }
                let raw_cand = if cfg!(windows) {
                    new_rest.trim()
                } else {
                    new_rest
                };
                let path = raw_cand.strip_prefix("b/").unwrap_or(raw_cand);
                if path.trim().is_empty() || path == "/dev/null" {
                    return Err(
                        "Fail-closed: invalid `+++ ` destination header in patch".to_string()
                    );
                }
                let op = if orphan == "/dev/null" {
                    PatchSectionOp::Add
                } else {
                    PatchSectionOp::Update
                };
                sections.push(PatchSection {
                    path: path.to_string(),
                    op,
                    move_to: None,
                    lines: Vec::new(),
                    hunk_started: false,
                    from_cos_envelope: false,
                });
                awaiting_git_headers = false;
                continue;
            }
            return Err(format!(
                "Fail-closed: orphaned `--- {orphan}` line without matching `+++ ` header"
            ));
        }

        if trimmed == "*** Begin Patch" {
            if saw_pre_header_stray {
                return Err(
                    "Fail-closed: unexpected stray content before `*** Begin Patch`".to_string(),
                );
            }
            if mode != PatchEnvelopeMode::Undecided || !sections.is_empty() {
                return Err(
                    "Fail-closed: unexpected nested or misplaced `*** Begin Patch` directive"
                        .to_string(),
                );
            }
            mode = PatchEnvelopeMode::CosEnvelope;
            continue;
        }
        if trimmed == "*** End Patch" {
            if mode != PatchEnvelopeMode::CosEnvelope {
                return Err(
                    "Fail-closed: `*** End Patch` without matching `*** Begin Patch`".to_string(),
                );
            }
            saw_end_patch = true;
            continue;
        }

        if mode != PatchEnvelopeMode::CosEnvelope && is_cos_directive_line(trimmed_start) {
            return Err(format!(
                "Fail-closed: COS patch directive `{trimmed_start}` requires `*** Begin Patch`...`*** End Patch` envelope"
            ));
        }

        if mode == PatchEnvelopeMode::CosEnvelope {
            let in_update_hunk = sections
                .last()
                .is_some_and(|s| s.op == PatchSectionOp::Update && s.hunk_started);

            if let Some(dest_rest) = trimmed_start.strip_prefix("*** Move to:") {
                let Some(rest_after_space) = dest_rest.strip_prefix(' ') else {
                    return Err(
                        "Fail-closed: `*** Move to: ` directive requires a single space after `:`"
                            .to_string(),
                    );
                };
                let dest = strip_directive_path_for(rest_after_space, cfg!(windows));
                if dest.trim().is_empty() {
                    return Err(
                        "Fail-closed: empty `*** Move to:` destination in patch".to_string()
                    );
                }
                let Some(last) = sections.last_mut() else {
                    return Err(
                        "Fail-closed: `*** Move to:` without preceding file header".to_string()
                    );
                };
                if last.op != PatchSectionOp::Update
                    || last.move_to.is_some()
                    || last.hunk_started
                    || !last.lines.is_empty()
                {
                    return Err(
                        "Fail-closed: `*** Move to:` is only valid once immediately after `*** Update File:` header"
                            .to_string(),
                    );
                }
                last.move_to = Some(dest.to_string());
                continue;
            }

            if let Some((path, op)) = parse_patch_header_path_for(trimmed_start, cfg!(windows)) {
                sections.push(PatchSection {
                    path,
                    op,
                    move_to: None,
                    lines: Vec::new(),
                    hunk_started: false,
                    from_cos_envelope: true,
                });
                continue;
            }

            if !in_update_hunk
                && (trimmed_start.starts_with("--- ") || trimmed_start.starts_with("+++ "))
            {
                return Err(
                    "Fail-closed: raw unified diff header is not valid inside `*** Begin Patch` envelope"
                        .to_string(),
                );
            }

            if let Some(last) = sections.last_mut() {
                if last.op == PatchSectionOp::Update && is_valid_cos_hunk_header(raw_no_cr) {
                    last.hunk_started = true;
                }
                last.lines.push(raw_no_cr.to_string());
            } else if !trimmed.is_empty() {
                return Err(format!(
                    "Fail-closed: unexpected patch content `{trimmed}` outside file section"
                ));
            }
            continue;
        }

        // UnifiedDiff / Undecided / BareHunks paths (never COS directives)
        if trimmed_start.starts_with("diff --git ") {
            if saw_pre_header_stray {
                return Err(
                    "Fail-closed: unexpected stray content before unified diff header".to_string(),
                );
            }
            mode = PatchEnvelopeMode::UnifiedDiff;
            awaiting_git_headers = true;
            continue;
        }

        let in_active_unified_hunk = sections
            .last()
            .is_some_and(|s| !awaiting_git_headers && s.hunk_started);

        if !in_active_unified_hunk && is_git_diff_meta_line(trimmed_start) {
            if saw_pre_header_stray {
                return Err(
                    "Fail-closed: unexpected stray content before unified diff metadata"
                        .to_string(),
                );
            }
            mode = PatchEnvelopeMode::UnifiedDiff;
            awaiting_git_headers = true;
            continue;
        }

        if awaiting_git_headers || !in_active_unified_hunk {
            if let Some(old_rest) = trimmed_start.strip_prefix("--- ") {
                if saw_pre_header_stray {
                    return Err(
                        "Fail-closed: unexpected stray content before unified diff header"
                            .to_string(),
                    );
                }
                mode = PatchEnvelopeMode::UnifiedDiff;
                let clean = if cfg!(windows) {
                    old_rest.trim()
                } else {
                    old_rest
                };
                pending_old_header = Some(clean.strip_prefix("a/").unwrap_or(clean).to_string());
                continue;
            }
            if trimmed == "+++ /dev/null" || trimmed_start.starts_with("+++ ") {
                return Err(
                    "Fail-closed: `+++ ` header without preceding `--- ` header".to_string()
                );
            }
        }

        if let Some(last) = sections.last_mut() {
            if awaiting_git_headers {
                return Err(format!(
                    "Fail-closed: incomplete git diff section missing `--- `/`+++ ` headers before `{trimmed}`"
                ));
            }
            if is_valid_unified_hunk_header(raw_no_cr) {
                last.hunk_started = true;
            }
            last.lines.push(raw_no_cr.to_string());
        } else if !trimmed.is_empty() {
            if mode == PatchEnvelopeMode::UnifiedDiff {
                return Err(format!(
                    "Fail-closed: unexpected stray content `{trimmed}` in unified diff header"
                ));
            }
            if !saw_pre_header_stray && is_valid_unified_hunk_header(raw_no_cr) {
                mode = PatchEnvelopeMode::BareHunks;
            } else {
                saw_pre_header_stray = true;
            }
        }
    }

    if mode == PatchEnvelopeMode::CosEnvelope && !saw_end_patch {
        return Err("Fail-closed: `*** Begin Patch` missing matching `*** End Patch`".to_string());
    }
    if awaiting_git_headers {
        return Err(
            "Fail-closed: incomplete git diff header without `--- `/`+++ ` section".to_string(),
        );
    }
    if let Some(orphan) = pending_old_header.take() {
        return Err(format!(
            "Fail-closed: orphaned `--- {orphan}` line without matching `+++ ` header"
        ));
    }

    if sections.is_empty() {
        if mode != PatchEnvelopeMode::BareHunks {
            return Err("Fail-closed: patch contains no valid file patch sections".to_string());
        }
        let path = explicit_path.ok_or_else(|| {
            "Fail-closed: apply_patch requires explicit path or patch file header".to_string()
        })?;
        let body_lines: Vec<String> = patch
            .lines()
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect();
        let (hunks, saw_no_eol) = validate_and_parse_hunks(&path, &body_lines, false)?;
        let resolved = resolve_tool_path_buf(&path, cwd);
        let effective = if post_tool {
            fs::read_to_string(&resolved)
                .map_err(|e| format!("Fail-closed: unable to read patched file `{path}`: {e}"))?
        } else {
            apply_parsed_patch_hunks(&resolved, hunks, saw_no_eol)?
        };
        return Ok(vec![(path, effective)]);
    }

    let mut out = Vec::with_capacity(sections.len());
    for sec in sections {
        let dest_path = sec.move_to.clone().unwrap_or_else(|| sec.path.clone());
        match sec.op {
            PatchSectionOp::Delete => {
                if sec.move_to.is_some() {
                    return Err(format!(
                        "Fail-closed: `*** Delete File:` target `{}` cannot be combined with `*** Move to:`",
                        sec.path
                    ));
                }
                if sec.from_cos_envelope && !sec.lines.is_empty() {
                    return Err(format!(
                        "Fail-closed: `*** Delete File:` target `{}` must not contain hunk or body lines",
                        sec.path
                    ));
                }
                if !sec.from_cos_envelope && !sec.lines.is_empty() {
                    let (hunks, _) = validate_and_parse_hunks(&sec.path, &sec.lines, false)?;
                    if hunks.iter().any(|h| !h.replacement.is_empty()) {
                        return Err(format!(
                            "Fail-closed: deleted file `{}` cannot contain `+` replacement lines",
                            sec.path
                        ));
                    }
                }
                if !post_tool {
                    let resolved = resolve_tool_path_buf(&sec.path, cwd);
                    if !resolved.is_file() {
                        return Err(format!(
                            "Fail-closed: deleted target `{}` does not exist",
                            sec.path
                        ));
                    }
                }
                out.push((sec.path, String::new()));
            }
            PatchSectionOp::Add => {
                let added =
                    reconstruct_added_file_preview(&dest_path, &sec.lines, sec.from_cos_envelope)?;
                let resolved_dest = resolve_tool_path_buf(&dest_path, cwd);
                if post_tool {
                    let actual = fs::read_to_string(&resolved_dest).map_err(|e| {
                        format!("Fail-closed: unable to read added file `{dest_path}`: {e}")
                    })?;
                    out.push((dest_path, actual));
                } else {
                    if resolved_dest.exists() {
                        return Err(format!(
                            "Fail-closed: added file target `{dest_path}` already exists"
                        ));
                    }
                    out.push((dest_path, added));
                }
            }
            PatchSectionOp::Update => {
                let resolved_src = resolve_tool_path_buf(&sec.path, cwd);
                let resolved_dest = resolve_tool_path_buf(&dest_path, cwd);
                if sec.lines.is_empty() {
                    if sec.move_to.is_none() {
                        return Err(format!(
                            "Fail-closed: patch for `{}` contained no hunks",
                            sec.path
                        ));
                    }
                    if post_tool {
                        let actual = fs::read_to_string(&resolved_dest).map_err(|e| {
                            format!(
                                "Fail-closed: unable to read moved post-patch file `{dest_path}`: {e}"
                            )
                        })?;
                        out.push((dest_path, actual));
                    } else {
                        let moved_src = fs::read_to_string(&resolved_src).map_err(|e| {
                            format!(
                                "Fail-closed: unable to read move-only source file `{}`: {e}",
                                sec.path
                            )
                        })?;
                        out.push((dest_path, moved_src));
                    }
                    continue;
                }
                let (hunks, saw_no_eol) =
                    validate_and_parse_hunks(&sec.path, &sec.lines, sec.from_cos_envelope)?;
                if post_tool {
                    let actual = fs::read_to_string(&resolved_dest).map_err(|e| {
                        format!("Fail-closed: unable to read post-patch file `{dest_path}`: {e}")
                    })?;
                    out.push((dest_path, actual));
                } else {
                    let reconstructed = apply_parsed_patch_hunks(&resolved_src, hunks, saw_no_eol)?;
                    out.push((dest_path, reconstructed));
                }
            }
        }
    }
    Ok(out)
}

fn is_valid_cos_hunk_header(line: &str) -> bool {
    line == "@@"
        || line
            .strip_prefix("@@ ")
            .is_some_and(|ctx| !ctx.trim().is_empty())
}

fn is_valid_unified_hunk_header(line: &str) -> bool {
    let Some(rest) = line.strip_prefix("@@ -") else {
        return false;
    };
    let Some((ranges, heading)) = rest.split_once(" @@") else {
        return false;
    };
    if !heading.is_empty() && !heading.starts_with(' ') {
        return false;
    }
    let Some((old_r, new_r)) = ranges.split_once(" +") else {
        return false;
    };
    let valid_range = |r: &str| {
        let (start, count) = match r.split_once(',') {
            Some((s, c)) => (s, Some(c)),
            None => (r, None),
        };
        !start.is_empty()
            && start.bytes().all(|b| b.is_ascii_digit())
            && count.is_none_or(|c| !c.is_empty() && c.bytes().all(|b| b.is_ascii_digit()))
    };
    valid_range(old_r) && valid_range(new_r)
}

fn is_valid_hunk_header(line: &str, strict_cos: bool) -> bool {
    if strict_cos {
        is_valid_cos_hunk_header(line)
    } else {
        is_valid_unified_hunk_header(line)
    }
}

fn reconstruct_added_file_preview(
    path: &str,
    lines: &[String],
    strict_cos: bool,
) -> Result<String, String> {
    let mut added = Vec::new();
    let mut saw_hunk_header = false;
    let mut saw_no_eol = false;
    for line in lines {
        if saw_no_eol {
            return Err(format!(
                "Fail-closed: unexpected content `{line}` after `\\ No newline at end of file` in `{path}`"
            ));
        }
        if !strict_cos {
            if is_valid_unified_hunk_header(line) {
                saw_hunk_header = true;
                continue;
            }
            if line == r"\ No newline at end of file" {
                if !saw_hunk_header && added.is_empty() {
                    return Err(format!(
                        "Fail-closed: added file `{path}` has stray `{line}` before hunk"
                    ));
                }
                saw_no_eol = true;
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix('+') {
            added.push(rest.to_string());
        } else {
            return Err(format!(
                "Fail-closed: `*** Add File: {path}` contains non-addition line `{line}`"
            ));
        }
    }
    if added.is_empty() {
        return Err(format!(
            "Fail-closed: `*** Add File: {path}` must contain at least one `+` addition line"
        ));
    }
    let mut body = added.join("\n");
    if !saw_no_eol {
        body.push('\n');
    }
    Ok(body)
}

fn validate_and_parse_hunks(
    target_display: &str,
    hunk_lines: &[String],
    strict_cos: bool,
) -> Result<(Vec<ParsedHunk>, bool), String> {
    let mut hunks: Vec<ParsedHunk> = Vec::new();
    let mut current: Option<ParsedHunk> = None;
    let mut saw_no_eol = false;
    let mut saw_end_of_file = false;

    for line in hunk_lines {
        if saw_end_of_file {
            return Err(format!(
                "Fail-closed: unexpected patch content `{line}` after `*** End of File` for `{target_display}`"
            ));
        }
        if is_valid_hunk_header(line, strict_cos) {
            if let Some(h) = current.take() {
                if h.expected.is_empty() && h.replacement.is_empty() {
                    return Err("Fail-closed: empty patch hunk encountered".to_string());
                }
                hunks.push(h);
            }
            current = Some(ParsedHunk {
                expected: Vec::new(),
                replacement: Vec::new(),
            });
            saw_no_eol = false;
            continue;
        }
        if line == "*** End of File" {
            if !strict_cos {
                return Err(format!(
                    "Fail-closed: COS `*** End of File` is not valid in unified diff for `{target_display}`"
                ));
            }
            if current
                .as_ref()
                .is_none_or(|h| h.expected.is_empty() && h.replacement.is_empty())
            {
                return Err(format!(
                    "Fail-closed: `*** End of File` requires a non-empty preceding hunk for `{target_display}`"
                ));
            }
            saw_end_of_file = true;
            continue;
        }
        if line == r"\ No newline at end of file" {
            if strict_cos {
                return Err(format!(
                    "Fail-closed: `{line}` is not valid inside COS `*** Begin Patch` for `{target_display}`"
                ));
            }
            if current
                .as_ref()
                .is_none_or(|h| h.expected.is_empty() && h.replacement.is_empty())
            {
                return Err(format!(
                    "Fail-closed: patch directive `{line}` outside non-empty hunk for `{target_display}`"
                ));
            }
            saw_no_eol = true;
            continue;
        }
        let h = current.as_mut().ok_or_else(|| {
            format!("Fail-closed: patch line `{line}` outside hunk for `{target_display}`")
        })?;
        if let Some(rest) = line.strip_prefix('+') {
            h.replacement.push(rest.to_string());
        } else if let Some(rest) = line.strip_prefix('-') {
            h.expected.push(rest.to_string());
        } else if let Some(rest) = line.strip_prefix(' ') {
            h.expected.push(rest.to_string());
            h.replacement.push(rest.to_string());
        } else {
            return Err(format!(
                "Fail-closed: unrecognized patch hunk line `{line}` for `{target_display}`"
            ));
        }
    }
    if let Some(h) = current {
        if h.expected.is_empty() && h.replacement.is_empty() {
            return Err("Fail-closed: empty patch hunk encountered".to_string());
        }
        hunks.push(h);
    }
    if hunks.is_empty() {
        return Err(format!(
            "Fail-closed: patch for `{target_display}` contained no hunks"
        ));
    }
    Ok((hunks, saw_no_eol))
}

fn apply_parsed_patch_hunks(
    resolved: &Path,
    hunks: Vec<ParsedHunk>,
    saw_no_eol: bool,
) -> Result<String, String> {
    let existing = fs::read_to_string(resolved).map_err(|err| {
        format!(
            "Fail-closed: unable to read patch target `{}`: {err}",
            resolved.display()
        )
    })?;

    let mut doc_lines: Vec<String> = if existing.is_empty() {
        Vec::new()
    } else {
        existing.lines().map(str::to_string).collect()
    };
    let mut cursor = 0usize;

    for hunk in hunks {
        if hunk.expected.is_empty() {
            let pos = cursor.min(doc_lines.len());
            let repl_len = hunk.replacement.len();
            doc_lines.splice(pos..pos, hunk.replacement);
            cursor = pos + repl_len;
        } else {
            if hunk.expected.len() > doc_lines.len()
                || cursor > doc_lines.len() - hunk.expected.len()
            {
                return Err(format!(
                    "Fail-closed: patch hunk context exceeded file length for `{}`",
                    resolved.display()
                ));
            }
            let rel_match = (cursor..=doc_lines.len() - hunk.expected.len())
                .find(|&idx| doc_lines[idx..idx + hunk.expected.len()] == hunk.expected[..]);
            let Some(pos) = rel_match else {
                return Err(format!(
                    "Fail-closed: patch hunk context did not match `{}`",
                    resolved.display()
                ));
            };
            let repl_len = hunk.replacement.len();
            doc_lines.splice(pos..pos + hunk.expected.len(), hunk.replacement);
            cursor = pos + repl_len;
        }
    }

    let mut reconstructed = doc_lines.join("\n");
    if !reconstructed.is_empty() && (existing.ends_with('\n') || !saw_no_eol) {
        reconstructed.push('\n');
    }
    Ok(reconstructed)
}

/// Extracts `(path, effective_content)` pairs for EVERY modified target file cleanly
/// and fails closed on missing/non-string/conflicting/unmatched fields (`P1-10`, `F-05`).
fn is_valid_declared_path(raw: &str) -> bool {
    !raw.is_empty() && (!cfg!(windows) || !raw.trim().is_empty())
}

fn extract_write_payloads(
    tool_name: &str,
    tool_input: &Value,
    cwd: Option<&str>,
    post_tool: bool,
) -> Result<Vec<(String, String)>, String> {
    let Some(obj) = tool_input.as_object() else {
        return Err("Fail-closed: Write tool input must be a JSON object".to_string());
    };
    let lower = tool_name.trim().to_ascii_lowercase();

    match lower.as_str() {
        "edit" | "edit_file" | "replace_in_file" => {
            let path = unique_string_field(obj, WRITE_PATH_KEYS, "write path")?
                .filter(|p| is_valid_declared_path(p))
                .ok_or_else(|| {
                    "Fail-closed: Edit tool input missing target file path".to_string()
                })?;
            let new_s = unique_string_field(
                obj,
                &["new_string", "replacement", "content"],
                "edit replacement",
            )?
            .ok_or_else(|| "Fail-closed: Edit tool input missing `new_string`".to_string())?;
            let old_s = unique_string_field(obj, &["old_string", "target_content"], "edit target")?;
            let content =
                apply_single_edit_preview(&path, cwd, old_s.as_deref(), &new_s, post_tool)?;
            Ok(vec![(path, content)])
        }
        "multi_edit" => {
            let path = unique_string_field(obj, WRITE_PATH_KEYS, "write path")?
                .filter(|p| is_valid_declared_path(p))
                .ok_or_else(|| {
                    "Fail-closed: MultiEdit tool input missing target file path".to_string()
                })?;
            let edits = obj
                .get("edits")
                .and_then(Value::as_array)
                .ok_or_else(|| "Fail-closed: MultiEdit requires an `edits` array".to_string())?;
            if edits.is_empty() {
                return Err("Fail-closed: MultiEdit `edits` array must not be empty".to_string());
            }
            let resolved = resolve_tool_path_buf(&path, cwd);
            if post_tool {
                let actual = fs::read_to_string(&resolved).map_err(|e| {
                    format!(
                        "Fail-closed: unable to read post-MultiEdit target `{}`: {e}",
                        resolved.display()
                    )
                })?;
                return Ok(vec![(path, actual)]);
            }
            let mut cur = fs::read_to_string(&resolved).map_err(|e| {
                format!(
                    "Fail-closed: unable to read MultiEdit target `{}`: {e}",
                    resolved.display()
                )
            })?;
            for (idx, item) in edits.iter().enumerate() {
                let edit_obj = item.as_object().ok_or_else(|| {
                    format!("Fail-closed: MultiEdit `edits[{idx}]` must be an object")
                })?;
                let new_s = edit_obj
                    .get("new_string")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        format!("Fail-closed: MultiEdit `edits[{idx}]` missing string `new_string`")
                    })?;
                let old_s = match edit_obj.get("old_string") {
                    Some(Value::String(s)) if !s.is_empty() => s.as_str(),
                    Some(Value::String(_)) => {
                        return Err(format!(
                            "Fail-closed: MultiEdit `edits[{idx}].old_string` must be non-empty"
                        ));
                    }
                    Some(_) => {
                        return Err(format!(
                            "Fail-closed: MultiEdit `edits[{idx}].old_string` must be a string"
                        ));
                    }
                    None => {
                        return Err(format!(
                            "Fail-closed: MultiEdit `edits[{idx}]` missing non-empty string `old_string`"
                        ));
                    }
                };
                let Some(pos) = cur.find(old_s) else {
                    return Err(format!(
                        "Fail-closed: MultiEdit `edits[{idx}].old_string` did not match `{}`",
                        resolved.display()
                    ));
                };
                let mut replaced = String::with_capacity(cur.len() - old_s.len() + new_s.len());
                replaced.push_str(&cur[..pos]);
                replaced.push_str(new_s);
                replaced.push_str(&cur[pos + old_s.len()..]);
                cur = replaced;
            }
            Ok(vec![(path, cur)])
        }
        "notebook_edit" => {
            let path = unique_string_field(obj, WRITE_PATH_KEYS, "notebook path")?
                .filter(|p| is_valid_declared_path(p))
                .ok_or_else(|| {
                    "Fail-closed: NotebookEdit tool input missing `notebook_path`".to_string()
                })?;
            let new_source =
                unique_string_field(obj, &["new_source", "content", "text"], "notebook source")?
                    .ok_or_else(|| {
                        "Fail-closed: NotebookEdit tool input missing `new_source`".to_string()
                    })?;
            if post_tool {
                let resolved = resolve_tool_path_buf(&path, cwd);
                let actual = fs::read_to_string(&resolved).map_err(|e| {
                    format!(
                        "Fail-closed: unable to read post-NotebookEdit target `{}`: {e}",
                        resolved.display()
                    )
                })?;
                return Ok(vec![(path, actual)]);
            }
            Ok(vec![(path, new_source)])
        }
        "apply_patch" => {
            let patch = unique_string_field(obj, &["patch", "input", "content", "text"], "patch")?
                .filter(|p| !p.trim().is_empty())
                .ok_or_else(|| {
                    "Fail-closed: apply_patch requires non-empty patch text".to_string()
                })?;
            let explicit_path = match unique_string_field(obj, WRITE_PATH_KEYS, "write path")? {
                Some(p) if !is_valid_declared_path(&p) => {
                    return Err(
                        "Fail-closed: apply_patch explicit path field must not be empty or invalid"
                            .to_string(),
                    );
                }
                other => other,
            };
            extract_patch_payloads(&patch, explicit_path, cwd, post_tool)
        }
        _ => {
            let path = unique_string_field(obj, WRITE_PATH_KEYS, "write path")?
                .filter(|p| is_valid_declared_path(p))
                .ok_or_else(|| {
                    "Fail-closed: Write tool input missing non-empty path field".to_string()
                })?;
            let content = unique_string_field(obj, WRITE_CONTENT_KEYS, "write content")?
                .ok_or_else(|| {
                    "Fail-closed: Write tool input missing string `content` field".to_string()
                })?;
            Ok(vec![(path, content)])
        }
    }
}

/// Validates a Read tool path: missing or conflicting path aliases fail closed.
fn required_read_path(tool_input: &Value) -> Result<String, String> {
    let Some(obj) = tool_input.as_object() else {
        return Err("Fail-closed: Read tool input must be a JSON object".to_string());
    };
    unique_string_field(obj, WRITE_PATH_KEYS, "read path")?
        .filter(|p| is_valid_declared_path(p))
        .ok_or_else(|| "Fail-closed: Read tool input missing a string `file_path`".to_string())
}

/// Resolves an alias group while rejecting non-string values and conflicting aliases.
fn unique_string_field(
    obj: &serde_json::Map<String, Value>,
    keys: &[&str],
    label: &str,
) -> Result<Option<String>, String> {
    let mut chosen: Option<(&str, String)> = None;
    for &key in keys {
        if let Some(value) = obj.get(key) {
            let s = match value {
                Value::String(s) => s.clone(),
                other => {
                    return Err(format!(
                        "Fail-closed: `{key}` must be a string, got {}",
                        json_type_name(other)
                    ));
                }
            };
            if let Some((prev_key, prev_val)) = &chosen {
                if prev_val != &s {
                    return Err(format!(
                        "Fail-closed: conflicting `{label}` fields (`{prev_key}` != `{key}`)"
                    ));
                }
            } else {
                chosen = Some((key, s));
            }
        }
    }
    Ok(chosen.map(|(_, v)| v))
}

/// Converts a failed FSM transition into a `Decision::Block` (never `Allow`).
fn fsm_error_output(
    hook_event_name: HookEvent,
    rule_id: &str,
    err: crate::error::HarnessError,
    now_ms: u64,
) -> HookOutput {
    make_output(
        Decision::Block,
        hook_event_name,
        rule_id,
        format!("Fail-closed: artifact gate transition rejected ({err})"),
        None,
        now_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn default_engine() -> PolicyEngine {
        PolicyEngine::new(PolicyConfig::default())
    }

    #[test]
    fn fails_closed_on_malformed_json() {
        let mut engine = default_engine();
        let out = engine.evaluate_json_str("{not valid json", 1_000);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "policy.malformed_input");
    }

    #[test]
    fn enforces_write_open_verify_before_dispatch() -> crate::error::Result<()> {
        let mut engine = default_engine();
        let dir = std::env::temp_dir().join(format!("ah-policy-wov-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("out"))
            .map_err(|e| crate::error::HarnessError::io("create temp artifact dir", e))?;
        std::fs::write(dir.join("out/brief.md"), "# Verified Brief")
            .map_err(|e| crate::error::HarnessError::io("write temp artifact", e))?;
        let cwd = Some(dir.to_string_lossy().into_owned());

        let write_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s1".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "out/brief.md", "content": "# Verified Brief" }),
            tool_output: None,
            cwd: cwd.clone(),
        };
        assert_eq!(engine.evaluate(&write_post, 10).decision, Decision::Allow);

        let send_before_open = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({ "host": "smtp.example.com", "artifact_path": "out/brief.md" }),
            tool_output: None,
            cwd: cwd.clone(),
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
            cwd,
        };
        assert_eq!(engine.evaluate(&read_post, 30).decision, Decision::Allow);

        let send_after_verify = engine.evaluate(&send_before_open, 40);
        assert_eq!(send_after_verify.decision, Decision::Allow);
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn unknown_tools_fail_closed_unless_allowlisted() {
        let mut engine = default_engine();
        let input = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            tool_name: "MysteryTool".to_string(),
            tool_input: json!({}),
            tool_output: None,
            cwd: None,
        };
        let out = engine.evaluate(&input, 1);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "policy.unregistered_tool");

        let mut config = PolicyConfig::default();
        config.allowed_tools.insert("mysterytool".to_string());
        let mut permissive = PolicyEngine::new(config);
        let allowed = permissive.evaluate(&input, 2);
        assert_eq!(allowed.decision, Decision::Allow);
    }

    #[test]
    fn allowlist_matches_exact_names_and_trailing_star_prefixes() {
        let allow = |entries: &[&str]| -> BTreeSet<String> {
            entries.iter().map(|entry| (*entry).to_string()).collect()
        };
        let kind = |tool: &str, entries: &[&str]| classify_tool(tool, &allow(entries));
        assert!(matches!(
            kind("glob", &["Glob"]),
            Some(ToolKind::SafeAnalysis)
        ));
        assert!(kind("globber", &["Glob"]).is_none());
        assert!(matches!(
            kind("mcp__x__get", &["mcp__x__*"]),
            Some(ToolKind::SafeAnalysis)
        ));
        assert!(kind("mcp__y__get", &["mcp__x__*"]).is_none());
        assert!(kind("glob", &["*"]).is_none());
        // Allowlisting a registered tool never downgrades the checks of its own kind.
        assert!(matches!(
            kind("bash", &["Bash", "ba*"]),
            Some(ToolKind::Shell)
        ));
        assert!(matches!(kind("write", &["Write"]), Some(ToolKind::Write)));
        assert!(matches!(
            kind("send_email", &["send_*"]),
            Some(ToolKind::Dispatch)
        ));
    }

    #[test]
    fn stateful_tools_require_session_id() {
        let mut engine = default_engine();
        let input = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: String::new(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "out/a.md", "content": "x" }),
            tool_output: None,
            cwd: None,
        };
        let out = engine.evaluate(&input, 1);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "policy.missing_session_id");
    }

    #[test]
    fn malformed_targets_fail_closed_for_dispatch() {
        let mut engine = default_engine();
        let input = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({
                "host": "smtp.example.com",
                "attachments": ["out/a.md", 42]
            }),
            tool_output: None,
            cwd: None,
        };
        let out = engine.evaluate(&input, 1);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "artifact_open_gate.malformed_targets");
    }

    #[test]
    fn collects_all_target_fields_and_objects() {
        let val = json!({
            "file_path": "a.md",
            "path": "b.md",
            "target": "c.md",
            "artifacts": ["d.md", { "path": "e.md" }],
            "attachments": [{ "file_path": "f.md" }],
            "targets": ["g.md"]
        });
        match extract_target_paths(&val) {
            TargetExtraction::Paths(paths) => {
                for expected in ["a.md", "b.md", "c.md", "d.md", "e.md", "f.md", "g.md"] {
                    assert!(paths.iter().any(|p| p == expected), "missing {expected}");
                }
            }
            TargetExtraction::Malformed(detail) => {
                unreachable!("unexpected malformed: {detail}")
            }
        }
    }

    #[test]
    fn audit_hash_binds_redacted_preview_and_all_fields() {
        let with_preview = make_output(
            Decision::Block,
            HookEvent::PreToolUse,
            "secret_redaction.anthropic_key",
            "blocked".to_string(),
            Some("preview-a".to_string()),
            42,
        );
        let other_preview = make_output(
            Decision::Block,
            HookEvent::PreToolUse,
            "secret_redaction.anthropic_key",
            "blocked".to_string(),
            Some("preview-b".to_string()),
            42,
        );
        assert_ne!(with_preview.audit_sha256, other_preview.audit_sha256);

        let no_preview = make_output(
            Decision::Block,
            HookEvent::PreToolUse,
            "secret_redaction.anthropic_key",
            "blocked".to_string(),
            None,
            42,
        );
        assert_ne!(with_preview.audit_sha256, no_preview.audit_sha256);

        let bound = make_output(
            Decision::Allow,
            HookEvent::PreToolUse,
            "policy.allow",
            String::new(),
            Some("preview-z".to_string()),
            0,
        );
        assert!(audit_binds_preview("preview-z", &bound.audit_sha256));
        assert!(!audit_binds_preview("preview-y", &bound.audit_sha256));
    }

    #[test]
    fn invalid_cost_fails_closed_and_nested_attachments_count_bytes() {
        let dir = std::env::temp_dir().join(format!("ah-policy-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let attachment = dir.join("payload.bin");
        let _ = fs::write(&attachment, vec![0u8; 6_000]);

        let mut engine = PolicyEngine::new(PolicyConfig {
            egress_limits: EgressBudgetLimits {
                max_calls: 10,
                max_bytes: 5_000,
                max_cost_micros: 1_000,
                allowlisted_hosts: BTreeSet::new(),
            },
            ..PolicyConfig::default()
        });
        let input = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s1".to_string(),
            tool_name: "http_request".to_string(),
            tool_input: json!({
                "url": "https://api.example.com/v1",
                "attachments": ["payload.bin"],
                "estimated_cost_micros": 10
            }),
            tool_output: None,
            cwd: Some(dir.to_string_lossy().into_owned()),
        };
        let out = engine.evaluate(&input, 1);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "egress_budget.byte_limit_exceeded");

        let negative = HookInput {
            tool_input: json!({
                "url": "https://api.example.com/v1",
                "estimated_cost_micros": -5
            }),
            ..input.clone()
        };
        let neg_out = engine.evaluate(&negative, 2);
        assert_eq!(neg_out.decision, Decision::Block);
        assert_eq!(neg_out.rule_id, "egress_budget.invalid_cost");

        let priced_missing = HookInput {
            tool_input: json!({ "url": "https://api.example.com/v1", "priced": true }),
            ..input
        };
        let missing_out = engine.evaluate(&priced_missing, 3);
        assert_eq!(missing_out.decision, Decision::Block);
        assert_eq!(missing_out.rule_id, "egress_budget.missing_cost");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_relative_paths_against_cwd_before_disk_checks() {
        let dir = std::env::temp_dir().join(format!("ah-policy-cwd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(dir.join("out"));
        let file = dir.join("out").join("brief.md");
        let content = b"# cwd artifact\n";
        let _ = fs::write(&file, content);

        let mut engine = default_engine();
        let cwd = dir.to_string_lossy().into_owned();
        let write_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "cwd-s".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "out/brief.md", "content": "# cwd artifact\n" }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&write_post, 10).decision, Decision::Allow);
        let read_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "cwd-s".to_string(),
            tool_name: "Read".to_string(),
            tool_input: json!({ "file_path": "out/brief.md" }),
            tool_output: Some("# cwd artifact\n".to_string()),
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&read_post, 20).decision, Decision::Allow);

        let dispatch = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "cwd-s".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({ "host": "smtp.example.com", "path": "out/brief.md" }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&dispatch, 30).decision, Decision::Allow);

        // Out-of-band edit after verification is caught via live disk hashing.
        let _ = fs::write(&file, b"# tampered\n");
        let after_edit = engine.evaluate(&dispatch, 40);
        assert_eq!(after_edit.decision, Decision::Block);
        assert_eq!(
            after_edit.rule_id,
            "artifact_open_gate.disk_digest_mismatch"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn edit_tools_and_conflicting_aliases_fail_closed() {
        let mut engine = default_engine();
        let edit_dir = std::env::temp_dir().join(format!("ah-edit-f05-{}", std::process::id()));
        let _ = fs::remove_dir_all(&edit_dir);
        let _ = fs::create_dir_all(&edit_dir);
        let _ = fs::write(edit_dir.join("tool.py"), "x = 1\n");
        let _ = fs::write(edit_dir.join("ok.rs"), "// seed\n");
        let edit_cwd = edit_dir.to_string_lossy().into_owned();

        let long_py = (0..22)
            .map(|i| format!("val_{i} = {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let missing_edit = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-edit".to_string(),
            tool_name: "Edit".to_string(),
            tool_input: json!({ "file_path": "tool.py", "old_string": "a" }),
            tool_output: None,
            cwd: Some(edit_cwd.clone()),
        };
        assert_eq!(engine.evaluate(&missing_edit, 1).decision, Decision::Block);

        // Unmatched old_string must fail closed (`policy.invalid_write_fields`), not append.
        let unmatched_edit = HookInput {
            tool_input: json!({
                "file_path": "tool.py",
                "old_string": "not_present_in_file",
                "new_string": "y = 2"
            }),
            ..missing_edit.clone()
        };
        assert_eq!(
            engine.evaluate(&unmatched_edit, 2).rule_id,
            "policy.invalid_write_fields"
        );

        let blocked_edit = HookInput {
            tool_input: json!({
                "file_path": "tool.py",
                "old_string": "x = 1",
                "new_string": long_py.clone()
            }),
            ..missing_edit.clone()
        };
        let py_out = engine.evaluate(&blocked_edit, 3);
        assert_eq!(py_out.decision, Decision::Block);
        assert_eq!(py_out.rule_id, "lang_policy.undeclared_non_rust");

        // F-05: multi-file apply_patch must inspect the SECOND file too (`tool.py`).
        let multi_patch = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-edit".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "patch": format!(
                    "*** Begin Patch\n*** Update File: ok.rs\n@@\n+// safe\n*** Update File: tool.py\n@@\n+{}\n*** End Patch",
                    long_py.replace('\n', "\n+")
                )
            }),
            tool_output: None,
            cwd: Some(edit_cwd),
        };
        let multi_out = engine.evaluate(&multi_patch, 4);
        assert_eq!(multi_out.decision, Decision::Block);
        assert_eq!(multi_out.rule_id, "lang_policy.undeclared_non_rust");
        let _ = fs::remove_dir_all(&edit_dir);

        let conflicting_cost = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-edit".to_string(),
            tool_name: "http_request".to_string(),
            tool_input: json!({
                "url": "https://api.example.com/v1",
                "estimated_cost_micros": 100,
                "estimated_cost": 1
            }),
            tool_output: None,
            cwd: None,
        };
        let cost_out = engine.evaluate(&conflicting_cost, 3);
        assert_eq!(cost_out.decision, Decision::Block);
        assert_eq!(cost_out.rule_id, "egress_budget.invalid_cost");

        let conflicting_shell = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-edit".to_string(),
            tool_name: "Bash".to_string(),
            tool_input: json!({
                "argv": ["echo", "ok"],
                "command": "rm -rf /"
            }),
            tool_output: None,
            cwd: None,
        };
        assert_eq!(
            engine.evaluate(&conflicting_shell, 4).decision,
            Decision::Block
        );

        // F-06: doubly-nested attachment arrays inside attachment objects are still collected.
        let deep_attach = json!({
            "attachments": [
                { "path": "top.md", "extra_files": ["nested_leaf.md", ["deep_leaf.md"]] }
            ]
        });
        match extract_target_paths(&deep_attach) {
            TargetExtraction::Paths(paths) => {
                assert!(paths.iter().any(|p| p == "top.md"));
                assert!(paths.iter().any(|p| p == "nested_leaf.md"));
                assert!(paths.iter().any(|p| p == "deep_leaf.md"));
            }
            TargetExtraction::Malformed(e) => {
                assert!(matches!(e.as_str(), ""), "unexpected malformed: {e}");
            }
        }

        // F-08: truncated deep JSON secret scan blocks fail-closed instead of Allow.
        let mut deep_val = serde_json::json!("safe-leaf");
        for _ in 0..150 {
            let mut map = serde_json::Map::new();
            map.insert("k".to_string(), deep_val);
            deep_val = Value::Object(map);
        }
        let trunc_input = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-trunc".to_string(),
            tool_name: "Read".to_string(),
            tool_input: serde_json::json!({ "file_path": "ok.rs", "meta": deep_val }),
            tool_output: None,
            cwd: None,
        };
        let trunc_out = engine.evaluate(&trunc_input, 5);
        assert_eq!(trunc_out.decision, Decision::Block);
        assert_eq!(trunc_out.rule_id, "secret_redaction.scan_budget_exceeded");
        assert!(trunc_out.redacted_preview.is_none());
    }

    #[test]
    fn r4_03_apply_patch_move_to_hunk_mismatch_and_edit_missing_old_string() -> std::io::Result<()>
    {
        let mut engine = default_engine();
        let dir = std::env::temp_dir().join(format!("ah-r4-03-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("ok.rs"), "// seed\nfn keep() {}\n")?;
        let cwd = dir.to_string_lossy().into_owned();

        let long_py = (0..22)
            .map(|i| format!("val_{i} = {i}"))
            .collect::<Vec<_>>()
            .join("\n+");
        let move_to_py = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r4-03".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "patch": format!(
                    "*** Begin Patch\n*** Update File: ok.rs\n*** Move to: moved.py\n@@\n // seed\n+{long_py}\n*** End Patch"
                )
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        let move_out = engine.evaluate(&move_to_py, 1);
        assert_eq!(move_out.decision, Decision::Block);
        assert_eq!(move_out.rule_id, "lang_policy.undeclared_non_rust");

        let mismatched_hunk = HookInput {
            tool_input: json!({
                "patch": "*** Begin Patch\n*** Update File: ok.rs\n@@\n-fn absent() {}\n+fn next() {}\n*** End Patch"
            }),
            ..move_to_py.clone()
        };
        let mismatch_out = engine.evaluate(&mismatched_hunk, 2);
        assert_eq!(mismatch_out.decision, Decision::Block);
        assert_eq!(mismatch_out.rule_id, "policy.invalid_write_fields");

        let missing_target = HookInput {
            tool_input: json!({
                "patch": "*** Begin Patch\n*** Update File: missing_target.rs\n@@\n-fn x() {}\n+fn y() {}\n*** End Patch"
            }),
            ..move_to_py.clone()
        };
        let missing_out = engine.evaluate(&missing_target, 3);
        assert_eq!(missing_out.decision, Decision::Block);
        assert_eq!(missing_out.rule_id, "policy.invalid_write_fields");

        let edit_no_old = HookInput {
            tool_name: "Edit".to_string(),
            tool_input: json!({
                "file_path": "ok.rs",
                "new_string": "fn added() {}"
            }),
            ..move_to_py.clone()
        };
        assert_eq!(
            engine.evaluate(&edit_no_old, 4).rule_id,
            "policy.invalid_write_fields"
        );

        let edit_empty_old = HookInput {
            tool_name: "Edit".to_string(),
            tool_input: json!({
                "file_path": "ok.rs",
                "old_string": "",
                "new_string": "fn added() {}"
            }),
            ..move_to_py
        };
        assert_eq!(
            engine.evaluate(&edit_empty_old, 5).rule_id,
            "policy.invalid_write_fields"
        );
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn r4_07_nested_attachment_bytes_counted_fail_closed() -> std::io::Result<()> {
        let mut config = PolicyConfig::default();
        config.egress_limits.max_bytes = 100;
        let mut engine = PolicyEngine::new(config);
        let dir = std::env::temp_dir().join(format!("ah-r4-07-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub"))?;
        let payload_text = "B".repeat(101);
        fs::write(dir.join("sub").join("b.bin"), payload_text.as_bytes())?;
        let cwd = dir.to_string_lossy().into_owned();

        let write_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r4-07".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "sub/b.bin", "content": payload_text }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&write_post, 5).decision, Decision::Allow);

        let read_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r4-07".to_string(),
            tool_name: "Read".to_string(),
            tool_input: json!({ "file_path": "sub/b.bin" }),
            tool_output: Some(payload_text),
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&read_post, 10).decision, Decision::Allow);

        let dispatch = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r4-07".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({
                "host": "smtp.example.com",
                "attachments": [{ "nested": { "doc": "sub/b.bin" } }]
            }),
            tool_output: None,
            cwd: Some(cwd),
        };
        let out = engine.evaluate(&dispatch, 20);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "egress_budget.byte_limit_exceeded");
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn r4_08_extract_target_paths_with_cwd_preserves_junction_distinction() -> std::io::Result<()> {
        let root = std::env::temp_dir().join(format!("ah-r4-08-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let work = root.join("work");
        let real_base = root.join("real");
        let real_target = real_base.join("target");
        fs::create_dir_all(work.join("sub"))?;
        fs::create_dir_all(&real_target)?;
        fs::write(real_base.join("secret.txt"), b"outside")?;
        fs::write(work.join("secret.txt"), b"inside")?;

        let link_path = work.join("sub").join("link");
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link_path)
            .arg(&real_target)
            .output()?;
        assert!(status.status.success(), "mklink /J failed: {:?}", status);

        let val = json!({
            "attachments": ["sub/link/../secret.txt", "secret.txt"]
        });
        let cwd = work.to_string_lossy().into_owned();
        let extracted = extract_target_paths_with_cwd(&val, Some(&cwd));
        match extracted {
            TargetExtraction::Paths(paths) => {
                assert_eq!(
                    paths,
                    vec![
                        "sub/link/../secret.txt".to_string(),
                        "secret.txt".to_string()
                    ],
                    "expected both distinct junction and working-dir entries, got {paths:?}"
                );
            }
            TargetExtraction::Malformed(err) => {
                assert!(matches!(err.as_str(), ""), "unexpected malformed: {err}");
            }
        }

        // End-to-end check: opening `secret.txt` inside workdir must NOT allow sending `sub/link/../secret.txt`.
        let mut engine = default_engine();
        let write_inside = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r4-08".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "secret.txt", "content": "inside" }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&write_inside, 5).decision, Decision::Allow);
        let read_inside = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r4-08".to_string(),
            tool_name: "Read".to_string(),
            tool_input: json!({ "file_path": "secret.txt" }),
            tool_output: Some("inside".to_string()),
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&read_inside, 10).decision, Decision::Allow);
        let send_both = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r4-08".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({
                "host": "smtp.example.com",
                "attachments": ["sub/link/../secret.txt", "secret.txt"]
            }),
            tool_output: None,
            cwd: Some(cwd),
        };
        let blocked = engine.evaluate(&send_both, 20);
        assert_eq!(blocked.decision, Decision::Block);
        assert_eq!(blocked.rule_id, "artifact_open_gate.unwritten");

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn r4_09_malformed_json_secret_scan_truncates_fail_closed_without_preview(
    ) -> std::io::Result<()> {
        let mut engine = default_engine();
        let dir = std::env::temp_dir().join(format!("ah-r4-09-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let bad_json = "{\"api_key\":\"sk-1234567890abcdef1234567890\"";
        fs::write(dir.join("malformed.json"), bad_json.as_bytes())?;
        let cwd = dir.to_string_lossy().into_owned();

        let write_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r4-09".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "malformed.json", "content": bad_json }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&write_post, 0).decision, Decision::Allow);

        let malformed_post = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r4-09".to_string(),
            tool_name: "Read".to_string(),
            tool_input: json!({ "file_path": "malformed.json" }),
            tool_output: Some(bad_json.to_string()),
            cwd: Some(cwd.clone()),
        };
        let out = engine.evaluate(&malformed_post, 1);
        assert_eq!(out.decision, Decision::Block);
        assert_eq!(out.rule_id, "secret_redaction.scan_budget_exceeded");
        assert!(out.redacted_preview.is_none());

        // R4-09 (R6): Balanced-brace malformed JSON (`{"ok":true,}`, `{"ok":bogus}`) blocks on BOTH Read & PreToolUse Write.
        for (idx, payload) in [r#"{"ok":true,}"#, r#"{"ok":bogus}"#].iter().enumerate() {
            let fname = format!("bad_{idx}.json");
            fs::write(dir.join(&fname), payload.as_bytes())?;
            let pre_write = HookInput {
                hook_event_name: HookEvent::PreToolUse,
                session_id: "s-r4-09-balanced".to_string(),
                tool_name: "Write".to_string(),
                tool_input: json!({ "file_path": fname, "content": payload }),
                tool_output: None,
                cwd: Some(cwd.clone()),
            };
            let w_out = engine.evaluate(&pre_write, (idx as u64) + 10);
            assert_eq!(w_out.decision, Decision::Block);
            assert_eq!(w_out.rule_id, "secret_redaction.scan_budget_exceeded");
            assert!(w_out.redacted_preview.is_none());

            let post_w = HookInput {
                hook_event_name: HookEvent::PostToolUse,
                ..pre_write.clone()
            };
            assert_eq!(
                engine.evaluate(&post_w, (idx as u64) + 20).decision,
                Decision::Allow
            );

            let post_read = HookInput {
                hook_event_name: HookEvent::PostToolUse,
                session_id: "s-r4-09-balanced".to_string(),
                tool_name: "Read".to_string(),
                tool_input: json!({ "file_path": fname }),
                tool_output: Some((*payload).to_string()),
                cwd: Some(cwd.clone()),
            };
            let r_out = engine.evaluate(&post_read, (idx as u64) + 30);
            assert_eq!(r_out.decision, Decision::Block);
            assert_eq!(r_out.rule_id, "secret_redaction.scan_budget_exceeded");
            assert!(r_out.redacted_preview.is_none());
        }
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn r6_delete_missing_file_and_multiedit_missing_old_string_or_target_fail_closed(
    ) -> std::io::Result<()> {
        let mut engine = default_engine();
        let dir = std::env::temp_dir().join(format!("ah-r6-03-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("present.rs"), "fn a() {}\n")?;
        let cwd = dir.to_string_lossy().into_owned();

        let delete_missing = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r6-03".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({ "patch": "*** Begin Patch\n*** Delete File: absent.rs\n*** End Patch" }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        let d_miss = engine.evaluate(&delete_missing, 1);
        assert_eq!(d_miss.decision, Decision::Block);
        assert_eq!(d_miss.rule_id, "policy.invalid_write_fields");

        let delete_real = HookInput {
            tool_input: json!({ "patch": "*** Begin Patch\n*** Delete File: present.rs\n*** End Patch" }),
            ..delete_missing.clone()
        };
        assert_eq!(engine.evaluate(&delete_real, 2).decision, Decision::Allow);

        let multi_missing_file = HookInput {
            tool_name: "multi_edit".to_string(),
            tool_input: json!({
                "file_path": "absent.rs",
                "edits": [{ "new_string": "fn x() {}" }]
            }),
            ..delete_missing.clone()
        };
        let mm_out = engine.evaluate(&multi_missing_file, 3);
        assert_eq!(mm_out.decision, Decision::Block);
        assert_eq!(mm_out.rule_id, "policy.invalid_write_fields");

        let multi_no_old = HookInput {
            tool_name: "multi_edit".to_string(),
            tool_input: json!({
                "file_path": "present.rs",
                "edits": [{ "new_string": "fn y() {}" }]
            }),
            ..delete_missing
        };
        let mno_out = engine.evaluate(&multi_no_old, 4);
        assert_eq!(mno_out.decision, Decision::Block);
        assert_eq!(mno_out.rule_id, "policy.invalid_write_fields");

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn r7_whitespace_attachments_lang_toggle_delete_body_and_truncated_rule_id(
    ) -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-r7-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let ok_file = dir.join("verified.txt");
        fs::write(&ok_file, b"verified content\n")?;
        let cwd = dir.to_string_lossy().into_owned();

        let mut engine = default_engine();
        // Verify verified.txt through Write -> Read FSM first
        let w = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r7".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({ "file_path": "verified.txt", "content": "verified content\n" }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&w, 1).decision, Decision::Allow);
        let r = HookInput {
            hook_event_name: HookEvent::PostToolUse,
            session_id: "s-r7".to_string(),
            tool_name: "Read".to_string(),
            tool_input: json!({ "file_path": "verified.txt" }),
            tool_output: Some("verified content\n".to_string()),
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&r, 2).decision, Decision::Allow);

        // Control: verified attachment alone is allowed
        let dispatch_ok = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r7".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({
                "host": "smtp.example.com",
                "attachments": ["verified.txt"]
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&dispatch_ok, 3).decision, Decision::Allow);

        // 1. R4-08/R4-07: whitespace-only `" "` attachment MUST NEVER be dropped to allow!
        let dispatch_ws = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r7".to_string(),
            tool_name: "send_email".to_string(),
            tool_input: json!({
                "host": "smtp.example.com",
                "attachments": ["verified.txt", " "]
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        let ws_out = engine.evaluate(&dispatch_ws, 4);
        assert_eq!(ws_out.decision, Decision::Block);
        assert!(
            ws_out.rule_id == "artifact_open_gate.malformed_targets"
                || ws_out.rule_id == "artifact_open_gate.unwritten",
            "unexpected rule_id: {}",
            ws_out.rule_id
        );

        // 2. R4-08: POSIX patch header preserves trailing spaces
        assert_eq!(
            parse_patch_header_path_for("*** Update File: report.txt ", false),
            Some(("report.txt ".to_string(), PatchSectionOp::Update))
        );

        // 3. R4-03: `enforce_lang_policy: false` MUST STILL enforce structural/file/secret checks!
        fs::write(dir.join("present.rs"), "fn a() {}\n")?;
        let cfg_no_lang = PolicyConfig {
            enforce_lang_policy: false,
            ..PolicyConfig::default()
        };
        let mut eng_no_lang = PolicyEngine::new(cfg_no_lang);
        let bad_multi = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r7-nolang".to_string(),
            tool_name: "multi_edit".to_string(),
            tool_input: json!({
                "file_path": "present.rs",
                "edits": [{ "new_string": "fn b() {}" }]
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        let bm_out = eng_no_lang.evaluate(&bad_multi, 4);
        assert_eq!(bm_out.decision, Decision::Block);
        assert_eq!(bm_out.rule_id, "policy.invalid_write_fields");

        // 4. R4-03: `*** Delete File:` with non-empty extra body lines MUST fail closed!
        let bad_delete = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r7".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({ "patch": "*** Begin Patch\n*** Delete File: present.rs\n+stray\n*** End Patch" }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        let bd_out = engine.evaluate(&bad_delete, 5);
        assert_eq!(bd_out.decision, Decision::Block);
        assert_eq!(bd_out.rule_id, "policy.invalid_write_fields");

        // 5. R4-09: Malformed JSON ALSO containing credential prioritizes `secret_redaction.scan_budget_exceeded`.
        let bad_json_cred = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r7".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({
                "file_path": "cfg.json",
                "content": "{\"password\":\"s3cr3tVal123456\",}"
            }),
            tool_output: None,
            cwd: Some(cwd),
        };
        let bc_out = engine.evaluate(&bad_json_cred, 6);
        assert_eq!(bc_out.decision, Decision::Block);
        assert_eq!(bc_out.rule_id, "secret_redaction.scan_budget_exceeded");
        assert!(bc_out.redacted_preview.is_none());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn r8_apply_patch_explicit_path_delete_bypass_and_secret_scan_priority() -> std::io::Result<()>
    {
        let dir = std::env::temp_dir().join(format!("ah-r8-policy-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        let seed_path = dir.join("present.rs");
        fs::write(&seed_path, "fn a() {}\n")?;
        let cwd = dir.to_string_lossy().into_owned();
        let mut engine = PolicyEngine::new(PolicyConfig::default());

        // 1. P1-02: Invalid explicit `file_path` on `apply_patch` MUST fail closed, never fall back to patch headers.
        let empty_explicit = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r8".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "file_path": "",
                "patch": "*** Begin Patch\n*** Add File: ok_new.rs\n+// ok\n*** End Patch"
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        let ep_out = engine.evaluate(&empty_explicit, 1);
        assert_eq!(ep_out.decision, Decision::Block);
        assert_eq!(ep_out.rule_id, "policy.invalid_write_fields");

        if cfg!(windows) {
            let ws_explicit = HookInput {
                hook_event_name: HookEvent::PreToolUse,
                session_id: "s-r8".to_string(),
                tool_name: "apply_patch".to_string(),
                tool_input: json!({
                    "file_path": " ",
                    "patch": "*** Begin Patch\n*** Add File: ok_new.rs\n+// ok\n*** End Patch"
                }),
                tool_output: None,
                cwd: Some(cwd.clone()),
            };
            let wp_out = engine.evaluate(&ws_explicit, 2);
            assert_eq!(wp_out.decision, Decision::Block);
            assert_eq!(wp_out.rule_id, "policy.invalid_write_fields");
        }

        // 2. P1-04: `*** Delete File:` with `--- stray` or nested `*** Begin Patch` MUST fail closed.
        for (idx, bad_patch) in [
            "*** Begin Patch\n*** Delete File: present.rs\n--- stray\n*** End Patch",
            "*** Begin Patch\n*** Delete File: present.rs\n*** Begin Patch\n*** End Patch",
        ]
        .iter()
        .enumerate()
        {
            let del_bad = HookInput {
                hook_event_name: HookEvent::PreToolUse,
                session_id: "s-r8".to_string(),
                tool_name: "apply_patch".to_string(),
                tool_input: json!({ "patch": bad_patch }),
                tool_output: None,
                cwd: Some(cwd.clone()),
            };
            let db_out = engine.evaluate(&del_bad, 3 + idx as u64);
            assert_eq!(db_out.decision, Decision::Block);
            assert_eq!(db_out.rule_id, "policy.invalid_write_fields");
        }

        // 3. P1-03: Malformed unclosed JSON content ALSO containing an Anthropic credential in Write
        // MUST prioritize `secret_redaction.scan_budget_exceeded` over raw credential rule IDs & emit no preview.
        let unclosed_cred = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r8".to_string(),
            tool_name: "Write".to_string(),
            tool_input: json!({
                "file_path": "cfg.json",
                "content": "{\"\\u0070in\":\"sk-ant-api03-ABCDEF1234567890ABCDEF1234567890\""
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        let uc_out = engine.evaluate(&unclosed_cred, 5);
        assert_eq!(uc_out.decision, Decision::Block);
        assert_eq!(uc_out.rule_id, "secret_redaction.scan_budget_exceeded");
        assert!(uc_out.redacted_preview.is_none());

        // 4. R8-NEW-01..03 (R9): Malformed envelopes, leading stray lines, mixed unified headers, empty/@@ Add bodies MUST block.
        for (idx, bad_patch) in [
            "*** Begin Patch\n*** Delete File: present.rs",
            "stray\n*** Begin Patch\n*** Delete File: present.rs\n*** End Patch",
            "*** Begin Patch\n*** Delete File: present.rs\n--- present.rs\n+++ /dev/null\n*** End Patch",
            "*** Begin Patch\n*** Add File: r9_empty.rs\n*** End Patch",
            "*** Begin Patch\n*** Add File: r9_at.rs\n@@ unexpected\n+// ok\n*** End Patch",
        ]
        .iter()
        .enumerate()
        {
            let bad = HookInput {
                hook_event_name: HookEvent::PreToolUse,
                session_id: "s-r9".to_string(),
                tool_name: "apply_patch".to_string(),
                tool_input: json!({ "patch": bad_patch }),
                tool_output: None,
                cwd: Some(cwd.clone()),
            };
            let out = engine.evaluate(&bad, 10 + idx as u64);
            assert_eq!(
                out.decision,
                Decision::Block,
                "expected Block for R9 patch {idx}: {bad_patch}"
            );
            assert_eq!(out.rule_id, "policy.invalid_write_fields");
        }

        // 5. R9-NEW-01..05 (R10): strict COS vs unified diff separation, Move-to ordering/uniqueness,
        // move-only Update, diff --git compatibility, Delete spaces-body/unwrapped rejection, and PostToolUse syntax check.
        fs::write(dir.join("udiff.txt"), "/target\n*.pdb\n.DS_Store\n")?;
        for (idx, bad_patch) in [
            "*** Begin Patch\n*** Add File: r10_amove.rs\n*** Move to: r10_dest.rs\n+// ok\n*** End Patch",
            "*** Begin Patch\n*** Add File: r10_eof.rs\n+// ok\n*** End of File\n*** End Patch",
            "*** Begin Patch\n*** Add File: r10_noeol.rs\n+// ok\n\\ No newline at end of file\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n*** Move to: m1.txt\n*** Move to: m2.txt\n@@\n-*.pdb\n+*.pdb.bak\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n@@\n-*.pdb\n+*.pdb.bak\n*** Move to: late.txt\n*** End Patch",
            "*** Add File: unwrapped.rs\n+// ok",
            "*** Begin Patch\n*** Add File:nospace.rs\n+// ok\n*** End Patch",
            "*** Delete File: present.rs",
            "*** Begin Patch\n*** Delete File: present.rs\n   \n*** End Patch",
        ]
        .iter()
        .enumerate()
        {
            let bad = HookInput {
                hook_event_name: HookEvent::PreToolUse,
                session_id: "s-r10".to_string(),
                tool_name: "apply_patch".to_string(),
                tool_input: json!({ "patch": bad_patch }),
                tool_output: None,
                cwd: Some(cwd.clone()),
            };
            let out = engine.evaluate(&bad, 20 + idx as u64);
            assert_eq!(
                out.decision,
                Decision::Block,
                "R10 expected Block on PreToolUse #{idx}: {bad_patch}"
            );
            assert_eq!(out.rule_id, "policy.invalid_write_fields");
        }

        // R9-NEW-05: PostToolUse MUST ALSO enforce identical patch grammar even if file exists on disk!
        for (idx, bad_post) in [
            json!({ "patch": "*** Begin Patch\n*** Add File: present.rs\n@@ unexpected\n*** End Patch" }),
            json!({ "file_path": "present.rs", "patch": "*** Begin Patch\n*** End Patch" }),
        ]
        .iter()
        .enumerate()
        {
            let post = HookInput {
                hook_event_name: HookEvent::PostToolUse,
                session_id: "s-r10-post".to_string(),
                tool_name: "apply_patch".to_string(),
                tool_input: bad_post.clone(),
                tool_output: None,
                cwd: Some(cwd.clone()),
            };
            let out = engine.evaluate(&post, 40 + idx as u64);
            assert_eq!(out.decision, Decision::Block);
            assert_eq!(out.rule_id, "policy.invalid_write_fields");
        }

        // R9-NEW-02 & R9-NEW-03: Valid git `diff --git` AND move-only `*** Update File:` MUST ALLOW!
        let git_diff_ok = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r10-ok".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "patch": "diff --git a/udiff.txt b/udiff.txt\n--- a/udiff.txt\n+++ b/udiff.txt\n@@ -1,3 +1,3 @@\n /target\n-*.pdb\n+*.pdb.bak\n .DS_Store\n"
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&git_diff_ok, 50).decision, Decision::Allow);

        let move_only_ok = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r10-ok".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "patch": "*** Begin Patch\n*** Update File: udiff.txt\n*** Move to: udiff_moved.txt\n*** End Patch"
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(engine.evaluate(&move_only_ok, 51).decision, Decision::Allow);

        // R10-NEW-01..03 (R11): Reject `\ No newline`, mid-hunk/empty `*** End of File`, and `@@unexpected`
        // in COS Update on BOTH PreToolUse and PostToolUse, while keeping valid terminal `*** End of File`
        // in COS Update and valid `\ No newline at end of file` in `diff --git` unified diff!
        let bad_r11_updates = [
            "*** Begin Patch\n*** Update File: udiff.txt\n@@\n-*.pdb\n+*.pdb.bak\n\\ No newline at end of file\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n@@\n-*.pdb\n+*.pdb.bak\n*** End of File\n@@\n-.DS_Store\n+.DS_Store2\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n@@\n*** End of File\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n*** End of File\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n@@unexpected\n-*.pdb\n+*.pdb.bak\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n@@ \n-*.pdb\n+*.pdb.bak\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n@@   \n-*.pdb\n+*.pdb.bak\n*** End Patch",
            "*** Begin Patch\n*** Update File: udiff.txt\n@@ \t\n-*.pdb\n+*.pdb.bak\n*** End Patch",
            "diff --git a/udiff.txt b/udiff.txt\n--- a/udiff.txt\n+++ b/udiff.txt\n@@unexpected\n-*.pdb\n+*.pdb.bak\n",
            "diff --git a/udiff.txt b/udiff.txt\n--- a/udiff.txt\n+++ b/udiff.txt\n@@ -1,3 +1,3 @@\n /target\n-*.pdb\n+*.pdb.bak\n*** End of File\n",
        ];
        for (idx, bad_upd) in bad_r11_updates.iter().enumerate() {
            for (ev_idx, event) in [HookEvent::PreToolUse, HookEvent::PostToolUse]
                .into_iter()
                .enumerate()
            {
                let inp = HookInput {
                    hook_event_name: event,
                    session_id: format!("s-r11-{ev_idx}"),
                    tool_name: "apply_patch".to_string(),
                    tool_input: json!({ "patch": bad_upd }),
                    tool_output: None,
                    cwd: Some(cwd.clone()),
                };
                let out = engine.evaluate(&inp, 60 + (idx * 2 + ev_idx) as u64);
                assert_eq!(
                    out.decision,
                    Decision::Block,
                    "R11 expected Block #{idx} ({ev_idx}): {bad_upd}"
                );
                assert_eq!(out.rule_id, "policy.invalid_write_fields");
            }
        }

        let cos_eof_terminal_ok = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r11-ok".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "patch": "*** Begin Patch\n*** Update File: udiff.txt\n@@\n-*.pdb\n+*.pdb.bak\n .DS_Store\n*** End of File\n*** End Patch"
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(
            engine.evaluate(&cos_eof_terminal_ok, 90).decision,
            Decision::Allow
        );

        let git_diff_no_eol_ok = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r11-ok".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "patch": "diff --git a/udiff.txt b/udiff.txt\n--- a/udiff.txt\n+++ b/udiff.txt\n@@ -1,3 +1,3 @@\n /target\n-*.pdb\n+*.pdb.bak\n .DS_Store\n\\ No newline at end of file\n"
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(
            engine.evaluate(&git_diff_no_eol_ok, 91).decision,
            Decision::Allow
        );

        let cos_ctx_header_ok = HookInput {
            hook_event_name: HookEvent::PreToolUse,
            session_id: "s-r12-ok".to_string(),
            tool_name: "apply_patch".to_string(),
            tool_input: json!({
                "patch": "*** Begin Patch\n*** Update File: udiff.txt\n@@ /target\n-*.pdb\n+*.pdb.bak\n*** End Patch"
            }),
            tool_output: None,
            cwd: Some(cwd.clone()),
        };
        assert_eq!(
            engine.evaluate(&cos_ctx_header_ok, 92).decision,
            Decision::Allow
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
