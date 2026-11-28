//! Rule 1 (`secret_redaction`): detects and masks credentials, bearer tokens,
//! private key blocks, and personal OS home-directory paths.

use serde::{Deserialize, Serialize};

/// Category of sensitive material discovered in text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    /// Anthropic API key (`sk-ant-...`).
    AnthropicKey,
    /// OpenAI API key (`sk-proj-...` or `sk-...`).
    OpenAiKey,
    /// GitHub personal access or fine-grained token (`ghp_`, `gho_`, `ghs_`, `github_pat_`).
    GitHubToken,
    /// AWS access key ID (`AKIA...`).
    AwsAccessKey,
    /// Slack bot/user/app token (`xoxb-`, `xoxp-`, `xapp-`).
    SlackToken,
    /// Google API key (`AIza...`).
    GoogleApiKey,
    /// HTTP `Bearer <token>` authorization material.
    BearerToken,
    /// PEM-encoded private key block header.
    PrivateKeyHeader,
    /// Key-value assignment for password/secret/token fields.
    CredentialAssignment,
    /// Local user home-directory path exposing an OS username.
    PersonalPath,
}

/// Single detection span produced by [`scan_and_redact`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretFinding {
    /// Classification of the sensitive span.
    pub kind: SecretKind,
    /// Byte start index in the original input.
    pub start: usize,
    /// Byte end index (exclusive) in the original input.
    pub end: usize,
    /// Stable rule identifier used in policy decisions and audit logs.
    pub rule_id: String,
}

/// Outcome of scanning and redacting an input string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    /// Redacted text with all detected secrets and user paths replaced.
    pub redacted: String,
    /// Ordered, non-overlapping list of findings in the original text.
    pub findings: Vec<SecretFinding>,
}

impl RedactionReport {
    /// Returns `true` when at least one sensitive pattern was found.
    pub fn has_findings(&self) -> bool {
        !self.findings.is_empty()
    }

    /// Returns `true` when any high-severity credential (excluding path-only findings) was found.
    pub fn has_credentials(&self) -> bool {
        self.findings
            .iter()
            .any(|f| f.kind != SecretKind::PersonalPath)
    }
}

#[derive(Debug, Clone)]
struct SpanReplacement {
    start: usize,
    end: usize,
    kind: SecretKind,
    rule_id: &'static str,
    replacement: String,
}

/// Scans `input` for secrets and personal OS profile paths, returning both the
/// redacted string and exact finding metadata.
///
/// Runs in linear time without backtracking regular expressions, avoiding ReDoS
/// on untrusted tool outputs or large logs.
pub fn scan_and_redact(input: &str) -> RedactionReport {
    let mut raw_spans = Vec::new();
    find_prefixed_tokens(input, &mut raw_spans);
    find_aws_keys(input, &mut raw_spans);
    find_bearer_tokens(input, &mut raw_spans);
    find_pem_headers(input, &mut raw_spans);
    find_credential_assignments(input, &mut raw_spans);
    find_personal_paths(input, &mut raw_spans);

    if raw_spans.is_empty() {
        return RedactionReport {
            redacted: input.to_string(),
            findings: Vec::new(),
        };
    }

    raw_spans.sort_by(|a, b| a.start.cmp(&b.start).then_with(|| b.end.cmp(&a.end)));

    let mut merged: Vec<SpanReplacement> = Vec::with_capacity(raw_spans.len());
    for span in raw_spans {
        if let Some(last) = merged.last() {
            if span.start < last.end {
                continue;
            }
        }
        merged.push(span);
    }

    let mut redacted = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut findings = Vec::with_capacity(merged.len());

    for span in merged {
        if span.start > cursor {
            redacted.push_str(&input[cursor..span.start]);
        }
        redacted.push_str(&span.replacement);
        cursor = span.end;
        findings.push(SecretFinding {
            kind: span.kind,
            start: span.start,
            end: span.end,
            rule_id: span.rule_id.to_string(),
        });
    }

    if cursor < input.len() {
        redacted.push_str(&input[cursor..]);
    }

    RedactionReport { redacted, findings }
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn is_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

fn scan_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && is_token_char(bytes[end]) {
        end += 1;
    }
    end
}

fn find_prefixed_tokens(input: &str, out: &mut Vec<SpanReplacement>) {
    let prefixes: &[(&str, usize, SecretKind, &str, &str)] = &[
        (
            "sk-ant-",
            18,
            SecretKind::AnthropicKey,
            "secret_redaction.anthropic_key",
            "[REDACTED:ANTHROPIC_KEY]",
        ),
        (
            "sk-proj-",
            18,
            SecretKind::OpenAiKey,
            "secret_redaction.openai_key",
            "[REDACTED:OPENAI_KEY]",
        ),
        (
            "sk-",
            24,
            SecretKind::OpenAiKey,
            "secret_redaction.openai_key",
            "[REDACTED:OPENAI_KEY]",
        ),
        (
            "github_pat_",
            24,
            SecretKind::GitHubToken,
            "secret_redaction.github_token",
            "[REDACTED:GITHUB_TOKEN]",
        ),
        (
            "ghp_",
            20,
            SecretKind::GitHubToken,
            "secret_redaction.github_token",
            "[REDACTED:GITHUB_TOKEN]",
        ),
        (
            "gho_",
            20,
            SecretKind::GitHubToken,
            "secret_redaction.github_token",
            "[REDACTED:GITHUB_TOKEN]",
        ),
        (
            "ghs_",
            20,
            SecretKind::GitHubToken,
            "secret_redaction.github_token",
            "[REDACTED:GITHUB_TOKEN]",
        ),
        (
            "xoxb-",
            16,
            SecretKind::SlackToken,
            "secret_redaction.slack_token",
            "[REDACTED:SLACK_TOKEN]",
        ),
        (
            "xoxp-",
            16,
            SecretKind::SlackToken,
            "secret_redaction.slack_token",
            "[REDACTED:SLACK_TOKEN]",
        ),
        (
            "xapp-",
            16,
            SecretKind::SlackToken,
            "secret_redaction.slack_token",
            "[REDACTED:SLACK_TOKEN]",
        ),
        (
            "AIza",
            32,
            SecretKind::GoogleApiKey,
            "secret_redaction.google_api_key",
            "[REDACTED:GOOGLE_API_KEY]",
        ),
    ];

    let bytes = input.as_bytes();
    for &(prefix, min_len, ref kind, rule_id, replacement) in prefixes {
        let mut search_from = 0usize;
        while let Some(rel) = input[search_from..].find(prefix) {
            let start = search_from + rel;
            let end = scan_token_end(bytes, start);
            if is_boundary_before(bytes, start) && end - start >= min_len {
                out.push(SpanReplacement {
                    start,
                    end,
                    kind: kind.clone(),
                    rule_id,
                    replacement: replacement.to_string(),
                });
                search_from = end;
            } else {
                search_from = start + prefix.len();
            }
        }
    }
}

fn find_aws_keys(input: &str, out: &mut Vec<SpanReplacement>) {
    let bytes = input.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find("AKIA") {
        let start = search_from + rel;
        let end = start + 20;
        if is_boundary_before(bytes, start)
            && end <= bytes.len()
            && bytes[start + 4..end]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric())
        {
            out.push(SpanReplacement {
                start,
                end,
                kind: SecretKind::AwsAccessKey,
                rule_id: "secret_redaction.aws_access_key",
                replacement: "[REDACTED:AWS_ACCESS_KEY]".to_string(),
            });
            search_from = end;
        } else {
            search_from = start + 4;
        }
    }
}

fn find_bearer_tokens(input: &str, out: &mut Vec<SpanReplacement>) {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find("bearer ") {
        let start = search_from + rel;
        let mut token_start = start + "bearer ".len();
        while token_start < bytes.len() && bytes[token_start] == b' ' {
            token_start += 1;
        }
        let end = scan_token_end(bytes, token_start);
        if is_boundary_before(bytes, start) && end.saturating_sub(token_start) >= 12 {
            out.push(SpanReplacement {
                start,
                end,
                kind: SecretKind::BearerToken,
                rule_id: "secret_redaction.bearer_token",
                replacement: "Bearer [REDACTED:TOKEN]".to_string(),
            });
            search_from = end;
        } else {
            search_from = start + 7;
        }
    }
}

fn find_pem_headers(input: &str, out: &mut Vec<SpanReplacement>) {
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find("-----BEGIN ") {
        let start = search_from + rel;
        if let Some(end_rel) = input[start..].find("PRIVATE KEY-----") {
            let end = start + end_rel + "PRIVATE KEY-----".len();
            if end - start <= 80 {
                out.push(SpanReplacement {
                    start,
                    end,
                    kind: SecretKind::PrivateKeyHeader,
                    rule_id: "secret_redaction.private_key",
                    replacement: "[REDACTED:PRIVATE_KEY_HEADER]".to_string(),
                });
                search_from = end;
                continue;
            }
        }
        search_from = start + "-----BEGIN ".len();
    }
}

fn find_credential_assignments(input: &str, out: &mut Vec<SpanReplacement>) {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let keys = [
        "api_key",
        "apikey",
        "secret_key",
        "secret_token",
        "access_token",
        "password",
        "client_secret",
    ];

    for key in keys {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let key_start = search_from + rel;
            let after_key = key_start + key.len();
            if !is_boundary_before(bytes, key_start) {
                search_from = after_key;
                continue;
            }

            let mut idx = after_key;
            while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'"' | b'\'') {
                idx += 1;
            }
            if idx >= bytes.len() || !matches!(bytes[idx], b'=' | b':') {
                search_from = after_key;
                continue;
            }
            idx += 1;
            while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'"' | b'\'') {
                idx += 1;
            }

            let val_start = idx;
            let val_end = scan_token_end(bytes, val_start);
            let val_len = val_end.saturating_sub(val_start);
            if val_len >= 8 {
                let value = &input[val_start..val_end];
                let looks_placeholder = value.starts_with('[')
                    || value.eq_ignore_ascii_case("redacted")
                    || value.eq_ignore_ascii_case("changeme")
                    || value.starts_with('$');
                if !looks_placeholder {
                    out.push(SpanReplacement {
                        start: val_start,
                        end: val_end,
                        kind: SecretKind::CredentialAssignment,
                        rule_id: "secret_redaction.credential_assignment",
                        replacement: "[REDACTED:SECRET]".to_string(),
                    });
                    search_from = val_end;
                    continue;
                }
            }
            search_from = after_key;
        }
    }
}

fn find_personal_paths(input: &str, out: &mut Vec<SpanReplacement>) {
    let bytes = input.as_bytes();
    let markers: &[(&str, &str)] = &[
        (":\\Users\\", ":\\Users\\<USER>"),
        (":/Users/", ":/Users/<USER>"),
        ("/Users/", "/Users/<USER>"),
        ("/home/", "/home/<USER>"),
    ];

    for &(marker, replacement_prefix) in markers {
        let mut search_from = 0usize;
        while let Some(rel) = input[search_from..].find(marker) {
            let start = search_from + rel;
            let user_start = start + marker.len();
            let mut user_end = user_start;
            while user_end < bytes.len() {
                let b = bytes[user_end];
                if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.') {
                    user_end += 1;
                } else {
                    break;
                }
            }
            let username = &input[user_start..user_end];
            if !username.is_empty()
                && !username.eq_ignore_ascii_case("public")
                && !username.eq_ignore_ascii_case("default")
                && !username.eq_ignore_ascii_case("shared")
                && !username.eq_ignore_ascii_case("runner")
                && username != "<USER>"
            {
                out.push(SpanReplacement {
                    start,
                    end: user_end,
                    kind: SecretKind::PersonalPath,
                    rule_id: "secret_redaction.personal_path",
                    replacement: replacement_prefix.to_string(),
                });
                search_from = user_end;
            } else {
                search_from = user_start;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_synthetic_provider_keys_and_paths() {
        let input = concat!(
            "ANTHROPIC=sk-ant-TEST_FAKE_0000000000000000 ",
            "GH=ghp_",
            "TEST_FAKE_0000000000 ",
            "AWS=AKIA",
            "IOSFODNN7EXAMPLE ",
            "AUTH=Bearer TEST_FAKE_TOKEN_1234567890 ",
            "PATH=C:\\Users\\alice\\workspace\\app"
        );
        let report = scan_and_redact(input);
        assert!(report.has_credentials());
        assert_eq!(report.findings.len(), 5);
        assert!(!report.redacted.contains("sk-ant-TEST_FAKE"));
        assert!(!report.redacted.contains("ghp_"));
        assert!(!report.redacted.contains("IOSFODNN7EXAMPLE"));
        assert!(!report.redacted.contains("TEST_FAKE_TOKEN_1234567890"));
        assert!(!report.redacted.contains("alice"));
        assert!(report.redacted.contains(":\\Users\\<USER>\\workspace\\app"));
    }

    #[test]
    fn clean_text_produces_zero_findings() {
        let input = "cargo test --all-targets succeeded in 120ms";
        let report = scan_and_redact(input);
        assert!(!report.has_findings());
        assert_eq!(report.redacted, input);
    }
}
