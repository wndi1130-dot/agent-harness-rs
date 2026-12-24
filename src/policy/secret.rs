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
    /// PEM-encoded private key block (entire header + body).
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
    /// `true` when JSON structural scanning hit a depth/node budget limit or malformed
    /// interior structure so undetected credentials may still exist (`F-08`).
    #[serde(default)]
    pub truncated: bool,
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

    /// Returns `true` when JSON secret scanning stopped early on resource bounds (`F-08`).
    pub fn is_incomplete(&self) -> bool {
        self.truncated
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
    let truncated = find_json_sensitive_values(input, &mut raw_spans);
    find_personal_paths(input, &mut raw_spans);

    if raw_spans.is_empty() {
        return RedactionReport {
            redacted: input.to_string(),
            findings: Vec::new(),
            truncated: truncated || leaves_labelled_secret(input, input),
        };
    }

    let merged = merge_overlapping_spans(raw_spans);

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

    let truncated = truncated || leaves_labelled_secret(input, &redacted);
    RedactionReport {
        redacted,
        findings,
        truncated,
    }
}

fn secret_severity(kind: &SecretKind) -> u8 {
    match kind {
        SecretKind::PersonalPath => 0,
        SecretKind::CredentialAssignment | SecretKind::BearerToken => 1,
        SecretKind::PrivateKeyHeader => 2,
        SecretKind::AnthropicKey
        | SecretKind::OpenAiKey
        | SecretKind::GitHubToken
        | SecretKind::AwsAccessKey
        | SecretKind::SlackToken
        | SecretKind::GoogleApiKey => 3,
    }
}

/// Sorts by `(start, end)` and merges overlapping `[start, end)` intervals
/// instead of silently discarding later overlapping spans.
/// When spans overlap, higher-severity findings promote `kind`/`rule_id`, and
/// when a `PersonalPath` absorbs a credential span its replacement is upgraded to
/// the credential mask so neither username nor secret survives.
fn merge_overlapping_spans(mut spans: Vec<SpanReplacement>) -> Vec<SpanReplacement> {
    spans.sort_by(|a, b| {
        a.start
            .cmp(&b.start)
            .then_with(|| b.end.cmp(&a.end))
            .then_with(|| {
                let a_assign = matches!(a.kind, SecretKind::CredentialAssignment);
                let b_assign = matches!(b.kind, SecretKind::CredentialAssignment);
                b_assign.cmp(&a_assign)
            })
            .then_with(|| secret_severity(&b.kind).cmp(&secret_severity(&a.kind)))
    });

    let mut merged: Vec<SpanReplacement> = Vec::with_capacity(spans.len());
    for span in spans {
        let overlaps = match merged.last() {
            Some(last) => span.start < last.end,
            None => false,
        };
        if overlaps {
            if let Some(last) = merged.last_mut() {
                if span.end > last.end {
                    last.end = span.end;
                }
                if secret_severity(&span.kind) > secret_severity(&last.kind) {
                    let was_personal_path = last.kind == SecretKind::PersonalPath;
                    last.kind = span.kind;
                    last.rule_id = span.rule_id;
                    if was_personal_path {
                        last.replacement = span.replacement;
                    }
                }
            }
            continue;
        }
        merged.push(span);
    }
    merged
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn is_boundary_before(bytes: &[u8], idx: usize) -> bool {
    idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric()
}

/// Returns `true` when `key` occupies a standalone identifier boundary at `idx`.
fn is_ident_after(bytes: &[u8], after_key: usize) -> bool {
    match bytes.get(after_key) {
        Some(b) => !(b.is_ascii_alphanumeric() || *b == b'_'),
        None => true,
    }
}

fn scan_token_end(bytes: &[u8], start: usize) -> usize {
    let mut end = start;
    while end < bytes.len() && is_token_char(bytes[end]) {
        end += 1;
    }
    end
}

fn char_len_at(input: &str, idx: usize) -> usize {
    input[idx..].chars().next().map_or(1, char::len_utf8)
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

/// Redacts an entire PEM block from `-----BEGIN ...-----` through the matching
/// `-----END ...-----` marker (or conservatively through the next blank line /
/// end-of-input when the block is truncated without an `END` line).
fn find_pem_headers(input: &str, out: &mut Vec<SpanReplacement>) {
    let mut search_from = 0usize;
    while let Some(rel) = input[search_from..].find("-----BEGIN ") {
        let start = search_from + rel;
        let label_start = start + "-----BEGIN ".len();
        let Some(label_rel) = input[label_start..].find("-----") else {
            search_from = label_start;
            continue;
        };
        let label_end = label_start + label_rel;
        let label = &input[label_start..label_end];
        let after_header = label_end + "-----".len();

        let end_marker = format!("-----END {label}-----");
        let end = match input[after_header..].find(&end_marker) {
            Some(end_rel) => after_header + end_rel + end_marker.len(),
            None => match input[after_header..].find("\n\n") {
                Some(blank_rel) => after_header + blank_rel + 1,
                None => input.len(),
            },
        };
        let end = end.max(after_header).min(input.len());

        out.push(SpanReplacement {
            start,
            end,
            kind: SecretKind::PrivateKeyHeader,
            rule_id: "secret_redaction.private_key",
            replacement: "[REDACTED:PRIVATE_KEY]".to_string(),
        });
        search_from = end.max(start + 1);
    }
}

const SENSITIVE_KEYS: &[&str] = &[
    "authorization",
    "client_secret",
    "secret_token",
    "access_token",
    "secret_key",
    "api_key",
    "apikey",
    "password",
    "passcode",
    "cookie",
    "token",
    "secret",
    "pin",
];

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SENSITIVE_KEYS
        .iter()
        .any(|candidate| candidate.eq_ignore_ascii_case(lower.as_str()))
        || lower.ends_with("_token")
        || lower.ends_with("_secret")
        || lower.ends_with("_password")
        || lower.ends_with("_key")
}

fn looks_like_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.is_empty()
        || trimmed.starts_with('[')
        || trimmed.starts_with('$')
        || trimmed.starts_with('<')
        || trimmed.eq_ignore_ascii_case("redacted")
        || trimmed.eq_ignore_ascii_case("changeme")
}

/// Quote-aware assignment scanner: captures spaces/Unicode inside `"..."` and
/// `'...'` values instead of stopping at the first space or quote.
fn find_credential_assignments(input: &str, out: &mut Vec<SpanReplacement>) {
    let lower = input.to_ascii_lowercase();
    let bytes = input.as_bytes();
    let mut keys: Vec<&str> = SENSITIVE_KEYS.to_vec();
    keys.sort_by_key(|key| std::cmp::Reverse(key.len()));

    for key in keys {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(key) {
            let key_start = search_from + rel;
            let after_key = key_start + key.len();
            if !is_boundary_before(bytes, key_start) || !is_ident_after(bytes, after_key) {
                search_from = after_key;
                continue;
            }

            let mut idx = after_key;
            while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
                idx += 1;
            }
            if idx >= bytes.len() || !matches!(bytes[idx], b'=' | b':') {
                search_from = after_key;
                continue;
            }
            idx += 1;
            while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
                idx += 1;
            }
            if idx >= bytes.len() {
                break;
            }

            let (val_start, val_end) = if matches!(bytes[idx], b'"' | b'\'') {
                let quote = bytes[idx];
                match find_closing_quote(input, idx, quote) {
                    Some(close) => (idx + 1, close),
                    None => {
                        search_from = after_key;
                        continue;
                    }
                }
            } else {
                let end = scan_token_end(bytes, idx);
                (idx, end)
            };

            if val_end > val_start {
                let value = &input[val_start..val_end];
                let minimum = if matches!(bytes[idx], b'"' | b'\'') {
                    1
                } else {
                    8
                };
                if value.chars().count() >= minimum && !looks_like_placeholder(value) {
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

/// Finds the byte index of the closing `quote`, honouring backslash escapes and
/// multi-byte UTF-8 characters.
fn find_closing_quote(input: &str, quote_idx: usize, quote: u8) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut idx = quote_idx + 1;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b'\\' {
            idx += 1;
            if idx < bytes.len() {
                idx += char_len_at(input, idx);
            }
            continue;
        }
        if b == quote {
            return Some(idx);
        }
        idx += char_len_at(input, idx);
    }
    None
}

/// Structured JSON traversal that redacts values stored under sensitive keys by
/// scanning the *raw* JSON byte positions, not by re-serializing and searching for
/// verbatim text.
///
/// Re-serializing is unsafe for detection: `serde_json` re-encodes
/// `"password": "abcd"` as `"abcd"`, which no longer matches the source, so
/// escaped credentials would slip through. Scanning raw bytes with a small JSON
/// reader lets us redact the exact source span (escapes included) for string
/// values, and also catches numeric sensitive fields such as `"pin": 12345678`,
/// which the string-only traversal silently ignored.
fn find_json_sensitive_values(input: &str, out: &mut Vec<SpanReplacement>) -> bool {
    let trimmed = input.trim_start();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return false;
    }
    let bytes = input.as_bytes();
    let start = input.len() - trimmed.len();
    // Always run raw byte scan first — even on unclosed root JSON (`{"\u0070in":12345678`) —
    // so all reachable sensitive spans are redacted, then fail closed on ANY scan truncation or
    // malformed JSON syntax including balanced-brace invalid inputs like `{"ok":true,}` (`R4-09`).
    let scan_truncated = collect_json_sensitive_spans(bytes, start, false, out);
    let syntax_valid = serde_json::from_str::<serde_json::Value>(trimmed).is_ok();
    // `[package]` or `[INFO] ...` is not broken JSON. With no quoted key in the text there is
    // nothing the JSON scan could have missed, and every other secret rule still runs over it.
    if !syntax_valid && starts_with_bracket_label(trimmed) && !has_quoted_key(trimmed) {
        return false;
    }
    scan_truncated || !syntax_valid
}

/// Returns `true` for TOML/INI sections and log prefixes: `[label]` closed on its first line.
/// A label opening with `{` or `"`, or one that stays open, may be a cut-off JSON array.
fn starts_with_bracket_label(trimmed: &str) -> bool {
    let first_line = trimmed.lines().next().unwrap_or("");
    let label = first_line.trim_start_matches(['[', ' ', '\t']);
    first_line.starts_with('[') && label.contains(']') && !label.starts_with(['{', '"'])
}

/// Config sections and log lines are read as text, and the assignment rule skips short values and
/// names it does not know. If a value under a secret-looking name is still readable, fail closed.
fn leaves_labelled_secret(input: &str, redacted: &str) -> bool {
    starts_with_bracket_label(input.trim_start()) && redacted.lines().any(line_shows_secret)
}

fn line_shows_secret(line: &str) -> bool {
    line.match_indices(['=', ':']).any(|(at, _)| {
        let before = line[..at].trim_end();
        let name_start = before
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')))
            .map_or(0, |i| {
                i + before[i..].chars().next().map_or(1, char::len_utf8)
            });
        let value = line[at + 1..].trim();
        let multiline = value.starts_with("\"\"\"") || value.starts_with("'''");
        let bare = value.trim_matches(['"', '\'']);
        names_a_secret(&before[name_start..])
            && (multiline || !(bare.starts_with("[REDACTED") || looks_like_placeholder(bare)))
    })
}

/// Reads the last word of `aws_secret_access_key`, `PrivateKey` or `db-password`.
/// `secret-service = "3"` and `max_tokens = 10` do not end in a secret word.
fn names_a_secret(name: &str) -> bool {
    if is_sensitive_key(name) {
        return true;
    }
    let mut words: Vec<String> = vec![String::new()];
    let mut previous_lower = false;
    for c in name.chars() {
        let separator = !c.is_ascii_alphanumeric();
        if separator || (c.is_ascii_uppercase() && previous_lower) {
            words.push(String::new());
        }
        if let (false, Some(word)) = (separator, words.last_mut()) {
            word.push(c.to_ascii_lowercase());
        }
        previous_lower = c.is_ascii_lowercase();
    }
    words.retain(|word| !word.is_empty());
    let last = words.pop().unwrap_or_default();
    let last = last.trim_end_matches(|c: char| c.is_ascii_digit());
    const SECRET_WORDS: &[&str] = &[
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "pwd",
        "pass",
        "secret",
        "token",
        "credential",
        "credentials",
        "pin",
    ];
    const KEY_KINDS: &[&str] = &[
        "private",
        "preshared",
        "shared",
        "secret",
        "access",
        "api",
        "signing",
        "encryption",
    ];
    SECRET_WORDS.contains(&last)
        || (last == "key"
            && words
                .last()
                .is_some_and(|word| KEY_KINDS.contains(&word.as_str())))
        || matches!(
            last,
            "privatekey" | "presharedkey" | "apikey" | "secretkey" | "accesskey"
        )
}

/// Returns `true` for a quoted key: `[INFO] {"pin": 1234}` or TOML `"pin" = 1234`.
/// The assignment rule only reads bare keys, so such text keeps failing closed.
fn has_quoted_key(text: &str) -> bool {
    text.split(['"', '\''])
        .skip(1)
        .any(|after| after.trim_start().starts_with([':', '=']))
}

const MAX_JSON_SCAN_DEPTH: usize = 128;
const MAX_JSON_SCAN_NODES: usize = 100_000;

/// Scans a raw JSON value iteratively (bounded depth and node budget),
/// collecting redaction spans for every string or number stored under a
/// sensitive key without risking call-stack overflow on deep nesting.
/// Continues descending into unclosed root containers and unclosed scalar values
/// under sensitive keys (`R4-09`), always returning `truncated = true` (`F-08`).
fn collect_json_sensitive_spans(
    bytes: &[u8],
    start: usize,
    sensitive: bool,
    out: &mut Vec<SpanReplacement>,
) -> bool {
    let mut stack: Vec<(usize, bool, usize)> = vec![(start, sensitive, 0)];
    let mut visited_nodes = 0usize;
    let mut truncated = false;

    while let Some((cur, cur_sensitive, depth)) = stack.pop() {
        visited_nodes += 1;
        if visited_nodes > MAX_JSON_SCAN_NODES {
            truncated = true;
            if cur_sensitive {
                if let Some((value_end, _)) = json_value_bounds(bytes, cur) {
                    if value_end > cur {
                        out.push(json_redaction_span(cur, value_end));
                    }
                } else if cur < bytes.len() {
                    let s = if bytes[cur] == b'"' { cur + 1 } else { cur };
                    if bytes.len() > s {
                        out.push(json_redaction_span(s, bytes.len()));
                    }
                }
            }
            break;
        }
        let bounds = json_value_bounds(bytes, cur);
        if bounds.is_none() {
            truncated = true;
        }
        if depth >= MAX_JSON_SCAN_DEPTH {
            if cur_sensitive {
                if let Some((value_end, _)) = bounds {
                    if value_end > cur {
                        out.push(json_redaction_span(cur, value_end));
                    }
                } else if cur < bytes.len() {
                    let s = if bytes[cur] == b'"' { cur + 1 } else { cur };
                    if bytes.len() > s {
                        out.push(json_redaction_span(s, bytes.len()));
                    }
                }
            } else if matches!(bytes.get(cur).copied(), Some(b'{' | b'[')) {
                truncated = true;
            }
            continue;
        }
        let Some(&first) = bytes.get(cur) else {
            truncated = true;
            continue;
        };
        match first {
            b'{' => {
                let mut idx = cur + 1;
                loop {
                    idx = skip_json_ws(bytes, idx);
                    match bytes.get(idx) {
                        Some(b'}') => break,
                        Some(b'"') => {}
                        _ => {
                            truncated = true;
                            break;
                        }
                    }
                    let Some(k_end) = json_string_end(bytes, idx) else {
                        truncated = true;
                        break;
                    };
                    let key = decode_json_string(input_slice(bytes, idx + 1, k_end));
                    idx = skip_json_ws(bytes, k_end + 1);
                    if bytes.get(idx) != Some(&b':') {
                        truncated = true;
                        break;
                    }
                    idx = skip_json_ws(bytes, idx + 1);
                    let child_sensitive = cur_sensitive || is_sensitive_key(&key);
                    if idx >= bytes.len() {
                        truncated = true;
                        break;
                    }
                    stack.push((idx, child_sensitive, depth + 1));
                    let Some((_, child_next)) = json_value_bounds(bytes, idx) else {
                        truncated = true;
                        break;
                    };
                    idx = skip_json_ws(bytes, child_next);
                    match bytes.get(idx) {
                        Some(b',') => idx += 1,
                        Some(b'}') => break,
                        _ => {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
            b'[' => {
                let mut idx = cur + 1;
                loop {
                    idx = skip_json_ws(bytes, idx);
                    match bytes.get(idx) {
                        Some(b']') => break,
                        None => {
                            truncated = true;
                            break;
                        }
                        Some(_) => {}
                    }
                    stack.push((idx, cur_sensitive, depth + 1));
                    let Some((_, child_next)) = json_value_bounds(bytes, idx) else {
                        truncated = true;
                        break;
                    };
                    idx = skip_json_ws(bytes, child_next);
                    match bytes.get(idx) {
                        Some(b',') => idx += 1,
                        Some(b']') => break,
                        _ => {
                            truncated = true;
                            break;
                        }
                    }
                }
            }
            b'"' => {
                if cur_sensitive {
                    let end = bounds.map_or(bytes.len(), |(ve, _)| ve.saturating_sub(1));
                    if end > cur + 1 {
                        out.push(json_redaction_span(cur + 1, end));
                    }
                }
            }
            b'-' | b'0'..=b'9' if cur_sensitive => {
                let end = bounds.map_or(bytes.len(), |(ve, _)| ve);
                if end > cur {
                    out.push(json_redaction_span(cur, end));
                }
            }
            _ => {}
        }
    }
    truncated
}

fn json_redaction_span(start: usize, end: usize) -> SpanReplacement {
    SpanReplacement {
        start,
        end,
        kind: SecretKind::CredentialAssignment,
        rule_id: "secret_redaction.credential_assignment",
        replacement: "[REDACTED:SECRET]".to_string(),
    }
}

/// Returns the bytes of `input[start..end]` as a `&str` slice (ASCII-boundary
/// safe because the caller only passes positions produced by byte-level JSON
/// scanning, which always land on token boundaries).
fn input_slice(bytes: &[u8], start: usize, end: usize) -> &[u8] {
    bytes.get(start..end).unwrap_or_default()
}

/// Decodes the escapes of a raw JSON string body (without surrounding quotes)
/// into its logical text, used only for key classification.
fn decode_json_string(raw: &[u8]) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut idx = 0usize;
    while idx < raw.len() {
        let b = raw[idx];
        if b != b'\\' {
            out.push(b as char);
            idx += 1;
            continue;
        }
        idx += 1;
        let Some(&esc) = raw.get(idx) else { break };
        idx += 1;
        match esc {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{8}'),
            b'f' => out.push('\u{c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let hex = raw.get(idx..idx + 4).unwrap_or_default();
                if let Ok(code) = u32::from_str_radix(&String::from_utf8_lossy(hex), 16) {
                    if let Some(ch) = char::from_u32(code) {
                        out.push(ch);
                    }
                    idx += 4;
                }
            }
            other => out.push(other as char),
        }
    }
    out
}

/// Computes the byte range `[start, end)` of the JSON value beginning at `start`,
/// returning `(end, next_scan_position)`. `end` is exclusive; for strings it
/// includes the closing quote.
fn json_value_bounds(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    match bytes.get(start)? {
        b'"' => {
            let end = json_string_end(bytes, start)?;
            Some((end + 1, end + 1))
        }
        b'{' | b'[' => {
            let open = bytes[start];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 0usize;
            let mut idx = start;
            while idx < bytes.len() {
                match bytes[idx] {
                    b'"' => {
                        idx = json_string_end(bytes, idx)?;
                    }
                    b if b == open => depth += 1,
                    b if b == close => {
                        depth -= 1;
                        if depth == 0 {
                            return Some((idx + 1, idx + 1));
                        }
                    }
                    _ => {}
                }
                idx += 1;
            }
            None
        }
        _ => {
            let mut idx = start;
            while idx < bytes.len()
                && !matches!(
                    bytes[idx],
                    b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'
                )
            {
                idx += 1;
            }
            if idx == start {
                None
            } else {
                Some((idx, idx))
            }
        }
    }
}

/// Returns the index of the closing quote for the JSON string opening at
/// `quote_idx`, honouring backslash escapes.
fn json_string_end(bytes: &[u8], quote_idx: usize) -> Option<usize> {
    let mut idx = quote_idx + 1;
    while idx < bytes.len() {
        match bytes[idx] {
            b'\\' => idx += 2,
            b'"' => return Some(idx),
            _ => idx += 1,
        }
    }
    None
}

fn skip_json_ws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t' | b'\r' | b'\n') {
        idx += 1;
    }
    idx
}

fn find_personal_paths(input: &str, out: &mut Vec<SpanReplacement>) {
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
            let user_end = scan_path_segment_end(input, user_start);
            let username = &input[user_start..user_end];
            if !username.trim().is_empty()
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
                search_from = user_end.max(user_start);
            } else {
                search_from = user_start;
            }
        }
    }
}

/// Consumes a Unicode-aware path segment (allowing CJK characters and embedded
/// spaces) until the next path separator or record delimiter.
fn scan_path_segment_end(input: &str, start: usize) -> usize {
    let mut end = start;
    for (offset, ch) in input[start..].char_indices() {
        if matches!(
            ch,
            '/' | '\\'
                | '"'
                | '\''
                | '`'
                | '<'
                | '>'
                | ';'
                | '|'
                | '\n'
                | '\r'
                | '\t'
                | ','
                | '?'
                | '*'
                | ':'
                | ')'
                | ']'
                | '}'
        ) {
            break;
        }
        end = start + offset + ch.len_utf8();
    }
    end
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
    fn bracket_labels_are_scanned_as_text_not_refused_as_broken_json() {
        for label in [
            "[package]\nname = \"demo\"\n",
            "[[bin]]\nname = \"demo\"\n",
            "[target.'cfg(windows)'.dependencies]\n",
            "[core]\nautocrlf = false\n",
            "[*.{js,ts}]\nindent_size = 2\n",
            "[INFO] started\n",
            "[2026-12-24 10:00:00] started\n",
        ] {
            let clean = scan_and_redact(label);
            assert!(!clean.truncated, "{label}");
            assert!(!clean.has_findings(), "{label}");

            let report = scan_and_redact(&format!(
                "{label}token = \"sk-ant-TEST_FAKE_0000000000000000\"\npassword=TEST_FAKE_pw_1234\n"
            ));
            assert!(!report.truncated, "{label}");
            assert!(
                !report.redacted.contains("TEST_FAKE"),
                "{}",
                report.redacted
            );
        }
    }

    #[test]
    fn labelled_text_with_a_readable_secret_is_refused() {
        for leak in [
            "[default]\naws_secret_access_key = TEST/FAKE/0000",
            "[Interface]\nPrivateKey = TESTFAKE0000=",
            "[client]\npassword=hunter2",
            "[client]\r\npassword = hunter2\r\n",
            "[db]\npassword = \"\"\"\nTEST_FAKE\n\"\"\"",
            "[db]\ndb-password = ab",
            "[ERROR] login failed user=kim pwd=ab12",
            "[2026-12-24 10:00:00] passphrase: open sesame",
        ] {
            assert!(scan_and_redact(leak).truncated, "{leak}");
        }
        for clean in [
            "[dependencies]\ntokenizers = \"0.20\"\nrpassword = \"7\"\nsecret-service = \"3\"\n",
            "[model]\nmax_tokens = 4096\nkeywords = [\"a\"]\n",
            "[client]\npassword = \"\"\npassword_file = \"/run/x\"\n",
            "[client]\npassword = \"${DB_PASSWORD}\"\n",
        ] {
            assert!(!scan_and_redact(clean).truncated, "{clean}");
        }
    }

    #[test]
    fn broken_json_and_quoted_keys_after_a_label_are_still_refused() {
        for broken in [
            "[{\"password\": \"TEST_FAKE",
            "[ {\"a\": 1},]",
            "[\"a\", ",
            "[[{\"password\": \"TEST_FAKE\"}",
            "[1, {\"password\": \"TEST_FAKE",
            "[\n  {\"password\": \"TEST_FAKE\"",
            "{\"ok\":true,}",
            "[INFO] {\"password\": \"TEST_FAKE\"}",
            "[INFO] {'password' : 'TEST_FAKE'}",
            "[package]\n\"pin\": 12345678\n",
            "[package]\n\"password\" = \"TEST_FAKE_pw\"\n",
        ] {
            assert!(scan_and_redact(broken).truncated, "{broken}");
        }
    }

    #[test]
    fn clean_text_produces_zero_findings() {
        let input = "cargo test --all-targets succeeded in 120ms";
        let report = scan_and_redact(input);
        assert!(!report.has_findings());
        assert_eq!(report.redacted, input);
    }

    #[test]
    fn redacts_entire_multiline_pem_body_not_just_header() {
        let input = concat!(
            "before\n",
            "-----BEGIN RSA PRIVATE KEY-----\n",
            "MIIEowIBAAKCAQEA1234567890abcdefABCDEF+/=\n",
            "MIIEowIBAAKCAQEA0987654321zyxwvutGHIJKL+/=\n",
            "-----END RSA PRIVATE KEY-----\n",
            "after"
        );
        let report = scan_and_redact(input);
        assert!(report.has_credentials());
        assert!(!report.redacted.contains("MIIEowIBAAKCAQEA1234567890"));
        assert!(!report.redacted.contains("MIIEowIBAAKCAQEA0987654321"));
        assert!(report.redacted.contains("before"));
        assert!(report.redacted.contains("after"));
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].rule_id, "secret_redaction.private_key");
    }

    #[test]
    fn redacts_truncated_pem_without_end_marker() {
        let input =
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n\nnext paragraph";
        let report = scan_and_redact(input);
        assert!(!report.redacted.contains("b3BlbnNzaC1rZXktdjEAAAAA"));
        assert!(report.redacted.contains("next paragraph"));
    }

    #[test]
    fn quote_aware_assignment_redacts_spaces_and_unicode_but_spares_placeholders() {
        let input = concat!(
            "password = \"correct horse battery staple\" ",
            "api_key='sëcret value with spaces' ",
            "token = $GITHUB_TOKEN ",
            "note = \"remember to update the docs\""
        );
        let report = scan_and_redact(input);
        assert!(!report.redacted.contains("correct horse battery staple"));
        assert!(!report.redacted.contains("sëcret value with spaces"));
        assert!(report.redacted.contains("$GITHUB_TOKEN"));
        assert!(report.redacted.contains("remember to update the docs"));
    }

    #[test]
    fn redacts_json_string_values_under_sensitive_keys() {
        let input = r#"{"user":"alice","password":"hunter two hunter","nested":{"api_key":"abc 123 xyz"},"ok":"hello"}"#;
        let report = scan_and_redact(input);
        assert!(!report.redacted.contains("hunter two hunter"));
        assert!(!report.redacted.contains("abc 123 xyz"));
        assert!(report.redacted.contains("hello"));
    }

    #[test]
    fn merges_overlapping_spans_instead_of_dropping_them() {
        // The credential assignment span begins inside the bearer-token span.
        let input = "authorization: Bearer TEST_FAKE_TOKEN_1234567890 extra";
        let report = scan_and_redact(input);
        assert!(!report.redacted.contains("TEST_FAKE_TOKEN_1234567890"));
        // No overlapping findings may remain in the output.
        for pair in report.findings.windows(2) {
            assert!(pair[0].end <= pair[1].start);
        }
    }

    #[test]
    fn scans_raw_json_positions_for_escaped_and_numeric_sensitive_values() {
        // Real Unicode escape in BOTH key (`\u0070assword`) and value (`\u0061bcdefgh`).
        let escaped = r#"{"pin":12345678,"\u0070assword":"\u0061bcdefgh","ok":"keep"}"#;
        let report = scan_and_redact(escaped);
        assert!(!report.redacted.contains("12345678"));
        assert!(
            !report.redacted.contains("\\u0061bcdefgh"),
            "escaped value must be redacted at its raw byte span: {}",
            report.redacted
        );
        assert!(report.redacted.contains("\"ok\":\"keep\""));
        assert!(report.has_credentials());

        // Numeric sensitive fields nested several levels deep are caught too.
        let nested = r#"{"outer":{"credentials":{"pin": 98765432}},"title":"report"}"#;
        let report = scan_and_redact(nested);
        assert!(!report.redacted.contains("98765432"));
        assert!(report.redacted.contains("\"title\":\"report\""));
    }

    #[test]
    fn overlapping_personal_path_does_not_suppress_credential_kind_or_overflow_json_stack() {
        let overlap = "C:\\Users\\alice_ghp_1234567890abcdefghijklmnopqr";
        let report = scan_and_redact(overlap);
        assert!(report.has_credentials(), "{:?}", report.findings);
        assert!(!report.redacted.contains("ghp_1234567890"));
        assert!(!report.redacted.contains("alice"));

        let deep_open = "[".repeat(2_000);
        let deep_close = "]".repeat(2_000);
        let deep_json = format!(r#"{{"password":{deep_open}"deep-secret-value"{deep_close}}}"#);
        let deep_report = scan_and_redact(&deep_json);
        assert!(!deep_report.redacted.contains("deep-secret-value"));
        assert!(deep_report.has_credentials());
    }

    #[test]
    fn merges_truly_overlapping_spans_and_never_emits_overlaps() {
        // The quoted credential-assignment span (`authorization="..."`) contains the
        // `Bearer <token>` span, whose credential length is >= 8, so the two spans
        // genuinely overlap and must merge into a single ordered span.
        let input = "authorization=\"Bearer TEST_FAKE_TOKEN_1234567890\"";
        let report = scan_and_redact(input);
        assert!(!report.redacted.contains("TEST_FAKE_TOKEN_1234567890"));
        for pair in report.findings.windows(2) {
            assert!(
                pair[0].end <= pair[1].start,
                "findings must be non-overlapping and ordered"
            );
        }
        // Merged result covers the full authorization value (assignment span wins).
        assert!(report
            .redacted
            .contains("authorization=\"[REDACTED:SECRET]\""));
        assert!(report.findings.iter().any(|f| f.end - f.start >= 8));
    }

    #[test]
    fn redacts_cjk_and_spaced_windows_and_posix_usernames() {
        let input = "win=C:\\Users\\홍길동\\내 문서\\foo.txt posix=/home/김 철수/work/app";
        let report = scan_and_redact(input);
        assert!(!report.redacted.contains("홍길동"));
        assert!(!report.redacted.contains("김 철수"));
        assert!(report
            .redacted
            .contains(":\\Users\\<USER>\\내 문서\\foo.txt"));
        assert!(report.redacted.contains("/home/<USER>/work/app"));
    }

    #[test]
    fn json_depth_truncation_marks_report_truncated() {
        let open = "{\"a\":".repeat(150);
        let close = "}".repeat(150);
        let deep = format!("{open}\"safe\"{close}");
        let report = scan_and_redact(&deep);
        assert!(report.truncated);

        // R4-09: balanced-brace malformed JSON (trailing comma, bogus bare literal) must truncate/fail closed.
        let trailing_comma = r#"{"ok":true,}"#;
        assert!(scan_and_redact(trailing_comma).truncated);
        let bogus_lit = r#"{"ok":bogus}"#;
        assert!(scan_and_redact(bogus_lit).truncated);
        let valid_json = r#"{"ok":true}"#;
        assert!(!scan_and_redact(valid_json).truncated);

        // R4-09 (R7): Unclosed root JSON (`{"\u0070in":12345678`, `{"\u0070in":"unclosed_secret`)
        // MUST BOTH redact reachable sensitive values AND keep `truncated == true`.
        let unclosed_pin = r#"{"\u0070in":12345678"#;
        let up_rep = scan_and_redact(unclosed_pin);
        assert!(up_rep.truncated);
        assert!(!up_rep.redacted.contains("12345678"));
        assert!(!up_rep.findings.is_empty());

        let unclosed_str = r#"{"\u0070in":"secret98765432"#;
        let us_rep = scan_and_redact(unclosed_str);
        assert!(us_rep.truncated);
        assert!(!us_rep.redacted.contains("secret98765432"));
        assert!(!us_rep.findings.is_empty());
    }
}
