//! Rule 5 (`lang_policy`): enforces hard-block language discipline for reusable
//! tooling, reflecting the production finding that warn-only nudges had a 4.6%
//! acceptance rate (3/65) while fail-closed hooks reached 100% compliance.
//!
//! A file can no longer exempt itself purely by declaring a header: the declared
//! category must also be present in an operator-approved grant set
//! ([`LangPolicyConfig::approved_exception_categories`]). An empty grant set
//! removes the self-declaration path entirely.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Valid declared exception categories for reusable non-Rust code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionCategory {
    /// Explicitly requested by the user.
    User,
    /// Modification inside an existing codebase already in that language.
    Existing,
    /// Required by the target platform (e.g. web JS, GDScript, hook runner).
    Platform,
}

impl ExceptionCategory {
    /// Stable lowercase token used in source headers and grant lists.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Existing => "existing",
            Self::Platform => "platform",
        }
    }

    fn parse(token: &str) -> Option<Self> {
        match token {
            "user" => Some(Self::User),
            "existing" => Some(Self::Existing),
            "platform" => Some(Self::Platform),
            _ => None,
        }
    }
}

/// Operator-approved grants that allow `rust-exception` headers to take effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LangPolicyConfig {
    /// Categories the operator approves for self-declared exception headers.
    ///
    /// Deliberately empty by default: a self-declared header never auto-approves
    /// itself. Operators must opt in explicitly via [`Self::approve_all`] (or
    /// build the set by hand), so the Hook CLI cannot widen policy silently.
    #[serde(default)]
    pub approved_exception_categories: BTreeSet<String>,
}

impl Default for LangPolicyConfig {
    fn default() -> Self {
        Self::deny_all()
    }
}

impl LangPolicyConfig {
    /// Explicit operator opt-in that approves every documented category.
    ///
    /// This must be selected intentionally by a host/operator; it is not the
    /// default and is never inferred from the file being written.
    pub fn approve_all() -> Self {
        Self {
            approved_exception_categories: BTreeSet::from([
                ExceptionCategory::User.as_str().to_string(),
                ExceptionCategory::Existing.as_str().to_string(),
                ExceptionCategory::Platform.as_str().to_string(),
            ]),
        }
    }
}

impl LangPolicyConfig {
    /// Configuration that approves no self-declared exceptions at all.
    pub fn deny_all() -> Self {
        Self {
            approved_exception_categories: BTreeSet::new(),
        }
    }

    /// Returns `true` when `category` has an approved grant.
    pub fn approves(&self, category: &ExceptionCategory) -> bool {
        self.approved_exception_categories
            .iter()
            .any(|grant| grant.eq_ignore_ascii_case(category.as_str()))
    }
}

/// Evaluation outcome of [`check_language_policy`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LangPolicyDecision {
    /// File is allowed (Rust, non-code asset, short one-off snippet, or valid exception header).
    Allowed {
        /// Short explanation of why the file passed.
        note: String,
    },
    /// File is blocked because reusable non-Rust code lacked an explicit exception header.
    Blocked {
        /// Stable rule identifier.
        rule_id: String,
        /// Human-readable guidance.
        reason: String,
    },
}

/// Maximum non-blank line count allowed for an undeclared throwaway script snippet.
pub const MAX_ONE_OFF_NON_BLANK_LINES: usize = 20;

/// Checks whether writing `content` to `file_path` satisfies the Rust-first language policy.
///
/// Uses the fail-closed default configuration ([`LangPolicyConfig::deny_all`]):
/// an embedded `# rust-exception:` header alone does not grant an exception, so
/// spoofable in-file declarations can never widen the policy.
pub fn check_language_policy(file_path: &str, content: &str) -> LangPolicyDecision {
    check_language_policy_with_config(file_path, content, &LangPolicyConfig::default())
}

/// Checks the Rust-first language policy under an explicit grant configuration.
pub fn check_language_policy_with_config(
    file_path: &str,
    content: &str,
    config: &LangPolicyConfig,
) -> LangPolicyDecision {
    let ext = file_extension_lower(file_path);

    match ext.as_deref() {
        Some("rs") => {
            return LangPolicyDecision::Allowed {
                note: "Native Rust source".to_string(),
            };
        }
        Some("py" | "sh" | "ps1" | "rb" | "pl") => {}
        _ => {
            return LangPolicyDecision::Allowed {
                note: "Non-governed file extension".to_string(),
            };
        }
    }

    let non_blank_lines = content.lines().filter(|l| !l.trim().is_empty()).count();
    if non_blank_lines <= MAX_ONE_OFF_NON_BLANK_LINES {
        return LangPolicyDecision::Allowed {
            note: format!(
                "One-off snippet ({non_blank_lines} <= {MAX_ONE_OFF_NON_BLANK_LINES} non-blank lines)"
            ),
        };
    }

    if let Some((category, reason)) = parse_exception_header(content) {
        if config.approves(&category) {
            return LangPolicyDecision::Allowed {
                note: format!("Declared rust-exception ({category:?}): {reason}"),
            };
        }
        return LangPolicyDecision::Blocked {
            rule_id: "lang_policy.exception_not_granted".to_string(),
            reason: format!(
                "Blocked `.{}` file: declared `{}` exception is not approved by policy configuration",
                ext.unwrap_or_default(),
                category.as_str()
            ),
        };
    }

    LangPolicyDecision::Blocked {
        rule_id: "lang_policy.undeclared_non_rust".to_string(),
        reason: format!(
            "Blocked reusable `.{}` file ({non_blank_lines} non-blank lines) without an approved `# rust-exception: <user|existing|platform> <reason>` header in the first 10 lines",
            ext.unwrap_or_default()
        ),
    }
}

/// Parses `# rust-exception: <user|existing|platform> <reason>` strictly from
/// whole-line comments in the first 10 lines.
///
/// The header must occupy a line whose *entire* trimmed content is a comment
/// (a leading `#` for Python/shell/Ruby/Perl, or `//`/`--`), ignoring shebangs
/// (`#!...`). A marker that merely appears inside a string literal, inline code,
/// or trailing text is not a valid declaration, so `banner = "# rust-exception:
/// ..."` can never spoof an exception.
pub fn parse_exception_header(content: &str) -> Option<(ExceptionCategory, String)> {
    const MARKER: &str = "rust-exception:";
    for line in content.lines().take(10) {
        let trimmed = line.trim();
        if trimmed.starts_with("#!") {
            continue;
        }
        let Some(comment_body) = whole_line_comment_body(trimmed) else {
            continue;
        };
        let lower = comment_body.to_ascii_lowercase();
        if !lower.starts_with(MARKER) {
            continue;
        }
        let rest = comment_body[MARKER.len()..].trim();
        let mut parts = rest.splitn(2, char::is_whitespace);
        let category_str = parts.next()?.trim().to_ascii_lowercase();
        let reason = parts.next()?.trim();
        if reason.is_empty() {
            continue;
        }
        let category = ExceptionCategory::parse(&category_str)?;
        return Some((category, reason.to_string()));
    }
    None
}

/// Returns the comment body when `trimmed` is a whole-line comment, else `None`.
///
/// Only a leading `#` reached before any other content is accepted; a marker
/// inside `x = 1 # ...` (trailing code) or inside a string literal is rejected
/// because the line does not *begin* with the sigil.
fn whole_line_comment_body(trimmed: &str) -> Option<&str> {
    trimmed.strip_prefix('#').map(str::trim_start)
}

fn file_extension_lower(path: &str) -> Option<String> {
    let file_name = path.rsplit(['/', '\\']).next()?;
    let (_, ext) = file_name.rsplit_once('.')?;
    if ext.is_empty() {
        None
    } else {
        Some(ext.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_long_undeclared_python_and_allows_declared_or_short() {
        let long_undeclared = (0..25)
            .map(|i| format!("x_{i} = {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(matches!(
            check_language_policy("scripts/worker.py", &long_undeclared),
            LangPolicyDecision::Blocked { ref rule_id, .. } if rule_id == "lang_policy.undeclared_non_rust"
        ));

        // Default config denies all categories, so a bare self-declaration is not
        // enough; an explicit operator opt-in is required.
        let long_declared =
            format!("# rust-exception: existing legacy django backend module\n{long_undeclared}");
        assert!(matches!(
            check_language_policy("scripts/worker.py", &long_declared),
            LangPolicyDecision::Blocked { ref rule_id, .. } if rule_id == "lang_policy.exception_not_granted"
        ));
        assert!(matches!(
            check_language_policy_with_config(
                "scripts/worker.py",
                &long_declared,
                &LangPolicyConfig::approve_all()
            ),
            LangPolicyDecision::Allowed { .. }
        ));

        let short_one_off = "print('ok')\nprint('done')\n";
        assert!(matches!(
            check_language_policy("scratch/check.py", short_one_off),
            LangPolicyDecision::Allowed { .. }
        ));
    }

    #[test]
    fn default_config_grants_no_categories() {
        assert!(LangPolicyConfig::default()
            .approved_exception_categories
            .is_empty());
        assert_eq!(
            LangPolicyConfig::approve_all()
                .approved_exception_categories
                .len(),
            3
        );
    }

    #[test]
    fn rejects_trailing_comment_and_string_literal_spoofs() {
        // A marker after code on the same line is NOT a whole-line comment.
        let mut trailing = String::from("x = 1  # rust-exception: existing sneaky\n");
        for i in 0..25 {
            trailing.push_str(&format!("y_{i} = {i}\n"));
        }
        assert!(parse_exception_header(&trailing).is_none());
        assert!(matches!(
            check_language_policy_with_config("s.py", &trailing, &LangPolicyConfig::approve_all()),
            LangPolicyDecision::Blocked { ref rule_id, .. } if rule_id == "lang_policy.undeclared_non_rust"
        ));
    }

    #[test]
    fn self_declaration_requires_an_approved_grant() {
        let body = (0..25)
            .map(|i| format!("x_{i} = {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let declared = format!("# rust-exception: platform required for gdscript bridge\n{body}");

        let denied = check_language_policy_with_config(
            "scripts/bridge.py",
            &declared,
            &LangPolicyConfig::deny_all(),
        );
        assert!(matches!(
            denied,
            LangPolicyDecision::Blocked { ref rule_id, .. }
                if rule_id == "lang_policy.exception_not_granted"
        ));

        let mut partial = LangPolicyConfig::approve_all();
        partial.approved_exception_categories.remove("platform");
        let partial_denied =
            check_language_policy_with_config("scripts/bridge.py", &declared, &partial);
        assert!(matches!(
            partial_denied,
            LangPolicyDecision::Blocked { ref rule_id, .. }
                if rule_id == "lang_policy.exception_not_granted"
        ));

        let existing_body = format!("# rust-exception: existing legacy helper module\n{body}");
        assert!(matches!(
            check_language_policy_with_config("scripts/kernel.py", &existing_body, &partial),
            LangPolicyDecision::Allowed { .. }
        ));
    }

    #[test]
    fn ignores_string_literals_and_shebang_lines_for_exception_header() {
        let mut body = String::from("#!/usr/bin/env python3\nbanner = \"# rust-exception: existing spoofed inside string\"\n");
        for i in 0..25 {
            body.push_str(&format!("line_{i} = {i}\n"));
        }
        assert!(parse_exception_header(&body).is_none());
        assert!(matches!(
            check_language_policy("scripts/spoof.py", &body),
            LangPolicyDecision::Blocked { ref rule_id, .. }
                if rule_id == "lang_policy.undeclared_non_rust"
        ));
    }
}
