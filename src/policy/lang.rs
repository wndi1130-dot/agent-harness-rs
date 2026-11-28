//! Rule 5 (`lang_policy`): enforces hard-block language discipline for reusable
//! tooling, reflecting the production finding that warn-only nudges had a 4.6%
//! acceptance rate (3/65) while fail-closed hooks reached 100% compliance.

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
pub fn check_language_policy(file_path: &str, content: &str) -> LangPolicyDecision {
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
        return LangPolicyDecision::Allowed {
            note: format!("Declared rust-exception ({category:?}): {reason}"),
        };
    }

    LangPolicyDecision::Blocked {
        rule_id: "lang_policy.undeclared_non_rust".to_string(),
        reason: format!(
            "Blocked reusable `.{}` file ({non_blank_lines} non-blank lines) without `# rust-exception: <user|existing|platform> <reason>` in the first 10 lines",
            ext.unwrap_or_default()
        ),
    }
}

/// Parses `# rust-exception: <user|existing|platform> <reason>` from the first 10 lines.
pub fn parse_exception_header(content: &str) -> Option<(ExceptionCategory, String)> {
    const MARKER: &str = "rust-exception:";
    for line in content.lines().take(10) {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        let Some(pos) = lower.find(MARKER) else {
            continue;
        };
        let rest = trimmed[pos + MARKER.len()..].trim();
        let mut parts = rest.splitn(2, char::is_whitespace);
        let category_str = parts.next()?.trim().to_ascii_lowercase();
        let reason = parts.next()?.trim();
        if reason.is_empty() {
            continue;
        }
        let category = match category_str.as_str() {
            "user" => ExceptionCategory::User,
            "existing" => ExceptionCategory::Existing,
            "platform" => ExceptionCategory::Platform,
            _ => continue,
        };
        return Some((category, reason.to_string()));
    }
    None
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

        let long_declared =
            format!("# rust-exception: existing legacy django backend module\n{long_undeclared}");
        assert!(matches!(
            check_language_policy("scripts/worker.py", &long_declared),
            LangPolicyDecision::Allowed { .. }
        ));

        let short_one_off = "print('ok')\nprint('done')\n";
        assert!(matches!(
            check_language_policy("scratch/check.py", short_one_off),
            LangPolicyDecision::Allowed { .. }
        ));
    }
}
