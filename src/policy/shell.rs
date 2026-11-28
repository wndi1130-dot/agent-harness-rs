//! Rule 2 (`shell_footgun`): blocks destructive filesystem/git commands,
//! cross-platform heredoc/quoting traps, unsupported effort flags, and
//! name-filtered process mass-kill commands.

use serde::{Deserialize, Serialize};

/// Violation returned when a shell command matches a known footgun pattern.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellFootgunHit {
    /// Stable rule identifier (e.g. `shell_footgun.destructive_rm`).
    pub rule_id: String,
    /// Concise explanation of why the command was blocked.
    pub reason: String,
}

/// Evaluates a shell command string against deterministic safety patterns.
///
/// Returns `Some(ShellFootgunHit)` on the highest-priority hazard found, or
/// `None` when the command passes static checks.
pub fn check_shell_command(command: &str) -> Option<ShellFootgunHit> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.empty_command".to_string(),
            reason: "Refused empty shell command (fail-closed)".to_string(),
        });
    }

    let normalized = collapse_whitespace(trimmed);
    let lower = normalized.to_ascii_lowercase();

    if let Some(hit) = check_destructive_delete(&lower) {
        return Some(hit);
    }
    if let Some(hit) = check_destructive_git(&lower) {
        return Some(hit);
    }
    if let Some(hit) = check_mass_process_kill(&lower) {
        return Some(hit);
    }
    if let Some(hit) = check_heredoc_and_quoting_traps(trimmed, &lower) {
        return Some(hit);
    }
    if let Some(hit) = check_unsupported_effort_flag(&lower) {
        return Some(hit);
    }

    None
}

fn collapse_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn check_destructive_delete(lower: &str) -> Option<ShellFootgunHit> {
    let tokens: Vec<&str> = lower.split(' ').collect();
    for (idx, token) in tokens.iter().enumerate() {
        if *token == "rm" {
            let mut recursive = false;
            let mut force = false;
            for arg in tokens.iter().skip(idx + 1) {
                if arg.starts_with('-') && !arg.starts_with("--") {
                    if arg.contains('r') || arg.contains('R') {
                        recursive = true;
                    }
                    if arg.contains('f') {
                        force = true;
                    }
                } else if *arg == "--recursive" {
                    recursive = true;
                } else if *arg == "--force" {
                    force = true;
                } else {
                    let clean = arg.trim_matches(|c| matches!(c, '"' | '\'' | ';' | '&'));
                    let is_root_or_home = matches!(
                        clean,
                        "/" | "/*" | "~" | "~/" | "~/*" | "$home" | "$home/*" | "c:\\" | "c:/"
                    );
                    if recursive && (force || is_root_or_home) && is_root_or_home {
                        return Some(ShellFootgunHit {
                            rule_id: "shell_footgun.destructive_rm".to_string(),
                            reason: format!(
                                "Blocked destructive recursive deletion targeting `{clean}`"
                            ),
                        });
                    }
                }
            }
        }
    }

    if lower.contains("remove-item")
        && lower.contains("-recurse")
        && lower.contains("-force")
        && (lower.contains(" c:\\") || lower.contains(" c:/") || lower.contains(" \\"))
    {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.destructive_remove_item".to_string(),
            reason: "Blocked destructive PowerShell Remove-Item targeting drive root".to_string(),
        });
    }

    if lower.contains("mkfs.") || lower.starts_with("format ") {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.disk_format".to_string(),
            reason: "Blocked disk formatting command".to_string(),
        });
    }

    None
}

fn check_destructive_git(lower: &str) -> Option<ShellFootgunHit> {
    if lower.contains("git reset --hard") {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.git_reset_hard".to_string(),
            reason: "Blocked `git reset --hard` to prevent unrecoverable worktree loss".to_string(),
        });
    }

    if lower.contains("git clean") && (lower.contains("-fdx") || lower.contains("-xdf")) {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.git_clean_force".to_string(),
            reason: "Blocked `git clean -fdx` which deletes ignored and untracked artifacts"
                .to_string(),
        });
    }

    let is_git_push = lower.contains("git push");
    let has_force = (lower.contains(" --force") && !lower.contains("--force-with-lease"))
        || lower.contains(" -f ")
        || lower.ends_with(" -f");
    if is_git_push && has_force {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.git_force_push".to_string(),
            reason: "Blocked force-push without `--force-with-lease`".to_string(),
        });
    }

    None
}

fn check_mass_process_kill(lower: &str) -> Option<ShellFootgunHit> {
    // Incident lesson: killing by process name or path pattern terminated five
    // unrelated agent sessions. Only verified PID+start-time termination is allowed.
    if lower.contains("taskkill") && lower.contains("/im") {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.mass_kill_by_name".to_string(),
            reason: "Blocked `taskkill /IM`; verify PID + start time via supervisor instead"
                .to_string(),
        });
    }
    if lower.contains("stop-process") && lower.contains("-name") {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.mass_kill_by_name".to_string(),
            reason: "Blocked `Stop-Process -Name`; terminate only verified PID identities"
                .to_string(),
        });
    }
    if lower.contains("pkill -f") || lower.contains("killall ") {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.mass_kill_by_pattern".to_string(),
            reason: "Blocked pattern-based process termination (`pkill -f` / `killall`)"
                .to_string(),
        });
    }
    None
}

fn check_heredoc_and_quoting_traps(raw: &str, lower: &str) -> Option<ShellFootgunHit> {
    // Backslash-escaped heredoc delimiter (<<\EOF) breaks silently under certain
    // Windows PowerShell / Git Bash bridge invocations or causes variable mangling.
    if raw.contains("<<\\") || raw.contains("<< \\") {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.backslash_heredoc".to_string(),
            reason: "Blocked backslash-escaped heredoc (`<<\\EOF`); use single-quoted `<< 'EOF'` or write file directly".to_string(),
        });
    }

    // Double-quoted `bash -c` containing unescaped `$` expansion combined with heredoc.
    if lower.contains("bash -c \"") && raw.contains("<<") && raw.contains('$') {
        return Some(ShellFootgunHit {
            rule_id: "shell_footgun.double_quoted_heredoc".to_string(),
            reason: "Blocked double-quoted `bash -c` heredoc with variable expansion hazard"
                .to_string(),
        });
    }

    None
}

fn check_unsupported_effort_flag(lower: &str) -> Option<ShellFootgunHit> {
    let bad_flags = [
        "--effort ultra",
        "--effort=ultra",
        "--effort extreme",
        "--effort=extreme",
        "--reasoning-effort=invalid",
        "--reasoning-effort invalid",
    ];
    for flag in bad_flags {
        if lower.contains(flag) {
            return Some(ShellFootgunHit {
                rule_id: "shell_footgun.unsupported_effort".to_string(),
                reason: format!(
                    "Blocked unsupported effort flag `{flag}`; use verified provider effort tiers"
                ),
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_known_footguns() {
        assert!(check_shell_command("rm -rf /").is_some());
        assert!(check_shell_command("git reset --hard HEAD~1").is_some());
        assert!(check_shell_command("git push --force origin main").is_some());
        assert!(check_shell_command("taskkill /F /IM node.exe").is_some());
        assert!(check_shell_command("cat <<\\EOF\nhello\nEOF").is_some());
        assert!(check_shell_command("claude --effort ultra -p test").is_some());
        assert!(check_shell_command("   ").is_some());
    }

    #[test]
    fn allows_safe_commands() {
        assert!(check_shell_command("cargo test --all-targets").is_none());
        assert!(check_shell_command("git status --short").is_none());
        assert!(check_shell_command("git push --force-with-lease origin feature").is_none());
        assert!(check_shell_command("rm -rf ./tmp_build_cache").is_none());
    }
}
