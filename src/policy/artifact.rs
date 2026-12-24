//! Rule 3 (`artifact_open_gate`): 4-state deterministic FSM preventing external
//! dispatch or completion claims before an artifact is written, re-opened, and
//! verified against its SHA-256 digest.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, Result};
use crate::hash::sha256_hex;

/// Four-state lifecycle for a deliverable artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ArtifactState {
    /// No write has been recorded yet.
    Empty,
    /// Artifact bytes were written and hashed, but not yet re-opened for inspection.
    Written {
        /// SHA-256 hex digest recorded at write time.
        written_sha256: String,
        /// Millisecond timestamp of the write event.
        written_at_ms: u64,
    },
    /// Artifact was opened after write, but the observed hash did not match
    /// (or verification has not succeeded yet).
    Opened {
        /// Digest recorded at write time.
        written_sha256: String,
        /// Digest observed when re-opening the artifact.
        observed_sha256: String,
        /// Millisecond timestamp of the open event.
        opened_at_ms: u64,
    },
    /// Artifact was written, re-opened, and its digest matched bit-for-bit.
    Verified {
        /// Verified SHA-256 digest.
        sha256: String,
        /// Millisecond timestamp of verification.
        verified_at_ms: u64,
    },
}

/// Gate evaluation result for an external send or completion claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateCheck {
    /// All target artifacts are in [`ArtifactState::Verified`].
    Allowed,
    /// One or more artifacts have not completed the Write -> Open -> Verify gate.
    Blocked {
        /// Stable rule identifier.
        rule_id: String,
        /// Artifact path that failed verification.
        path: String,
        /// Human-readable reason explaining the missing transition.
        reason: String,
    },
}

/// Tracks artifact verification states across a session.
///
/// Real file artifacts are always re-hashed from disk before dispatch. Only
/// artifacts explicitly registered through [`Self::register_virtual_artifact`]
/// (operator-trusted, never derived from tool input) may skip the live-disk
/// check, which prevents a real path from being dispatched after its bytes were
/// deleted, moved, or made unreadable.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ArtifactOpenGate {
    artifacts: BTreeMap<String, ArtifactState>,
    /// Explicitly trusted synthetic/virtual artifacts that have no disk backing.
    #[serde(default)]
    virtual_artifacts: BTreeSet<String>,
}

impl ArtifactOpenGate {
    /// Creates an empty gate with no tracked artifacts.
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly marks `path` as a virtual/synthetic artifact with no disk bytes.
    ///
    /// This is an operator-trusted escape hatch for generated in-memory
    /// deliverables. Tool-supplied paths must never reach this method.
    pub fn register_virtual_artifact(&mut self, path: &str) -> Result<()> {
        let key = artifact_store_key(path);
        if key.is_empty() {
            return Err(HarnessError::InvalidInput(
                "virtual artifact path must be non-empty".to_string(),
            ));
        }
        self.virtual_artifacts.insert(key);
        Ok(())
    }

    /// Returns `true` when `path` was explicitly registered as virtual.
    pub fn is_virtual_artifact(&self, path: &str) -> bool {
        self.virtual_artifacts.contains(&artifact_store_key(path))
    }

    /// Returns the current state for `path` (defaulting to [`ArtifactState::Empty`]).
    pub fn state_of(&self, path: &str) -> ArtifactState {
        self.artifacts
            .get(&artifact_store_key(path))
            .cloned()
            .unwrap_or(ArtifactState::Empty)
    }

    /// Records a write to `path`.
    ///
    /// Any prior `Opened` or `Verified` state is invalidated immediately so edits
    /// made after inspection cannot slip through unverified.
    pub fn record_write(
        &mut self,
        path: &str,
        written_sha256: impl Into<String>,
        now_ms: u64,
    ) -> Result<ArtifactState> {
        let key = artifact_store_key(path);
        let digest = written_sha256.into();
        if key.is_empty() || digest.is_empty() {
            return Err(HarnessError::InvalidInput(
                "artifact path and sha256 digest must be non-empty".to_string(),
            ));
        }
        let next = ArtifactState::Written {
            written_sha256: digest,
            written_at_ms: now_ms,
        };
        self.artifacts.insert(key, next.clone());
        Ok(next)
    }

    /// Records that `path` was re-opened/rendered and inspected, yielding `observed_sha256`.
    ///
    /// - From `Empty`: returns an invalid transition error (cannot verify an unwritten artifact).
    /// - From `Written` / `Opened` / `Verified`: transitions to `Verified` if and only if
    ///   `observed_sha256` matches the recorded write digest; otherwise transitions to `Opened`.
    pub fn record_open(
        &mut self,
        path: &str,
        observed_sha256: impl Into<String>,
        now_ms: u64,
    ) -> Result<ArtifactState> {
        let key = artifact_store_key(path);
        let observed = observed_sha256.into();
        if key.is_empty() || observed.is_empty() {
            return Err(HarnessError::InvalidInput(
                "artifact path and observed sha256 must be non-empty".to_string(),
            ));
        }

        let current = self
            .artifacts
            .get(&key)
            .cloned()
            .unwrap_or(ArtifactState::Empty);
        let expected_sha = match current {
            ArtifactState::Empty => {
                return Err(HarnessError::InvalidTransition {
                    from: "empty".to_string(),
                    to: "opened".to_string(),
                    reason: format!("cannot open unwritten artifact `{key}`"),
                });
            }
            ArtifactState::Written { written_sha256, .. }
            | ArtifactState::Opened { written_sha256, .. } => written_sha256,
            ArtifactState::Verified { sha256, .. } => sha256,
        };

        let next = if expected_sha == observed {
            ArtifactState::Verified {
                sha256: observed,
                verified_at_ms: now_ms,
            }
        } else {
            ArtifactState::Opened {
                written_sha256: expected_sha,
                observed_sha256: observed,
                opened_at_ms: now_ms,
            }
        };

        self.artifacts.insert(key, next.clone());
        Ok(next)
    }

    /// Checks whether all `paths` are in [`ArtifactState::Verified`] before allowing
    /// external send, publish, or completion reporting.
    ///
    /// This is the pure in-memory FSM check and does **not** re-hash disk bytes.
    /// Callers on a security boundary must use [`Self::check_ready_for_dispatch_in`],
    /// which additionally requires live-disk verification of every non-virtual path.
    ///
    /// Fails closed when `paths` is empty or any path is not verified.
    pub fn check_ready_for_dispatch(&self, paths: &[String]) -> GateCheck {
        self.check_fsm(paths)
    }

    /// Checks readiness while additionally binding each verified artifact to the
    /// actual on-disk bytes resolved against `cwd`.
    ///
    /// Real artifacts (anything not explicitly registered through
    /// [`Self::register_virtual_artifact`]) MUST produce a live SHA-256: if the file
    /// was deleted, is missing, is a directory, or cannot be read, dispatch is
    /// blocked with `artifact_open_gate.disk_presence_missing` (fail-closed). If the
    /// file exists but its live SHA-256 differs from the digest recorded at
    /// verification, dispatch is blocked with
    /// `artifact_open_gate.disk_digest_mismatch`.
    ///
    /// **TOCTOU boundary (P1-12):** Because hook CLI invocations run out-of-process
    /// before an external tool executes, a `PreToolUse` check pins the verified
    /// disk SHA-256 immediately before tool handoff; zero-unsafe hooks cannot pass
    /// an open `O_RDONLY` / Win32 handle across arbitrary child tools, so post-check
    /// out-of-band external filesystem mutations remain outside hook-process control.
    pub fn check_ready_for_dispatch_in(&self, paths: &[String], cwd: Option<&Path>) -> GateCheck {
        if let blocked @ GateCheck::Blocked { .. } = self.check_fsm(paths) {
            return blocked;
        }

        for raw_path in paths {
            let normalized = normalize_key(raw_path);
            let store_key = artifact_store_key(raw_path);
            // A path is only skippable from live disk verification when it was
            // *explicitly* registered as a virtual/synthetic artifact. Real paths
            // always require a live SHA-256: `None` from `live_digest` is a hard
            // block, never an implicit allow.
            if self.is_virtual_artifact(&store_key) {
                continue;
            }

            let ArtifactState::Verified { sha256, .. } = self.state_of(&normalized) else {
                // Defensive: `check_fsm` already guaranteed every path is Verified,
                // but a future refactor must not let a non-Verified path slip to
                // `Allowed` here.
                return GateCheck::Blocked {
                    rule_id: "artifact_open_gate.not_verified".to_string(),
                    path: normalized,
                    reason: "Artifact is not Verified; refusing dispatch".to_string(),
                };
            };

            match live_digest(&normalized, cwd) {
                Some(observed) if observed == sha256 => {}
                Some(_) => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.disk_digest_mismatch".to_string(),
                        path: normalized,
                        reason: "Artifact bytes on disk diverged from the verified SHA-256 (edited after verification)"
                            .to_string(),
                    };
                }
                None => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.disk_presence_missing".to_string(),
                        path: normalized,
                        reason: "Verified artifact has no readable on-disk bytes (missing, deleted, directory, or I/O error); refusing dispatch"
                            .to_string(),
                    };
                }
            }
        }

        GateCheck::Allowed
    }

    /// Pure FSM evaluation shared by both dispatch checks.
    fn check_fsm(&self, paths: &[String]) -> GateCheck {
        if paths.is_empty() {
            return GateCheck::Blocked {
                rule_id: "artifact_open_gate.no_target_declared".to_string(),
                path: String::new(),
                reason: "External dispatch requires at least one verified artifact path"
                    .to_string(),
            };
        }

        for raw_path in paths {
            let key = normalize_key(raw_path);
            match self.state_of(&key) {
                ArtifactState::Verified { .. } => {}
                ArtifactState::Empty => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.unwritten".to_string(),
                        path: key,
                        reason: "Artifact has no recorded write or inspection".to_string(),
                    };
                }
                ArtifactState::Written { .. } => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.not_opened".to_string(),
                        path: key,
                        reason:
                            "Artifact was written but never re-opened for visual/content verification"
                                .to_string(),
                    };
                }
                ArtifactState::Opened { .. } => {
                    return GateCheck::Blocked {
                        rule_id: "artifact_open_gate.digest_mismatch".to_string(),
                        path: key,
                        reason:
                            "Artifact was opened, but observed SHA-256 diverged from written digest"
                                .to_string(),
                    };
                }
            }
        }

        GateCheck::Allowed
    }
}

/// Resolves `key` against `cwd` (for relative paths), canonicalizing any existing
/// filesystem target/symlinks, and returns the SHA-256 of the live file bytes (`F-07`).
fn live_digest(key: &str, cwd: Option<&Path>) -> Option<String> {
    let candidate = Path::new(key);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        match cwd {
            Some(dir) => dir.join(candidate),
            None => candidate.to_path_buf(),
        }
    };
    let real = fs::canonicalize(&resolved).ok()?;
    if !real.is_file() {
        return None;
    }
    let bytes = fs::read(&real).ok()?;
    Some(sha256_hex(&bytes))
}

#[cfg(windows)]
fn normalize_os_separators(raw: &str) -> String {
    raw.trim().replace('\\', "/")
}

#[cfg(not(windows))]
fn normalize_os_separators(raw: &str) -> String {
    // POSIX permits backslash AND leading/trailing whitespace inside literal filenames (`F-07`, `R4-08`).
    raw.to_string()
}

fn normalize_os_separators_for(raw: &str, windows_mode: bool) -> String {
    if windows_mode {
        raw.trim().replace('\\', "/")
    } else {
        raw.to_string()
    }
}

fn strip_windows_verbatim_prefix(raw: &str) -> String {
    #[cfg(windows)]
    {
        let slash = raw.replace('\\', "/");
        if let Some(unc) = slash.strip_prefix("//?/UNC/") {
            return format!("//{unc}");
        }
        if let Some(drive) = slash.strip_prefix("//?/") {
            return drive.to_string();
        }
        slash
    }
    #[cfg(not(windows))]
    {
        raw.to_string()
    }
}

#[cfg(windows)]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

fn split_os_prefix(fixed: &str) -> (&str, &str) {
    let prefix = if fixed.starts_with("//") {
        "//"
    } else if fixed.starts_with('/') {
        "/"
    } else if cfg!(windows)
        && fixed.len() >= 3
        && fixed.as_bytes()[1] == b':'
        && fixed.as_bytes()[2] == b'/'
    {
        &fixed[..3]
    } else {
        ""
    };
    (prefix, &fixed[prefix.len()..])
}

/// Resolves real OS symlinks/junctions component-by-component left-to-right BEFORE
/// applying `..` to following segments (`F-07`, `R4-08`). Even when `cwd == None`, probes
/// existing relative segments against the process working directory so `link/../secret.txt`
/// resolves OS symlinks rather than collapsing lexically.
fn resolve_fs_aware_left_to_right(combined: &str) -> String {
    let fixed = normalize_os_separators(combined);
    if fixed.is_empty() {
        return String::new();
    }
    let (init_prefix, rest) = split_os_prefix(&fixed);
    let mut prefix = init_prefix.to_string();
    let mut parts: Vec<String> = Vec::new();
    let anchored = !prefix.is_empty();
    let mut cur = if anchored {
        PathBuf::from(&prefix)
    } else {
        PathBuf::new()
    };
    let mut on_disk = true;

    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && parts.last().map(String::as_str) != Some("..") {
                    parts.pop();
                    if on_disk {
                        cur.pop();
                    }
                } else if !anchored {
                    parts.push("..".to_string());
                    if on_disk {
                        cur.push("..");
                    }
                }
            }
            s => {
                parts.push(s.to_string());
                if on_disk {
                    cur.push(s);
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if is_reparse_or_symlink(&meta) {
                                if let Ok(real) = fs::canonicalize(&cur) {
                                    let real_str =
                                        strip_windows_verbatim_prefix(&real.to_string_lossy());
                                    let cleaned = clean_slashes_path(&real_str);
                                    let (np, nrest) = split_os_prefix(&cleaned);
                                    prefix = np.to_string();
                                    parts = nrest
                                        .split('/')
                                        .filter(|x| !x.is_empty())
                                        .map(str::to_string)
                                        .collect();
                                    cur = real;
                                }
                            }
                        }
                        Err(_) => {
                            on_disk = false;
                        }
                    }
                }
            }
        }
    }

    if prefix.is_empty() && parts.is_empty() {
        ".".to_string()
    } else {
        format!("{prefix}{}", parts.join("/"))
    }
}

/// Collapses `.` and non-leading `..` path segments lexically using explicit OS separator semantics.
fn clean_slashes_path_for(raw: &str, windows_mode: bool) -> String {
    let fixed = normalize_os_separators_for(raw, windows_mode);
    if fixed.is_empty() {
        return String::new();
    }
    let (prefix, rest) = split_os_prefix(&fixed);
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && parts.last().copied() != Some("..") {
                    parts.pop();
                } else if prefix.is_empty() {
                    parts.push("..");
                }
            }
            s => parts.push(s),
        }
    }
    if prefix.is_empty() && parts.is_empty() {
        ".".to_string()
    } else {
        format!("{prefix}{}", parts.join("/"))
    }
}

/// Collapses `.` and non-leading `..` path segments lexically using OS-appropriate separators.
fn clean_slashes_path(raw: &str) -> String {
    clean_slashes_path_for(raw, cfg!(windows))
}

/// Normalizes a tool path lexically using OS-native separator semantics (`F-07`).
pub fn normalize_key(path: &str) -> String {
    clean_slashes_path(path)
}

/// Produces the map key preserving OS-native case semantics (P1-12: case-insensitive
/// on Windows NTFS/FAT, case-sensitive on Unix/POSIX).
pub(crate) fn artifact_store_key(path: &str) -> String {
    let cleaned = normalize_key(path);
    #[cfg(windows)]
    {
        cleaned.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        cleaned
    }
}

/// Normalizes a tool-supplied path against an optional working directory, resolving
/// real filesystem symlinks on existing components left-to-right before `..` cleanup (`F-07`).
pub fn normalize_tool_path(path: &str, cwd: Option<&str>) -> String {
    normalize_tool_path_for(path, cwd, cfg!(windows))
}

/// Normalizes a tool-supplied path using explicit OS semantics (`R4-08`: POSIX preserves
/// whitespace-only and trailing-space filenames such as `" "` and `"report.txt "`).
pub fn normalize_tool_path_for(path: &str, cwd: Option<&str>, windows_mode: bool) -> String {
    let trimmed = if windows_mode { path.trim() } else { path };
    if trimmed.is_empty() {
        return String::new();
    }
    let separators_fixed = normalize_os_separators_for(trimmed, windows_mode);
    let looks_absolute = separators_fixed.starts_with('/')
        || separators_fixed.starts_with("//")
        || (windows_mode
            && separators_fixed.len() >= 2
            && separators_fixed.as_bytes()[1] == b':'
            && separators_fixed
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic));

    let combined = if looks_absolute {
        separators_fixed
    } else {
        match cwd {
            Some(dir) => {
                let dir_valid = if windows_mode {
                    !dir.trim().is_empty()
                } else {
                    !dir.is_empty()
                };
                if dir_valid {
                    let base = normalize_os_separators_for(dir, windows_mode);
                    let base = base.trim_end_matches('/');
                    format!("{base}/{separators_fixed}")
                } else {
                    separators_fixed
                }
            }
            None => separators_fixed,
        }
    };

    if windows_mode == cfg!(windows) {
        resolve_fs_aware_left_to_right(&combined)
    } else {
        clean_slashes_path_for(&combined, windows_mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_four_state_fsm_and_invalidates_on_rewrite() -> Result<()> {
        let mut gate = ArtifactOpenGate::new();
        let target = vec!["out/report.pdf".to_string()];

        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { .. }
        ));

        #[cfg(windows)]
        gate.record_write("out\\report.pdf", "aaa111", 100)?;
        #[cfg(not(windows))]
        gate.record_write("out/./report.pdf", "aaa111", 100)?;
        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { ref rule_id, .. } if rule_id == "artifact_open_gate.not_opened"
        ));

        gate.record_open("out/report.pdf", "bbb222", 200)?;
        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { ref rule_id, .. } if rule_id == "artifact_open_gate.digest_mismatch"
        ));

        gate.record_open("out/report.pdf", "aaa111", 300)?;
        assert_eq!(gate.check_ready_for_dispatch(&target), GateCheck::Allowed);

        // Subsequent edit invalidates verification.
        gate.record_write("out/report.pdf", "ccc333", 400)?;
        assert!(matches!(
            gate.check_ready_for_dispatch(&target),
            GateCheck::Blocked { ref rule_id, .. } if rule_id == "artifact_open_gate.not_opened"
        ));

        Ok(())
    }

    #[test]
    fn real_paths_without_disk_presence_fail_closed() -> Result<()> {
        let mut gate = ArtifactOpenGate::new();
        gate.record_write("virtual/never/on/disk.md", "digest_abc", 10)?;
        gate.record_open("virtual/never/on/disk.md", "digest_abc", 20)?;

        // A real path whose bytes are absent must NEVER dispatch, even though the
        // in-memory FSM says Verified.
        match gate.check_ready_for_dispatch_in(
            &["virtual/never/on/disk.md".to_string()],
            Some(Path::new("/definitely/not/a/real/cwd")),
        ) {
            GateCheck::Blocked { rule_id, .. } => {
                assert_eq!(rule_id, "artifact_open_gate.disk_presence_missing");
            }
            other => {
                return Err(HarnessError::InvalidInput(format!(
                    "expected fail-closed disk presence block, got {other:?}"
                )));
            }
        }

        // Only an explicitly operator-registered virtual artifact may skip disk.
        gate.register_virtual_artifact("virtual/never/on/disk.md")?;
        assert_eq!(
            gate.check_ready_for_dispatch_in(
                &["virtual/never/on/disk.md".to_string()],
                Some(Path::new("/definitely/not/a/real/cwd"))
            ),
            GateCheck::Allowed
        );
        Ok(())
    }

    #[test]
    fn verified_artifact_deleted_after_verify_blocks_dispatch() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-artifact-gone-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| HarnessError::io("create test dir", e))?;
        let file = dir.join("gone.md");
        let content = b"# present at verification\n";
        fs::write(&file, content).map_err(|e| HarnessError::io("write artifact", e))?;

        let key = "gone.md";
        let mut gate = ArtifactOpenGate::new();
        gate.record_write(key, sha256_hex(content), 10)?;
        gate.record_open(key, sha256_hex(content), 20)?;
        assert_eq!(
            gate.check_ready_for_dispatch_in(&[key.to_string()], Some(&dir)),
            GateCheck::Allowed
        );

        fs::remove_file(&file).map_err(|e| HarnessError::io("delete artifact", e))?;
        match gate.check_ready_for_dispatch_in(&[key.to_string()], Some(&dir)) {
            GateCheck::Blocked { rule_id, .. } => {
                assert_eq!(rule_id, "artifact_open_gate.disk_presence_missing");
            }
            other => {
                return Err(HarnessError::InvalidInput(format!(
                    "expected missing-after-verify block, got {other:?}"
                )));
            }
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn directory_in_place_of_artifact_fails_closed() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-artifact-dir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("target")).map_err(|e| HarnessError::io("create dir", e))?;

        let mut gate = ArtifactOpenGate::new();
        gate.record_write("target", "dir_digest", 10)?;
        gate.record_open("target", "dir_digest", 20)?;
        match gate.check_ready_for_dispatch_in(&["target".to_string()], Some(&dir)) {
            GateCheck::Blocked { rule_id, .. } => {
                assert_eq!(rule_id, "artifact_open_gate.disk_presence_missing");
            }
            other => {
                return Err(HarnessError::InvalidInput(format!(
                    "expected directory block, got {other:?}"
                )));
            }
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn real_disk_bytes_must_match_verified_digest() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-artifact-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).map_err(|e| HarnessError::io("create test dir", e))?;
        let file = dir.join("brief.md");
        let original = b"# Verified content\n";
        fs::write(&file, original).map_err(|e| HarnessError::io("write artifact", e))?;

        let key = "brief.md";
        let mut gate = ArtifactOpenGate::new();
        gate.record_write(key, sha256_hex(original), 10)?;
        gate.record_open(key, sha256_hex(original), 20)?;

        // Matching disk bytes: allowed.
        assert_eq!(
            gate.check_ready_for_dispatch_in(&[key.to_string()], Some(&dir)),
            GateCheck::Allowed
        );

        // Out-of-band edit after verification: blocked.
        fs::write(&file, b"# Tampered content\n")
            .map_err(|e| HarnessError::io("edit artifact", e))?;
        match gate.check_ready_for_dispatch_in(&[key.to_string()], Some(&dir)) {
            GateCheck::Blocked { rule_id, .. } => {
                assert_eq!(rule_id, "artifact_open_gate.disk_digest_mismatch");
            }
            other => {
                return Err(HarnessError::InvalidInput(format!(
                    "expected disk mismatch block, got {other:?}"
                )));
            }
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn normalizes_relative_paths_against_cwd() {
        #[cfg(windows)]
        {
            assert_eq!(
                normalize_tool_path("out\\brief.md", Some("C:\\work\\proj")),
                "C:/work/proj/out/brief.md"
            );
            assert_eq!(
                normalize_tool_path("C:\\work\\proj\\out\\brief.md", Some("/ignored")),
                "C:/work/proj/out/brief.md"
            );
        }
        #[cfg(not(windows))]
        {
            assert_ne!(normalize_key("a\\b"), normalize_key("a/b"));
        }
        assert_eq!(normalize_tool_path("./x.md", None), "x.md");

        #[cfg(windows)]
        {
            let base = std::env::temp_dir().join(format!("ah-sym-art-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            let sub = base.join("real_parent").join("nested");
            assert!(fs::create_dir_all(&sub).is_ok());
            let real_target = base.join("real_parent").join("secret.txt");
            assert!(fs::write(&real_target, b"real").is_ok());
            let link = base.join("link");
            // Use non-privileged directory junction on Windows; assert creation succeeds rather than silently skipping (§5).
            let mk_res = std::process::Command::new("cmd.exe")
                .args([
                    "/c",
                    "mklink",
                    "/J",
                    &link.to_string_lossy(),
                    &sub.to_string_lossy(),
                ])
                .output();
            assert!(
                mk_res.is_ok(),
                "cmd mklink /J spawn failed: {:?}",
                mk_res.err()
            );
            if let Ok(mk) = mk_res {
                assert!(
                    mk.status.success(),
                    "mklink /J must succeed on Windows temp dir: {}",
                    String::from_utf8_lossy(&mk.stderr)
                );
            }
            assert!(fs::symlink_metadata(&link).is_ok());
            let norm = normalize_tool_path("link/../secret.txt", base.to_str());
            assert!(
                norm.ends_with("/real_parent/secret.txt"),
                "reparse .. must resolve via OS filesystem: {norm}"
            );
            let _ = fs::remove_dir_all(&base);
        }

        // R4-08: POSIX separator/whitespace preservation must keep `report.txt ` distinct from `report.txt`.
        assert_eq!(
            normalize_os_separators_for("report.txt ", false),
            "report.txt "
        );
        assert_eq!(
            clean_slashes_path_for("dir/report.txt ", false),
            "dir/report.txt "
        );
        assert_ne!(
            clean_slashes_path_for("dir/report.txt ", false),
            clean_slashes_path_for("dir/report.txt", false)
        );
        assert_eq!(
            normalize_tool_path_for(" ", Some("/tmp/ws"), false),
            "/tmp/ws/ "
        );
        #[cfg(not(windows))]
        assert_ne!(
            artifact_store_key(&normalize_tool_path(" ", None)),
            artifact_store_key(&normalize_tool_path("", None))
        );
        #[cfg(not(windows))]
        assert_ne!(
            artifact_store_key(&normalize_tool_path("report.txt ", None)),
            artifact_store_key(&normalize_tool_path("report.txt", None))
        );
    }
}
