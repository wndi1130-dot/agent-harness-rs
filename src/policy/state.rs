//! Cross-process per-session policy state persistence for hook CLI invocations.
//!
//! Each `session_id` maps to a filename-safe key derived from a SHA-256 digest
//! plus a readable slug, so unrelated sessions can never share state and hostile
//! identifiers cannot escape the state directory. Mutations are performed under a
//! permanent per-session OS lock file (`<key>.os.lock`) using
//! [`std::fs::File::try_lock`], loaded before evaluation, and persisted via
//! temp-file -> `sync_all` -> atomic rename.
//!
//! Because `<key>.os.lock` is never unlinked during normal unlock or recovery,
//! concurrent contenders never race across unlinked-and-recreated lock inodes or
//! directories. `<key>.lock.owner.json` is written strictly as diagnostics while
//! holding the OS lock.

use std::fs::{self, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, Result};
use crate::hash::sha256_hex;
use crate::policy::{PolicyConfig, PolicyEngine, PolicyState};

const LOCK_ATTEMPTS: u32 = 200;
static TMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Directory-backed store for [`PolicyState`] keyed by validated session IDs.
#[derive(Debug, Clone)]
pub struct SessionStateStore {
    root_dir: PathBuf,
}

impl SessionStateStore {
    /// Opens or creates a store rooted at `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)
            .map_err(|err| HarnessError::io(format!("create state dir {:?}", root_dir), err))?;
        Ok(Self { root_dir })
    }

    /// Resolves the store root, honouring `AGENT_HARNESS_STATE_DIR` when set and
    /// otherwise defaulting to `<temp>/agent-harness-policy`.
    pub fn resolve_root(explicit: Option<&Path>) -> PathBuf {
        if let Some(dir) = explicit {
            return dir.to_path_buf();
        }
        if let Ok(env_dir) = std::env::var("AGENT_HARNESS_STATE_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                return PathBuf::from(trimmed);
            }
        }
        std::env::temp_dir().join("agent-harness-policy")
    }

    /// Returns the store's root directory.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the canonical state file path for `session_id`.
    pub fn state_path(&self, session_id: &str) -> Result<PathBuf> {
        Ok(self
            .root_dir
            .join(format!("{}.json", session_state_key(session_id)?)))
    }

    fn lock_file_path(&self, session_id: &str) -> Result<PathBuf> {
        Ok(self
            .root_dir
            .join(format!("{}.os.lock", session_state_key(session_id)?)))
    }

    fn lock_owner_path(&self, session_id: &str) -> Result<PathBuf> {
        Ok(self.root_dir.join(format!(
            "{}.lock.owner.json",
            session_state_key(session_id)?
        )))
    }

    /// Loads persisted state for `session_id`, or `None` when no prior state exists.
    ///
    /// Corrupted state or non-`NotFound` I/O errors fail closed with `Err`.
    pub fn load(&self, session_id: &str) -> Result<Option<PolicyState>> {
        let path = self.state_path(session_id)?;
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(HarnessError::io(
                    format!("read policy state {:?}", path),
                    err,
                ));
            }
        };
        let state: PolicyState = serde_json::from_slice(&bytes).map_err(|err| {
            HarnessError::json(
                format!("parse policy state {:?} for session `{session_id}`", path),
                err,
            )
        })?;
        Ok(Some(state))
    }

    /// Persists `state` for `session_id` atomically under [`SessionLock`] (`P1-01`).
    pub fn save(&self, session_id: &str, state: &PolicyState) -> Result<PathBuf> {
        let _guard = SessionLock::acquire(self, session_id)?;
        self.save_unlocked(session_id, state)
    }

    fn save_unlocked(&self, session_id: &str, state: &PolicyState) -> Result<PathBuf> {
        let target = self.state_path(session_id)?;
        let key = session_state_key(session_id)?;
        let seq = TMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = self.root_dir.join(format!(".{key}.{pid}.{seq}.tmp"));

        let payload = serde_json::to_vec_pretty(state)
            .map_err(|err| HarnessError::json("serialize policy state", err))?;

        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|err| HarnessError::io(format!("create temp {:?}", tmp_path), err))?;
        let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
        file.write_all(&payload)
            .map_err(|err| HarnessError::io(format!("write temp {:?}", tmp_path), err))?;
        file.sync_all()
            .map_err(|err| HarnessError::io(format!("sync temp {:?}", tmp_path), err))?;
        drop(file);

        let mut last_err = None;
        for attempt in 0..16u32 {
            match fs::rename(&tmp_path, &target) {
                Ok(()) => {
                    tmp_guard.disarm();
                    return Ok(target);
                }
                Err(err) => {
                    last_err = Some(err);
                    thread::sleep(Duration::from_millis(u64::from(attempt + 1) * 5));
                }
            }
        }

        drop(tmp_guard);
        match last_err {
            Some(err) => Err(HarnessError::io(
                format!("atomic rename {:?} -> {:?}", tmp_path, target),
                err,
            )),
            None => Err(HarnessError::InvalidInput(
                "atomic rename failed without OS error".to_string(),
            )),
        }
    }

    /// Acquires the per-session lock, load-mutates-saves `state`, and releases it.
    ///
    /// The closure receives the freshly loaded (or default) [`PolicyEngine`]; the
    /// returned engine's state is persisted before the lock is released.
    pub fn with_locked_state<F, T>(
        &self,
        session_id: &str,
        config: PolicyConfig,
        now_ms: u64,
        mutate: F,
    ) -> Result<(T, PolicyEngine)>
    where
        F: FnOnce(&mut PolicyEngine) -> T,
    {
        let _guard = SessionLock::acquire(self, session_id)?;
        let mut engine = match self.load(session_id)? {
            Some(state) => PolicyEngine::with_state(config, state),
            None => PolicyEngine::new(config),
        };
        let _ = now_ms;
        let result = mutate(&mut engine);
        self.save_unlocked(session_id, &engine.export_state())?;
        Ok((result, engine))
    }
}

/// Diagnostic owner metadata written while holding `<key>.os.lock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LockOwner {
    /// Unique per-acquisition nonce (diagnostics only; OS file lock controls mutex).
    nonce: String,
    /// Process identifier of the holder (diagnostics only).
    pid: u32,
    /// Acquisition timestamp in milliseconds since the Unix epoch.
    acquired_at_ms: u64,
}

/// RAII exclusive OS lock guard over a permanent per-session `<key>.os.lock` file.
///
/// The underlying lock file is never unlinked on release or contention recovery,
/// eliminating unlink/recreate TOCTOU races across processes.
struct SessionLock {
    owner_path: PathBuf,
    lock_file: fs::File,
    nonce: String,
}

impl SessionLock {
    fn acquire(store: &SessionStateStore, session_id: &str) -> Result<Self> {
        let lock_path = store.lock_file_path(session_id)?;
        let owner_path = store.lock_owner_path(session_id)?;
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|err| HarnessError::io(format!("open policy lock {:?}", lock_path), err))?;

        let mut delay_ms = 1u64;
        for _ in 0..LOCK_ATTEMPTS {
            match lock_file.try_lock() {
                Ok(()) => {
                    let nonce = make_nonce();
                    let owner = LockOwner {
                        nonce: nonce.clone(),
                        pid: std::process::id(),
                        acquired_at_ms: now_epoch_ms(),
                    };
                    if let Ok(payload) = serde_json::to_vec(&owner) {
                        let _ = fs::write(&owner_path, payload);
                    }
                    return Ok(Self {
                        owner_path,
                        lock_file,
                        nonce,
                    });
                }
                Err(TryLockError::WouldBlock) => {
                    thread::sleep(Duration::from_millis(delay_ms));
                    delay_ms = (delay_ms * 2).min(50);
                }
                Err(TryLockError::Error(err)) => {
                    return Err(HarnessError::io(
                        format!("acquire policy lock {:?}", lock_path),
                        err,
                    ));
                }
            }
        }
        Err(HarnessError::InvalidInput(format!(
            "timed out acquiring policy state lock for session `{session_id}`"
        )))
    }
}

impl Drop for SessionLock {
    fn drop(&mut self) {
        if read_lock_owner(&self.owner_path)
            .as_ref()
            .is_some_and(|owner| owner.nonce == self.nonce)
        {
            let _ = fs::remove_file(&self.owner_path);
        }
        // Release the OS exclusive lock atomically while leaving `<key>.os.lock` permanent.
        let _ = self.lock_file.unlock();
    }
}

fn read_lock_owner(owner_path: &Path) -> Option<LockOwner> {
    let bytes = fs::read(owner_path).ok()?;
    serde_json::from_slice::<LockOwner>(&bytes).ok()
}

fn make_nonce() -> String {
    let seq = TMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{}-{}-{}", std::process::id(), nanos, seq)
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Builds a filesystem-safe, collision-resistant key for `session_id`.
///
/// The format is `<sha256-prefix>-<slug>`; the slug keeps files recognizable
/// while truncated so long or hostile identifiers remain inert.
pub fn session_state_key(session_id: &str) -> Result<String> {
    let trimmed = session_id.trim();
    if trimmed.is_empty() {
        return Err(HarnessError::InvalidInput(
            "session_id must not be empty for persisted policy state".to_string(),
        ));
    }
    let digest = sha256_hex(trimmed.as_bytes());
    let hash_prefix = &digest[..32];

    let mut slug = String::with_capacity(32);
    for ch in trimmed.chars().take(32) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "session" } else { slug };
    Ok(format!("{hash_prefix}-{slug}"))
}

/// Serializable envelope used by callers that need to snapshot a policy state
/// alongside a session identifier (kept intentionally minimal for serde reuse).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedSessionState {
    /// Session identifier that produced this snapshot.
    pub session_id: String,
    /// Captured engine state.
    pub state: PolicyState,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_filesystem_safe_and_session_specific() {
        let key_a = session_state_key("cli-session-1").unwrap_or_default();
        let key_b = session_state_key("cli-session-2").unwrap_or_default();
        assert_ne!(key_a, key_b);
        assert!(key_a.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
        assert!(!key_a.contains('/') && !key_a.contains('\\') && !key_a.contains('.'));

        let traversal = session_state_key("../../etc/passwd").unwrap_or_default();
        assert!(!traversal.contains(".."));
        assert!(!traversal.contains('/'));

        assert!(session_state_key("   ").is_err());
    }

    #[test]
    fn lock_release_preserves_permanent_os_lock_file_and_checks_diagnostic_nonce() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-policy-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = SessionStateStore::new(&dir)?;

        let lock_file_path = store.lock_file_path("sess-lock")?;
        let owner_path = store.lock_owner_path("sess-lock")?;

        let mut guard = SessionLock::acquire(&store, "sess-lock")?;
        let original_nonce = guard.nonce.clone();
        assert!(lock_file_path.is_file());
        assert_eq!(
            read_lock_owner(&owner_path).map(|o| o.nonce),
            Some(original_nonce)
        );
        // Mismatched diagnostic nonce must not delete another owner's metadata.
        guard.nonce = "stale-guard-nonce".to_string();
        drop(guard);
        assert!(lock_file_path.is_file(), "permanent .os.lock must remain");
        assert!(
            owner_path.is_file(),
            "a guard with a mismatched nonce must not remove foreign owner diagnostics"
        );

        // A matching guard releases the OS lock cleanly while keeping `<key>.os.lock` permanent.
        let guard = SessionLock::acquire(&store, "sess-lock")?;
        drop(guard);
        assert!(lock_file_path.is_file());
        assert!(!owner_path.exists());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn permanent_os_lock_blocks_concurrent_acquisition_without_unlink_race() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-policy-livelock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = SessionStateStore::new(&dir)?;
        let lock_path = store.lock_file_path("sess-live")?;

        let guard = SessionLock::acquire(&store, "sess-live")?;
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| HarnessError::io("open permanent os lock", e))?;
        assert!(matches!(probe.try_lock(), Err(TryLockError::WouldBlock)));

        drop(guard);
        probe
            .try_lock()
            .map_err(|e| HarnessError::InvalidInput(format!("expected unlocked file: {e}")))?;
        let _ = probe.unlock();

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn locked_state_mutation_persists_and_isolates_sessions() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-policy-state-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = SessionStateStore::new(&dir)?;

        let config = PolicyConfig::default();
        let (_, engine) = store.with_locked_state("sess-a", config.clone(), 1, |engine| {
            let _ = engine
                .artifact_gate_mut()
                .record_write("out/a.md", "digest-a", 10);
            engine
                .artifact_gate_mut()
                .record_open("out/a.md", "digest-a", 20)
                .ok();
        })?;
        assert!(matches!(
            engine.artifact_gate().state_of("out/a.md"),
            crate::policy::artifact::ArtifactState::Verified { .. }
        ));

        // Second independent call sees persisted state.
        let (observed, _) = store.with_locked_state("sess-a", config.clone(), 2, |engine| {
            engine.artifact_gate().state_of("out/a.md")
        })?;
        assert!(matches!(
            observed,
            crate::policy::artifact::ArtifactState::Verified { .. }
        ));

        // A different session does not inherit state.
        let (other, _) = store.with_locked_state("sess-b", config, 3, |engine| {
            engine.artifact_gate().state_of("out/a.md")
        })?;
        assert!(matches!(
            other,
            crate::policy::artifact::ArtifactState::Empty
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
