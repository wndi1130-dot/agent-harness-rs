//! Atomic temp-file-to-rename state persistence and idempotent crash recovery.
//!
//! State transitions always write to a unique temporary file in the same
//! directory, `sync_all()` the file descriptor, and atomically rename into place.
//! Cleanup persists the terminal state *before* performing external side effects
//! so repeated invocations converge to identical state.

use std::fs::{self, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, Result};
use crate::hash::sha256_hex;
use crate::supervisor::admission::RunningReservation;
use crate::supervisor::identity::ProcessIdentity;

static TMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);
const LOCK_ATTEMPTS: u32 = 200;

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

/// Exclusive cross-process OS lock guard backed by a permanent `.os.lock` file.
pub struct StateLockGuard {
    file: fs::File,
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

fn acquire_os_lock(path: &Path, label: &str) -> Result<StateLockGuard> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
        .map_err(|err| HarnessError::io(format!("open {label} lock {:?}", path), err))?;
    let mut delay_ms = 1u64;
    for _ in 0..LOCK_ATTEMPTS {
        match file.try_lock() {
            Ok(()) => return Ok(StateLockGuard { file }),
            Err(TryLockError::WouldBlock) => {
                thread::sleep(Duration::from_millis(delay_ms));
                delay_ms = (delay_ms * 2).min(50);
            }
            Err(TryLockError::Error(err)) => {
                return Err(HarnessError::io(
                    format!("acquire {label} lock {:?}", path),
                    err,
                ));
            }
        }
    }
    Err(HarnessError::InvalidInput(format!(
        "timed out acquiring {label} lock {:?}",
        path
    )))
}

/// Explicit finite state machine for a supervised worker job.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    /// Admitted to wait queue because free RAM headroom is temporarily insufficient.
    Queued,
    /// Active OS process spawned with verified [`ProcessIdentity`].
    Running,
    /// Process exited cleanly with exit code `0`.
    Succeeded,
    /// Process exited with non-zero exit code or failed to spawn.
    Failed,
    /// Process exceeded wall-clock or idle-output deadline and was reaped.
    TimedOut,
    /// Explicitly cancelled by the caller and reaped.
    Cancelled,
    /// PID belonged to an unrelated process on inspection; reconciled without killing.
    StalePidReconciled,
}

impl JobState {
    /// Returns `true` when the state is terminal (no further runtime transitions expected).
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::Failed
                | Self::TimedOut
                | Self::Cancelled
                | Self::StalePidReconciled
        )
    }
}

/// Persistent JSON state record stored on disk for each supervised job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRecord {
    /// Unique job identifier (sanitized to filename-safe characters when persisted).
    pub job_id: String,
    /// Current job lifecycle state.
    pub state: JobState,
    /// Captured process identity once spawned.
    pub identity: Option<ProcessIdentity>,
    /// Memory reservation in MiB.
    pub requested_mem_mb: u64,
    /// Creation timestamp (ms since Unix epoch).
    pub created_at_ms: u64,
    /// Last state update timestamp (ms since Unix epoch).
    pub updated_at_ms: u64,
    /// Observed process exit code, if exited normally.
    pub exit_code: Option<i32>,
    /// Human-readable reason for failure, timeout, cancellation, or reconciliation.
    pub termination_reason: Option<String>,
    /// Whether post-terminal scratch/temp artifact cleanup has completed.
    pub cleanup_completed: bool,
    /// Monotonic optimistic concurrency generation (`0` on creation, incremented on CAS writes).
    #[serde(default)]
    pub generation: u64,
    /// Integrity digest covering core record fields.
    pub record_sha256: String,
}

impl JobRecord {
    /// Constructs a new [`JobRecord`] and seals its integrity digest.
    pub fn new(
        job_id: impl Into<String>,
        state: JobState,
        requested_mem_mb: u64,
        now_ms: u64,
    ) -> Self {
        let mut record = Self {
            job_id: job_id.into(),
            state,
            identity: None,
            requested_mem_mb,
            created_at_ms: now_ms,
            updated_at_ms: now_ms,
            exit_code: None,
            termination_reason: None,
            cleanup_completed: false,
            generation: 0,
            record_sha256: String::new(),
        };
        record.refresh_digest();
        record
    }

    /// Recomputes [`Self::record_sha256`] after mutating record fields (`P1-04`).
    pub fn refresh_digest(&mut self) {
        let id_str = self
            .identity
            .as_ref()
            .map(|id| {
                format!(
                    "{}:{}:{}:{}:{:?}:{:?}",
                    id.job_id,
                    id.pid,
                    id.started_at_ms,
                    id.command_fingerprint,
                    id.created_at_os_ms,
                    id.creation_token
                )
            })
            .unwrap_or_else(|| "none".to_string());
        let canonical = format!(
            "{}|{:?}|{}|{}|{}|{}|{}|{:?}|{:?}|{}",
            self.job_id,
            self.state,
            id_str,
            self.requested_mem_mb,
            self.created_at_ms,
            self.updated_at_ms,
            self.generation,
            self.exit_code,
            self.termination_reason,
            self.cleanup_completed
        );
        self.record_sha256 = sha256_hex(canonical.as_bytes());
    }

    /// Verifies that the stored [`Self::record_sha256`] matches the record fields.
    pub fn verify_digest(&self) -> bool {
        let mut copy = self.clone();
        copy.refresh_digest();
        copy.record_sha256 == self.record_sha256
    }
}

/// Outcome returned by [`StateStore::idempotent_cleanup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum CleanupOutcome {
    /// Terminal state persisted first, then scratch artifacts cleaned.
    Cleaned {
        /// Number of scratch files removed during cleanup.
        removed_files: usize,
    },
    /// Cleanup was already completed on a previous call (strictly idempotent no-op).
    AlreadyClean,
}

/// Directory-backed atomic state store for [`JobRecord`] snapshots.
#[derive(Debug, Clone)]
pub struct StateStore {
    root_dir: PathBuf,
}

impl StateStore {
    /// Opens or creates a [`StateStore`] rooted at `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)
            .map_err(|err| HarnessError::io(format!("create state dir {:?}", root_dir), err))?;
        Ok(Self { root_dir })
    }

    /// Returns the store's root directory path.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Returns the canonical JSON path for `job_id`.
    pub fn record_path(&self, job_id: &str) -> Result<PathBuf> {
        let key = job_state_key(job_id)?;
        Ok(self.root_dir.join(format!("{key}.json")))
    }

    fn job_lock_path(&self, job_id: &str) -> Result<PathBuf> {
        let key = job_state_key(job_id)?;
        Ok(self.root_dir.join(format!("{key}.os.lock")))
    }

    /// Acquires the exclusive store-wide admission lock serializing RAM reservation reads + spawns (`P1-07`).
    pub fn acquire_admission_lock(&self) -> Result<StateLockGuard> {
        acquire_os_lock(&self.root_dir.join("_admission.os.lock"), "admission")
    }

    /// Scans persisted job records and returns active `Running` memory reservations (`P1-07`).
    pub fn active_reservations(&self) -> Result<Vec<RunningReservation>> {
        let entries = fs::read_dir(&self.root_dir)
            .map_err(|err| HarnessError::io(format!("scan state dir {:?}", self.root_dir), err))?;
        let mut active = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|err| HarnessError::io("read state dir entry", err))?;
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let bytes = match fs::read(&path) {
                Ok(b) => b,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(HarnessError::io(format!("read job record {:?}", path), err));
                }
            };
            let record: JobRecord = serde_json::from_slice(&bytes)
                .map_err(|err| HarnessError::json(format!("parse job record {:?}", path), err))?;
            if !record.verify_digest() {
                return Err(HarnessError::InvalidInput(format!(
                    "corrupted job state digest in {:?}",
                    path
                )));
            }
            if record.state == JobState::Running
                || (!record.cleanup_completed && record.identity.is_some())
            {
                active.push(RunningReservation {
                    job_id: record.job_id,
                    reserved_mb: record.requested_mem_mb,
                    current_rss_mb: 0,
                });
            }
        }
        Ok(active)
    }

    fn write_locked_file(&self, target: &Path, sealed: &JobRecord) -> Result<PathBuf> {
        let key = job_state_key(&sealed.job_id)?;
        let seq = TMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = self.root_dir.join(format!(".{key}.{pid}.{seq}.tmp"));

        let payload = serde_json::to_vec_pretty(sealed)
            .map_err(|err| HarnessError::json("serialize job record", err))?;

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
        for attempt in 0..8u32 {
            match fs::rename(&tmp_path, target) {
                Ok(()) => {
                    tmp_guard.disarm();
                    return Ok(target.to_path_buf());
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

    fn read_existing_locked(&self, job_id: &str, path: &Path) -> Result<Option<JobRecord>> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(HarnessError::io(format!("read state {:?}", path), err)),
        };
        let record: JobRecord = serde_json::from_slice(&bytes)
            .map_err(|err| HarnessError::json(format!("parse state {:?}", path), err))?;
        if !record.verify_digest() {
            return Err(HarnessError::InvalidInput(format!(
                "corrupted job state digest for `{job_id}`"
            )));
        }
        if record.job_id != job_id {
            return Err(HarnessError::InvalidInput(format!(
                "state file {:?} belongs to `{}`, not `{job_id}`",
                path, record.job_id
            )));
        }
        if let Some(ref id) = record.identity {
            if id.job_id != job_id {
                return Err(HarnessError::InvalidInput(format!(
                    "identity job_id `{}` mismatches record job_id `{job_id}`",
                    id.job_id
                )));
            }
        }
        Ok(Some(record))
    }

    /// Persists `record` atomically under a per-job OS lock, refusing stale
    /// or conflicting same-generation writes (`record.generation <= existing.generation`)
    /// and mismatched `identity.job_id` bindings (`F-02`, `F-11`).
    pub fn save_atomic(&self, record: &JobRecord) -> Result<PathBuf> {
        let lock_path = self.job_lock_path(&record.job_id)?;
        let _lock = acquire_os_lock(&lock_path, "job state")?;
        if let Some(ref id) = record.identity {
            if id.job_id != record.job_id {
                return Err(HarnessError::InvalidInput(format!(
                    "identity job_id `{}` mismatches record job_id `{}`",
                    id.job_id, record.job_id
                )));
            }
        }
        let target = self.record_path(&record.job_id)?;
        if let Some(existing) = self.read_existing_locked(&record.job_id, &target)? {
            if existing.generation >= record.generation {
                return Err(HarnessError::InvalidInput(format!(
                    "stale or conflicting generation write for `{}`: attempted gen {} <= persisted gen {}",
                    record.job_id, record.generation, existing.generation
                )));
            }
        }
        let mut sealed = record.clone();
        sealed.refresh_digest();
        self.write_locked_file(&target, &sealed)
    }

    /// Atomically updates `record` under per-job OS lock only if on-disk
    /// generation still equals `expected_generation` and `identity.job_id` matches (`P1-05`, `F-11`).
    pub fn save_cas(&self, expected_generation: u64, record: &mut JobRecord) -> Result<PathBuf> {
        let lock_path = self.job_lock_path(&record.job_id)?;
        let _lock = acquire_os_lock(&lock_path, "job state")?;
        if let Some(ref id) = record.identity {
            if id.job_id != record.job_id {
                return Err(HarnessError::InvalidInput(format!(
                    "identity job_id `{}` mismatches record job_id `{}`",
                    id.job_id, record.job_id
                )));
            }
        }
        let target = self.record_path(&record.job_id)?;
        let existing_gen = self
            .read_existing_locked(&record.job_id, &target)?
            .map(|r| r.generation)
            .unwrap_or(0);
        if existing_gen != expected_generation {
            return Err(HarnessError::InvalidInput(format!(
                "CAS generation conflict for `{}`: expected gen {expected_generation}, found gen {existing_gen}",
                record.job_id
            )));
        }
        record.generation = existing_gen.checked_add(1).ok_or_else(|| {
            HarnessError::InvalidInput("job generation overflow (u64::MAX reached)".to_string())
        })?;
        record.refresh_digest();
        self.write_locked_file(&target, record)
    }

    /// Executes an exclusive load -> mutate -> save transition under the per-job OS lock (`P1-05`, `F-11`).
    pub fn update_locked<F>(&self, job_id: &str, now_ms: u64, mutate: F) -> Result<JobRecord>
    where
        F: FnOnce(&mut JobRecord),
    {
        let lock_path = self.job_lock_path(job_id)?;
        let _lock = acquire_os_lock(&lock_path, "job state")?;
        let target = self.record_path(job_id)?;
        let mut record = self
            .read_existing_locked(job_id, &target)?
            .unwrap_or_else(|| JobRecord::new(job_id, JobState::Queued, 0, now_ms));
        let orig_id = record.job_id.clone();
        let orig_gen = record.generation;
        mutate(&mut record);
        if record.job_id != orig_id {
            return Err(HarnessError::InvalidInput(format!(
                "update_locked callback cannot mutate job_id (`{orig_id}` -> `{}`)",
                record.job_id
            )));
        }
        if record.generation != orig_gen {
            return Err(HarnessError::InvalidInput(format!(
                "update_locked callback cannot mutate generation ({orig_gen} -> {})",
                record.generation
            )));
        }
        if let Some(ref id) = record.identity {
            if id.job_id != orig_id {
                return Err(HarnessError::InvalidInput(format!(
                    "update_locked callback identity job_id `{}` mismatches `{orig_id}`",
                    id.job_id
                )));
            }
        }
        record.generation = orig_gen.checked_add(1).ok_or_else(|| {
            HarnessError::InvalidInput("job generation overflow (u64::MAX reached)".to_string())
        })?;
        record.refresh_digest();
        self.write_locked_file(&target, &record)?;
        Ok(record)
    }

    /// Loads `job_id` from disk and verifies its integrity digest and `job_id` bindings (`P1-04`, `P1-15`).
    pub fn load(&self, job_id: &str) -> Result<Option<JobRecord>> {
        let path = self.record_path(job_id)?;
        self.read_existing_locked(job_id, &path)
    }

    /// Performs idempotent terminal cleanup under the per-job OS lock (`P1-05`):
    /// persists terminal state FIRST, removes scratch files, then seals `cleanup_completed = true`.
    pub fn idempotent_cleanup(
        &self,
        job_id: &str,
        terminal_state: JobState,
        reason: impl Into<String>,
        now_ms: u64,
        scratch_files: &[PathBuf],
    ) -> Result<CleanupOutcome> {
        if !terminal_state.is_terminal() {
            return Err(HarnessError::InvalidInput(format!(
                "idempotent_cleanup requires a terminal state, got {terminal_state:?}"
            )));
        }

        let lock_path = self.job_lock_path(job_id)?;
        let _lock = acquire_os_lock(&lock_path, "job cleanup")?;
        let target = self.record_path(job_id)?;

        let mut record = match self.read_existing_locked(job_id, &target)? {
            Some(existing) => {
                if existing.state.is_terminal() && existing.cleanup_completed {
                    return Ok(CleanupOutcome::AlreadyClean);
                }
                existing
            }
            None => JobRecord::new(job_id, terminal_state, 0, now_ms),
        };

        // Step 1: persist terminal state BEFORE any filesystem side effects (`R4-06`: strict monotonic gen).
        let gen_step1 = record.generation.checked_add(1).ok_or_else(|| {
            HarnessError::InvalidInput("job generation overflow (u64::MAX reached)".to_string())
        })?;
        let gen_step2 = gen_step1.checked_add(1).ok_or_else(|| {
            HarnessError::InvalidInput("job generation overflow (u64::MAX reached)".to_string())
        })?;

        record.state = terminal_state;
        record.updated_at_ms = now_ms;
        record.termination_reason = Some(reason.into());
        record.cleanup_completed = false;
        record.generation = gen_step1;
        record.refresh_digest();
        self.write_locked_file(&target, &record)?;

        // Step 2: remove owned scratch files (ignoring NotFound for idempotency).
        let mut removed_files = 0usize;
        for scratch in scratch_files {
            match fs::remove_file(scratch) {
                Ok(()) => removed_files += 1,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(HarnessError::io(
                        format!("remove scratch {:?}", scratch),
                        err,
                    ));
                }
            }
        }

        // Step 3: seal cleanup_completed = true atomically.
        record.cleanup_completed = true;
        record.updated_at_ms = now_ms;
        record.generation = gen_step2;
        record.refresh_digest();
        self.write_locked_file(&target, &record)?;

        Ok(CleanupOutcome::Cleaned { removed_files })
    }
}

fn job_state_key(job_id: &str) -> Result<String> {
    if job_id.is_empty() || job_id != job_id.trim() {
        return Err(HarnessError::InvalidInput(
            "job_id must be non-empty without leading or trailing whitespace".to_string(),
        ));
    }
    let trimmed = job_id;
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(HarnessError::InvalidInput(format!(
            "job_id `{trimmed}` contains disallowed path traversal characters"
        )));
    }
    let digest = sha256_hex(trimmed.as_bytes());
    let mut slug = String::with_capacity(24);
    for ch in trimmed.chars().take(24) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = if slug.is_empty() { "job" } else { slug };
    Ok(format!("{}-{}", &digest[..32], slug))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_save_load_and_idempotent_cleanup() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-state-unit-{}", std::process::id()));
        let store = StateStore::new(&dir)?;

        let mut rec = JobRecord::new("job-alpha", JobState::Running, 512, 1_000);
        store.save_atomic(&rec)?;

        // Same-generation write on an already persisted record must be rejected (F-02).
        let mut stale_same_gen = rec.clone();
        stale_same_gen.state = JobState::TimedOut;
        assert!(store.save_atomic(&stale_same_gen).is_err());

        rec.state = JobState::TimedOut;
        rec.updated_at_ms = 2_000;
        rec.generation = 1;
        store.save_atomic(&rec)?;

        let loaded = store.load("job-alpha")?;
        assert!(loaded.is_some());
        if let Some(loaded) = loaded {
            assert_eq!(loaded.state, JobState::TimedOut);
            assert!(loaded.verify_digest());
        }

        let scratch = dir.join("scratch.tmp");
        fs::write(&scratch, b"temporary").map_err(|e| HarnessError::io("write test scratch", e))?;

        let first = store.idempotent_cleanup(
            "job-alpha",
            JobState::TimedOut,
            "wall timeout",
            3_000,
            std::slice::from_ref(&scratch),
        )?;
        assert_eq!(first, CleanupOutcome::Cleaned { removed_files: 1 });
        assert!(!scratch.exists());

        let second = store.idempotent_cleanup(
            "job-alpha",
            JobState::TimedOut,
            "wall timeout",
            4_000,
            std::slice::from_ref(&scratch),
        )?;
        assert_eq!(second, CleanupOutcome::AlreadyClean);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn digest_covers_all_identity_and_generation_fields_and_blocks_stale_cas() -> Result<()> {
        let dir = std::env::temp_dir().join(format!("ah-state-digest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = StateStore::new(&dir)?;

        let mut rec = JobRecord::new("job-cas", JobState::Running, 512, 1_000);
        rec.identity = Some(ProcessIdentity {
            pid: 42,
            started_at_ms: 1_000,
            command_fingerprint: "fp".to_string(),
            job_id: "job-cas".to_string(),
            created_at_os_ms: Some(900),
            creation_token: Some("tok-1".to_string()),
        });
        store.save_cas(0, &mut rec)?;
        assert_eq!(rec.generation, 1);

        // Tampering any covered field must fail verify_digest().
        let mut bad_created = rec.clone();
        bad_created.created_at_ms += 1;
        assert!(!bad_created.verify_digest());

        let mut bad_gen = rec.clone();
        bad_gen.generation = 99;
        assert!(!bad_gen.verify_digest());

        let mut bad_id = rec.clone();
        if let Some(ref mut id) = bad_id.identity {
            id.creation_token = Some("tok-2".to_string());
        }
        assert!(!bad_id.verify_digest());

        // Stale writer still holding generation 0 must be rejected.
        let stale = JobRecord::new("job-cas", JobState::Failed, 512, 2_000);
        assert!(store.save_atomic(&stale).is_err());

        let mut next = rec.clone();
        next.state = JobState::Succeeded;
        store.save_cas(1, &mut next)?;
        assert_eq!(next.generation, 2);

        // R4-06 / §5: generation overflow (`u64::MAX`) must fail closed across CAS, update_locked, and cleanup.
        let mut maxed = JobRecord::new("job-max-gen", JobState::Running, 256, 1_000);
        maxed.generation = u64::MAX;
        maxed.refresh_digest();
        store.save_atomic(&maxed)?;
        let mut try_cas = maxed.clone();
        try_cas.state = JobState::Succeeded;
        assert!(store.save_cas(u64::MAX, &mut try_cas).is_err());
        assert!(store
            .update_locked("job-max-gen", 2_000, |r| {
                r.requested_mem_mb = 999;
            })
            .is_err());
        assert!(store
            .idempotent_cleanup("job-max-gen", JobState::Failed, "overflow test", 3_000, &[])
            .is_err());
        let persisted_opt = store.load("job-max-gen")?;
        assert!(persisted_opt.is_some(), "record preserved");
        if let Some(persisted_after) = persisted_opt {
            assert_eq!(persisted_after.generation, u64::MAX);
            assert_eq!(persisted_after.requested_mem_mb, 256);
            assert_eq!(persisted_after.state, JobState::Running);
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
