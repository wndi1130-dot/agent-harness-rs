//! Atomic temp-file-to-rename state persistence and idempotent crash recovery.
//!
//! State transitions always write to a unique temporary file in the same
//! directory, `sync_all()` the file descriptor, and atomically rename into place.
//! Cleanup persists the terminal state *before* performing external side effects
//! so repeated invocations converge to identical state.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::{HarnessError, Result};
use crate::hash::sha256_hex;
use crate::supervisor::identity::ProcessIdentity;

static TMP_SEQUENCE: AtomicU64 = AtomicU64::new(1);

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
            record_sha256: String::new(),
        };
        record.refresh_digest();
        record
    }

    /// Recomputes [`Self::record_sha256`] after mutating record fields.
    pub fn refresh_digest(&mut self) {
        let pid_str = self
            .identity
            .as_ref()
            .map(|id| format!("{}:{}:{}", id.pid, id.started_at_ms, id.command_fingerprint))
            .unwrap_or_else(|| "none".to_string());
        let canonical = format!(
            "{}|{:?}|{}|{}|{}|{:?}|{:?}|{}",
            self.job_id,
            self.state,
            pid_str,
            self.requested_mem_mb,
            self.updated_at_ms,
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
        let safe = sanitize_job_id(job_id)?;
        Ok(self.root_dir.join(format!("{safe}.json")))
    }

    /// Persists `record` atomically using temp-file -> `sync_all()` -> `rename()`.
    pub fn save_atomic(&self, record: &JobRecord) -> Result<PathBuf> {
        let mut sealed = record.clone();
        sealed.refresh_digest();

        let target = self.record_path(&sealed.job_id)?;
        let safe = sanitize_job_id(&sealed.job_id)?;
        let seq = TMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = self.root_dir.join(format!(".{safe}.{pid}.{seq}.tmp"));

        let payload = serde_json::to_vec_pretty(&sealed)
            .map_err(|err| HarnessError::json("serialize job record", err))?;

        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|err| HarnessError::io(format!("create temp {:?}", tmp_path), err))?;
            file.write_all(&payload)
                .map_err(|err| HarnessError::io(format!("write temp {:?}", tmp_path), err))?;
            file.sync_all()
                .map_err(|err| HarnessError::io(format!("sync temp {:?}", tmp_path), err))?;
        }

        // Bounded retry handles brief Windows NTFS sharing contention under concurrent writers.
        let mut last_err = None;
        for attempt in 0..8u32 {
            match fs::rename(&tmp_path, &target) {
                Ok(()) => return Ok(target),
                Err(err) => {
                    last_err = Some(err);
                    thread::sleep(Duration::from_millis(u64::from(attempt + 1) * 5));
                }
            }
        }

        let _ = fs::remove_file(&tmp_path);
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

    /// Loads `job_id` from disk and verifies its integrity digest.
    pub fn load(&self, job_id: &str) -> Result<Option<JobRecord>> {
        let path = self.record_path(job_id)?;
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path)
            .map_err(|err| HarnessError::io(format!("read state {:?}", path), err))?;
        let record: JobRecord = serde_json::from_slice(&bytes)
            .map_err(|err| HarnessError::json(format!("parse state {:?}", path), err))?;
        if !record.verify_digest() {
            return Err(HarnessError::InvalidInput(format!(
                "corrupted job state digest for `{job_id}`"
            )));
        }
        Ok(Some(record))
    }

    /// Performs idempotent terminal cleanup: persists terminal state FIRST, then
    /// removes scratch files inside `scratch_files`, and seals `cleanup_completed = true`.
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

        let mut record = match self.load(job_id)? {
            Some(existing) => {
                if existing.state.is_terminal() && existing.cleanup_completed {
                    return Ok(CleanupOutcome::AlreadyClean);
                }
                existing
            }
            None => JobRecord::new(job_id, terminal_state, 0, now_ms),
        };

        // Step 1: persist terminal state BEFORE any filesystem side effects.
        record.state = terminal_state;
        record.updated_at_ms = now_ms;
        record.termination_reason = Some(reason.into());
        record.cleanup_completed = false;
        self.save_atomic(&record)?;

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
        self.save_atomic(&record)?;

        Ok(CleanupOutcome::Cleaned { removed_files })
    }
}

fn sanitize_job_id(job_id: &str) -> Result<String> {
    let trimmed = job_id.trim();
    if trimmed.is_empty() {
        return Err(HarnessError::InvalidInput(
            "job_id must not be empty".to_string(),
        ));
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(HarnessError::InvalidInput(format!(
            "job_id `{trimmed}` contains disallowed path traversal characters"
        )));
    }
    Ok(trimmed.to_string())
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

        rec.state = JobState::TimedOut;
        rec.updated_at_ms = 2_000;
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
}
