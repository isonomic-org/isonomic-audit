// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Claims on file records (port of R1's process lock in `run.ts` and the
//! work selector's reclaim rule in `processor/src/index.ts`).
//!
//! A claim sets `status: processing`, `lockedByRunId` and `lockedAt`. It is
//! free to take over when the owning run's metadata says it finished (or is
//! missing), when the run is on this host and its pid is dead, or when the
//! lock is older than [`STALE_LOCK_MS`]. Claims are taken under a
//! per-project mutex, an atomic `mkdir`, held only while choosing.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::clock::{iso_from_ms, ms_from_iso};
use crate::num::Num;
use crate::run::{hostname, is_pid_alive};
use crate::store::{Store, StoreError};
use crate::types::{FileRecord, FileStatus, RunPhase};

/// One hour: the cross-host backstop for abandoned claims and mutexes.
pub const STALE_LOCK_MS: i64 = 60 * 60 * 1000;

const PROCESS_LOCK_DIR_NAME: &str = ".process.lock";

/// Releases the per-project mutex when dropped.
pub struct ProcessLock {
    dir: PathBuf,
}

impl Drop for ProcessLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

impl Store {
    /// Takes the per-project mutex, polling every 200 ms for `timeout`. A
    /// mutex older than an hour is treated as abandoned and taken over.
    pub fn acquire_process_lock(
        &self,
        project_id: &str,
        owner_run_id: &str,
        timeout: Duration,
    ) -> Result<ProcessLock, StoreError> {
        let dir = self.root().data_dir(project_id)?.join(PROCESS_LOCK_DIR_NAME);
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent)
                .map_err(|source| StoreError::Io { path: parent.to_owned(), source })?;
        }
        let owner = dir.join("owner");
        let deadline = Instant::now() + timeout;
        loop {
            match fs::create_dir(&dir) {
                Ok(()) => {
                    let note =
                        serde_json::json!({ "runId": owner_run_id, "acquiredAt": self.now_iso() });
                    let _ = fs::write(&owner, note.to_string());
                    return Ok(ProcessLock { dir });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    let mtime = fs::metadata(&owner)
                        .or_else(|_| fs::metadata(&dir))
                        .and_then(|m| m.modified());
                    let Ok(mtime) = mtime else { continue };
                    let age = mtime.elapsed().unwrap_or_default();
                    if age > Duration::from_millis(STALE_LOCK_MS as u64) {
                        let _ = fs::remove_dir_all(&dir);
                        continue;
                    }
                    if Instant::now() >= deadline {
                        return Err(StoreError::Other(format!(
                            "Timed out after {}ms waiting for the process lock on project {project_id:?}. \
                             Another run is mid-claim. If no run is active, remove {} manually.",
                            timeout.as_millis(),
                            dir.display()
                        )));
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(source) => return Err(StoreError::Io { path: dir, source }),
            }
        }
    }

    /// Whether another run's claim on `record` may be taken over.
    pub fn is_reclaimable_lock(&self, record: &FileRecord) -> bool {
        let Some(owner) = record.locked_by_run_id.as_deref() else {
            return true;
        };
        let Ok(meta) = self.read_run_meta(&record.project_id, owner) else {
            return true; // missing or corrupt: the owner is gone
        };
        if matches!(meta.phase, RunPhase::Done | RunPhase::Error) {
            return true;
        }
        if let (Some(pid), Some(host)) = (meta.pid.and_then(Num::as_u64), meta.hostname.as_deref())
            && host == hostname()
            && !is_pid_alive(pid)
        {
            return true;
        }
        let Some(locked_at) = record.locked_at.as_deref() else {
            return true; // claims from before lockedAt existed
        };
        match ms_from_iso(locked_at) {
            Some(at) => self.clock().now_ms() - at >= STALE_LOCK_MS,
            None => true,
        }
    }

    /// Whether `record` may be selected as work for `run_id`.
    pub fn is_claimable(&self, record: &FileRecord, run_id: &str) -> bool {
        match record.status {
            FileStatus::Pending | FileStatus::Error => true,
            FileStatus::Processing => {
                record.locked_by_run_id.as_deref() != Some(run_id)
                    && self.is_reclaimable_lock(record)
            }
            FileStatus::Analyzed => false,
        }
    }

    /// Claims `candidates` for `run_id` under the per-project mutex. Each
    /// record is re-read first; one that another live run holds is skipped
    /// unless `force` (direct mode and `--reinvestigate`). Returns the
    /// claimed records as they now are on disk.
    pub fn claim(
        &self,
        project_id: &str,
        run_id: &str,
        candidates: &[FileRecord],
        force: bool,
    ) -> Result<Vec<FileRecord>, StoreError> {
        let locked_at = iso_from_ms(self.clock().now_ms());
        let _mutex = self.acquire_process_lock(project_id, run_id, Duration::from_secs(30))?;
        let mut claimed = Vec::new();
        for record in candidates {
            let Ok(Some(mut current)) = self.read_file_record(project_id, &record.file_path) else {
                continue;
            };
            let ours = current.locked_by_run_id.as_deref() == Some(run_id);
            if !ours && !self.is_claimable(&current, run_id) && !force {
                continue;
            }
            current.status = FileStatus::Processing;
            current.locked_by_run_id = Some(run_id.to_owned());
            current.locked_at = Some(locked_at.clone());
            self.write_file_record(&current)?;
            claimed.push(current);
        }
        Ok(claimed)
    }

    /// Refreshes `lockedAt` on records this run still holds. Returns the
    /// paths whose claim another run has taken over.
    pub fn renew_claims(
        &self,
        project_id: &str,
        run_id: &str,
        paths: &[String],
    ) -> Result<Vec<String>, StoreError> {
        let _mutex = self.acquire_process_lock(project_id, run_id, Duration::from_secs(30))?;
        let now = iso_from_ms(self.clock().now_ms());
        let mut lost = Vec::new();
        for p in paths {
            match self.read_file_record(project_id, p) {
                Ok(Some(mut r))
                    if r.status == FileStatus::Processing
                        && r.locked_by_run_id.as_deref() == Some(run_id) =>
                {
                    r.locked_at = Some(now.clone());
                    self.write_file_record(&r)?;
                }
                _ => lost.push(p.clone()),
            }
        }
        Ok(lost)
    }

    /// Clears this run's claim on a record, setting its status.
    pub fn release_claim(
        &self,
        record: &mut FileRecord,
        status: FileStatus,
    ) -> Result<(), StoreError> {
        record.status = status;
        record.locked_by_run_id = None;
        record.locked_at = None;
        self.write_file_record(record)
    }
}
