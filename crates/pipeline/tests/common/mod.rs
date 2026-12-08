// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Fixture for the process tests (R1's `setupProject`).
#![allow(dead_code)]

pub mod budget;
pub mod maturity;
pub mod snapshot;
pub mod variants;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use isonomic_audit_core::clock::{Clock, SystemClock, iso_from_ms};
use isonomic_audit_core::paths::DataRoot;
use isonomic_audit_core::registry::{
    BatchMeta, InvestigateOutput, InvestigateResult, Investigator,
};
use isonomic_audit_core::run::{NewRun, create_run_meta};
use isonomic_audit_core::types::{
    CandidateMatch, FileRecord, FileStatus, RunMeta, RunPhase, RunType, Usage,
};
use isonomic_audit_core::{Num, Store};
use isonomic_audit_pipeline::ProcessParams;

pub struct Fixture {
    pub _tmp: tempfile::TempDir,
    pub target: PathBuf,
    pub store: Arc<Store>,
    pub pid: String,
}

pub fn setup(files: &[&str]) -> Fixture {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("target");
    std::fs::create_dir_all(&target).unwrap();
    for f in files {
        let abs = target.join(f);
        std::fs::create_dir_all(abs.parent().unwrap()).unwrap();
        std::fs::write(abs, "// test file\n").unwrap();
    }
    let store = Arc::new(Store::new(DataRoot::new(tmp.path().join("data"))));
    store.ensure_project("test-proj", &target).unwrap();
    Fixture { _tmp: tmp, target, store, pid: "test-proj".into() }
}

impl Fixture {
    pub fn pending(&self, path: &str) -> FileRecord {
        let mut r = FileRecord::new(&self.pid, path);
        r.candidates.push(CandidateMatch::new(
            "auth-bypass",
            &[1],
            "// stub".into(),
            "test pattern",
        ));
        r.last_scanned_at = iso_from_ms(SystemClock.now_ms());
        r.last_scanned_run_id = "scan-fixture".into();
        r.file_hash = "fixture-hash".into();
        r
    }

    pub fn write(&self, r: &FileRecord) {
        self.store.write_file_record(r).unwrap();
    }

    pub fn add(&self, paths: &[&str]) {
        for p in paths {
            self.write(&self.pending(p));
        }
    }

    pub fn read(&self, path: &str) -> FileRecord {
        self.store.read_file_record(&self.pid, path).unwrap().unwrap()
    }

    pub fn params(&self, inv: Arc<dyn Investigator>) -> ProcessParams {
        let mut p = ProcessParams::new(Arc::clone(&self.store), &self.pid, inv);
        p.concurrency = Some(1);
        p
    }

    /// A record locked by another run, and that run's metadata.
    pub fn lock_by_other(&self, path: &str, run_id: &str, edit: impl FnOnce(&mut RunMeta)) {
        let mut r = self.pending(path);
        r.status = FileStatus::Processing;
        r.locked_by_run_id = Some(run_id.into());
        r.locked_at = Some(iso_from_ms(SystemClock.now_ms()));
        self.write(&r);
        let mut meta = create_run_meta(
            &SystemClock,
            NewRun {
                project_id: &self.pid,
                root_path: &self.target,
                kind: RunType::Process,
                scanner_config: None,
                processor_config: None,
                run_id: Some(run_id.into()),
            },
        )
        .unwrap();
        meta.pid = None;
        meta.hostname = None;
        meta.phase = RunPhase::Running;
        edit(&mut meta);
        self.store.write_run_meta(&meta).unwrap();
    }

    pub fn root(&self) -> &Path {
        &self.target
    }
}

pub fn usage(input: u64, output: u64, read: u64, create: u64) -> Usage {
    Usage {
        input_tokens: Num::from(input),
        output_tokens: Num::from(output),
        cache_read_input_tokens: Num::from(read),
        cache_creation_input_tokens: Num::from(create),
        extra: Default::default(),
    }
}

/// Empty results for every file, with this meta.
pub fn empty_results(batch: &[FileRecord], meta: BatchMeta) -> InvestigateOutput {
    InvestigateOutput {
        results: batch
            .iter()
            .map(|r| InvestigateResult { file_path: r.file_path.clone(), findings: vec![] })
            .collect(),
        meta,
    }
}
