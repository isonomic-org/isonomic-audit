// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Claims, reclaim rules, the claim heartbeat and resume (port of R1's
//! lock cases in `process-revalidate.test.ts`).

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{empty_results, setup};
use isonomic_audit_core::registry::BatchMeta;
use isonomic_audit_core::run::hostname;
use isonomic_audit_core::types::{FileStatus, RunPhase};
use isonomic_audit_core::{FileRecord, Num};
use isonomic_audit_pipeline::process;
use isonomic_audit_testkit::stub::StubInvestigator;

fn calls(s: &StubInvestigator) -> usize {
    s.investigate_calls.lock().unwrap().len()
}

#[tokio::test]
async fn does_not_reclaim_a_record_held_by_a_running_run() {
    let fx = setup(&["app.ts"]);
    let other = "20260101000000-0000000000000aaa";
    fx.lock_by_other("app.ts", other, |_| {});
    let stub = Arc::new(StubInvestigator::new());
    let out = process(fx.params(stub.clone())).await.unwrap();
    assert_eq!(calls(&stub), 0);
    assert_eq!(out.analysis_count, 0);
    let after = fx.read("app.ts");
    assert_eq!(after.status, FileStatus::Processing);
    assert_eq!(after.locked_by_run_id.as_deref(), Some(other));
}

#[tokio::test]
async fn reclaims_when_the_owning_run_is_done() {
    let fx = setup(&["app.ts"]);
    fx.lock_by_other("app.ts", "20260101000000-00000000000dead0", |m| m.phase = RunPhase::Done);
    let stub = Arc::new(StubInvestigator::new());
    assert_eq!(process(fx.params(stub.clone())).await.unwrap().analysis_count, 1);
    assert_eq!(calls(&stub), 1);
}

#[tokio::test]
async fn reclaims_when_the_owning_pid_is_dead_on_this_host() {
    let fx = setup(&["app.ts"]);
    fx.lock_by_other("app.ts", "20260101000000-00000000000dead1", |m| {
        m.pid = Some(Num::from(0x7fff_ffffu32));
        m.hostname = Some(hostname());
    });
    let stub = Arc::new(StubInvestigator::new());
    assert_eq!(process(fx.params(stub.clone())).await.unwrap().analysis_count, 1);
}

#[tokio::test]
async fn does_not_reclaim_across_hosts_or_from_a_live_pid() {
    for host in [format!("not-{}-different-host", hostname()), hostname()] {
        let fx = setup(&["app.ts"]);
        let live = host == hostname();
        let other = "20260101000000-0000000000c0ffee";
        fx.lock_by_other("app.ts", other, |m| {
            m.pid = Some(Num::from(if live { std::process::id() } else { 0x7fff_ffff }));
            m.hostname = Some(host.clone());
        });
        let stub = Arc::new(StubInvestigator::new());
        assert_eq!(process(fx.params(stub.clone())).await.unwrap().analysis_count, 0);
        assert_eq!(calls(&stub), 0);
        assert_eq!(fx.read("app.ts").locked_by_run_id.as_deref(), Some(other));
    }
}

#[tokio::test]
async fn heartbeat_drops_files_another_run_took_over() {
    let fx = setup(&["a/x.ts", "b/y.ts"]);
    fx.add(&["a/x.ts", "b/y.ts"]);
    let store = fx.store.clone();
    let pid = fx.pid.clone();
    let stub = Arc::new(StubInvestigator::new().with_investigate_async(move |batch, _| {
        let (store, pid) = (store.clone(), pid.clone());
        Box::pin(async move {
            // While the first batch runs, another run takes the second file.
            if batch[0].file_path == "a/x.ts" {
                let mut y: FileRecord = store.read_file_record(&pid, "b/y.ts").unwrap().unwrap();
                y.locked_by_run_id = Some("20260101000000-00000000000f00d0".into());
                store.write_file_record(&y).unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Ok(empty_results(&batch, BatchMeta::default()))
        })
    }));
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(1);
    p.heartbeat = Duration::from_millis(20);
    let out = process(p).await.unwrap();
    assert_eq!(calls(&stub), 1);
    assert_eq!(out.error_batch_count, 1); // the skipped batch counts as failed
    let y = fx.read("b/y.ts");
    assert_eq!(y.locked_by_run_id.as_deref(), Some("20260101000000-00000000000f00d0"));
}

#[tokio::test]
async fn resume_returns_at_once_for_a_finished_run() {
    let fx = setup(&["a.ts"]);
    fx.add(&["a.ts"]);
    let stub = Arc::new(StubInvestigator::new());
    let first = process(fx.params(stub.clone())).await.unwrap();
    fx.add(&["a.ts"]); // pending again
    let mut p = fx.params(stub.clone());
    p.run_id = Some(first.run_id.clone());
    let again = process(p).await.unwrap();
    assert_eq!((again.run_id, again.analysis_count), (first.run_id, 0));
    assert_eq!(calls(&stub), 1);
}

#[tokio::test]
async fn resume_continues_an_interrupted_run() {
    let fx = setup(&["a.ts", "b.ts"]);
    fx.add(&["a.ts", "b.ts"]);
    let other = "20260101000000-00000000000beef0";
    // An interrupted run: phase error, one file analyzed, one left error.
    fx.lock_by_other("zz.ts", other, |m| m.phase = RunPhase::Error);
    let mut b = fx.pending("b.ts");
    b.status = FileStatus::Error;
    fx.write(&b);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = fx.params(stub.clone());
    p.run_id = Some(other.into());
    let out = process(p).await.unwrap();
    assert_eq!(out.run_id, other);
    // As in R1, resuming leaves the run's own `processing` claims alone;
    // a new run reclaims them, since the interrupted run is `error`.
    assert_eq!(out.analysis_count, 2);
    assert_eq!(fx.read("zz.ts").status, FileStatus::Processing);
    assert_eq!(fx.store.read_run_meta(&fx.pid, other).unwrap().phase, RunPhase::Done);
    assert_eq!(fx.read("b.ts").analysis_history[0].run_id, other);
    let fresh = process(fx.params(stub.clone())).await.unwrap();
    assert_eq!(fresh.analysis_count, 1);
    assert_eq!(fx.read("zz.ts").status, FileStatus::Analyzed);
}
