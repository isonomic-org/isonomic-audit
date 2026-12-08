// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `process-revalidate.test.ts` (the `process()` cases) and
//! `batch.test.ts`, plus the Isonomic additions: token and duration
//! budgets, resume, direct mode, ordering and the prompt version.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{empty_results, setup, usage};
use isonomic_audit_core::registry::{BatchMeta, InvestigateError, NoiseTier};
use isonomic_audit_core::types::{
    AnalysisEntry, AnalysisPhase, FileStatus, RefusalReport, RunPhase,
};
use isonomic_audit_core::{FileRecord, Num};
use isonomic_audit_pipeline::{Reinvestigate, batch_candidates, process};
use isonomic_audit_testkit::stub::StubInvestigator;

fn calls(s: &StubInvestigator) -> usize {
    s.investigate_calls.lock().unwrap().len()
}

#[tokio::test]
async fn runs_the_agent_persists_findings_and_marks_analyzed() {
    let fx = setup(&["app.ts"]);
    fx.add(&["app.ts"]);
    let stub = Arc::new(StubInvestigator::new());
    let out = process(fx.params(stub.clone())).await.unwrap();
    assert_eq!(out.finding_count, 1);
    assert_eq!(out.analysis_count, 1);
    assert_eq!(calls(&stub), 1);
    assert_eq!(stub.investigate_calls.lock().unwrap()[0].batch.len(), 1);
    let rec = fx.read("app.ts");
    assert_eq!(rec.status, FileStatus::Analyzed);
    assert_eq!(rec.findings.len(), 1);
    assert_eq!(rec.findings[0].title, "stub finding for app.ts");
    assert_eq!(rec.findings[0].produced_by_run_id.as_deref(), Some(out.run_id.as_str()));
    assert!(rec.findings[0].finding_id.is_some());
    let h = &rec.analysis_history[0];
    assert_eq!(h.agent_type, "stub");
    assert_eq!(h.finding_count, Num::from(1u32));
    assert_eq!(h.model_config["promptVersion"], "r1-895e0bc6.isonomic-9");
    assert!(rec.locked_by_run_id.is_none());
    let meta = fx.store.read_run_meta(&fx.pid, &out.run_id).unwrap();
    assert_eq!(meta.phase, RunPhase::Done);
    assert_eq!(meta.stats.files_processed, Some(Num::from(1u32)));
    // The assembled prompt reached the investigator.
    let prompt = &stub.investigate_calls.lock().unwrap()[0].prompt_template;
    assert!(!prompt.is_empty());
}

#[tokio::test]
async fn respects_limit() {
    let fx = setup(&["a.ts", "b.ts", "c.ts"]);
    fx.add(&["a.ts", "b.ts", "c.ts"]);
    let mut p = fx.params(Arc::new(StubInvestigator::new()));
    p.limit = Some(2);
    process(p).await.unwrap();
    let st: Vec<_> = ["a.ts", "b.ts", "c.ts"].iter().map(|f| fx.read(f).status).collect();
    assert_eq!(st.iter().filter(|s| **s == FileStatus::Analyzed).count(), 2);
    assert!(st.contains(&FileStatus::Pending));
}

fn earlier_entry(phase: Option<AnalysisPhase>, marker: Option<u64>) -> AnalysisEntry {
    AnalysisEntry {
        run_id: "earlier".into(),
        investigated_at: "2026-01-01T00:00:00.000Z".into(),
        duration_ms: Num::from(1u32),
        duration_api_ms: None,
        agent_type: "stub".into(),
        model: "stub".into(),
        model_config: Default::default(),
        agent_session_id: None,
        finding_count: Num::from(0u32),
        num_turns: None,
        phase,
        cost_usd: None,
        usage: Some(usage(1, 1, 0, 0)),
        refusal: None,
        reinvestigate_marker: marker.map(Num::from),
        extra: Default::default(),
    }
}

#[tokio::test]
async fn skips_analyzed_files_unless_reinvestigate() {
    let fx = setup(&["a.ts"]);
    let mut rec = fx.pending("a.ts");
    rec.status = FileStatus::Analyzed;
    rec.analysis_history = vec![earlier_entry(None, None)];
    fx.write(&rec);
    let stub = Arc::new(StubInvestigator::new());
    let out = process(fx.params(stub.clone())).await.unwrap();
    assert_eq!(out.analysis_count, 0);
    assert_eq!(calls(&stub), 0);

    let mut p = fx.params(stub.clone());
    p.reinvestigate = Reinvestigate::All;
    assert_eq!(process(p).await.unwrap().analysis_count, 1);
}

#[tokio::test]
async fn clear_error_when_root_is_missing() {
    let fx = setup(&["app.ts"]);
    fx.add(&["app.ts"]);
    std::fs::remove_dir_all(fx.root()).unwrap();
    let err = process(fx.params(Arc::new(StubInvestigator::new()))).await.unwrap_err();
    assert!(err.to_string().contains("Project root does not exist"), "{err}");
}

#[tokio::test]
async fn captures_refusals_into_the_analysis_entry() {
    let fx = setup(&["app.ts"]);
    fx.add(&["app.ts"]);
    let stub = StubInvestigator::new().with_investigate(|p| {
        Ok(empty_results(
            p.batch,
            BatchMeta {
                duration_ms: 1.0,
                refusal: Some(RefusalReport {
                    refused: true,
                    reason: Some("stub refusal".into()),
                    skipped: None,
                    raw: None,
                    extra: Default::default(),
                }),
                usage: Some(usage(1, 1, 0, 0)),
                ..Default::default()
            },
        ))
    });
    process(fx.params(Arc::new(stub))).await.unwrap();
    let rec = fx.read("app.ts");
    assert!(rec.findings.is_empty());
    let r = rec.analysis_history[0].refusal.as_ref().unwrap();
    assert!(r.refused);
    assert_eq!(r.reason.as_deref(), Some("stub refusal"));
}

#[tokio::test]
async fn divides_batch_cost_and_tokens_evenly() {
    let fx = setup(&["a.ts", "b.ts", "c.ts", "d.ts"]);
    fx.add(&["a.ts", "b.ts", "c.ts", "d.ts"]);
    let stub = StubInvestigator::new().with_investigate(|p| {
        Ok(empty_results(
            p.batch,
            BatchMeta {
                duration_ms: 4000.0,
                duration_api_ms: Some(2000.0),
                num_turns: Some(8.0),
                cost_usd: Some(4.0),
                usage: Some(usage(4000, 400, 800, 200)),
                ..Default::default()
            },
        ))
    });
    let mut p = fx.params(Arc::new(stub));
    p.batch_size = Some(4);
    process(p).await.unwrap();
    let mut sum = 0.0;
    for f in ["a.ts", "b.ts", "c.ts", "d.ts"] {
        let r = fx.read(f);
        assert_eq!(r.analysis_history.len(), 1);
        let h = &r.analysis_history[0];
        assert_eq!(h.cost_usd, Some(Num(1.0)));
        let u = h.usage.as_ref().unwrap();
        assert_eq!((u.input_tokens.get(), u.output_tokens.get()), (1000.0, 100.0));
        assert_eq!(
            (u.cache_read_input_tokens.get(), u.cache_creation_input_tokens.get()),
            (200.0, 50.0)
        );
        assert_eq!(h.duration_ms, Num(1000.0));
        assert_eq!(h.duration_api_ms, Some(Num(500.0)));
        assert_eq!(h.num_turns, Some(Num(2.0)));
        assert_eq!(h.phase, Some(AnalysisPhase::Process));
        sum += h.cost_usd.unwrap().get();
    }
    assert!((sum - 4.0).abs() < 1e-6);
}

fn costing(cost: Option<f64>, tokens: u64) -> StubInvestigator {
    StubInvestigator::new().with_investigate(move |p| {
        Ok(empty_results(
            p.batch,
            BatchMeta {
                duration_ms: 1.0,
                cost_usd: cost,
                usage: Some(usage(tokens, 0, 0, 0)),
                ..Default::default()
            },
        ))
    })
}

#[tokio::test]
async fn stops_claiming_new_batches_after_the_cost_boundary() {
    let fx = setup(&["a.ts", "b.ts", "c.ts"]);
    fx.add(&["a.ts", "b.ts", "c.ts"]);
    let stub = Arc::new(costing(Some(1.0), 1));
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(1);
    p.budgets.max_cost_usd = Some(1.5);
    let out = process(p).await.unwrap();
    assert_eq!(
        out.stopped,
        Some(isonomic_audit_pipeline::StopReason::Cost { limit: 1.5, spent: 2.0 })
    );
    assert_eq!(out.total_cost_usd, Some(2.0));
    assert_eq!(calls(&stub), 2);
    assert_eq!(fx.read("c.ts").status, FileStatus::Pending);
    assert!(fx.read("c.ts").locked_by_run_id.is_none());
}

#[tokio::test]
async fn stops_at_the_token_budget() {
    let fx = setup(&["a.ts", "b.ts", "c.ts"]);
    fx.add(&["a.ts", "b.ts", "c.ts"]);
    let stub = Arc::new(costing(None, 600));
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(1);
    p.budgets.max_tokens = Some(1000);
    let out = process(p).await.unwrap();
    assert_eq!(
        out.stopped,
        Some(isonomic_audit_pipeline::StopReason::Tokens { limit: 1000, used: 1200 })
    );
    assert_eq!(calls(&stub), 2);
    assert_eq!(fx.read("c.ts").status, FileStatus::Pending);
}

/// Batches that fail still spent tokens; the limit counts them.
#[tokio::test]
async fn failed_batches_count_towards_the_token_budget() {
    let fx = setup(&["a.ts", "b.ts", "c.ts"]);
    fx.add(&["a.ts", "b.ts", "c.ts"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(|p| {
        p.tokens.add(600);
        Err(InvestigateError::Failed("the answer did not parse".to_owned()))
    }));
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(1);
    p.budgets.max_tokens = Some(1000);
    let out = process(p).await.unwrap();
    assert_eq!(
        out.stopped,
        Some(isonomic_audit_pipeline::StopReason::Tokens { limit: 1000, used: 1200 })
    );
    assert_eq!(out.total_tokens, 1200);
    assert_eq!(calls(&stub), 2);
    assert_eq!(fx.read("c.ts").status, FileStatus::Pending);
}

/// The investigator sees the run's limit through the meter, so one long
/// batch winds down between model calls instead of running every turn.
#[tokio::test]
async fn the_token_budget_reaches_a_batch_in_flight() {
    let fx = setup(&["a.ts"]);
    fx.add(&["a.ts"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(|p| {
        for _turn in 0..40 {
            if p.tokens.exhausted() {
                return Ok(empty_results(p.batch, BatchMeta::default()));
            }
            p.tokens.add(600);
        }
        Err(InvestigateError::Failed("ran every turn".to_owned()))
    }));
    let mut p = fx.params(stub.clone());
    p.budgets.max_tokens = Some(1000);
    let out = process(p).await.unwrap();
    assert_eq!(
        out.stopped,
        Some(isonomic_audit_pipeline::StopReason::Tokens { limit: 1000, used: 1200 })
    );
    assert_eq!(out.analysis_count, 1);
}

#[tokio::test]
async fn stops_at_the_duration_limit_and_hands_back_unlaunched_work() {
    let fx = setup(&["a.ts", "b.ts"]);
    fx.add(&["a.ts", "b.ts"]);
    let stub = StubInvestigator::new().with_investigate_async(|_, cancel| {
        Box::pin(async move {
            cancel.cancelled().await;
            Err(InvestigateError::Cancelled)
        })
    });
    let mut p = fx.params(Arc::new(stub));
    p.batch_size = Some(1);
    p.budgets.max_duration = Some(Duration::from_millis(50));
    let out = process(p).await.unwrap();
    assert_eq!(
        out.stopped,
        Some(isonomic_audit_pipeline::StopReason::Duration { limit: Duration::from_millis(50) })
    );
    let st: Vec<_> = ["a.ts", "b.ts"].iter().map(|f| fx.read(f).status).collect();
    assert!(st.contains(&FileStatus::Error), "{st:?}"); // the cancelled batch
    assert!(st.contains(&FileStatus::Pending), "{st:?}"); // never launched
}

#[tokio::test]
async fn reinvestigate_marker_ignores_revalidate_entries() {
    let fx = setup(&["a.ts"]);
    let mut rec = fx.pending("a.ts");
    rec.status = FileStatus::Analyzed;
    rec.analysis_history = vec![earlier_entry(Some(AnalysisPhase::Revalidate), Some(1))];
    fx.write(&rec);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = fx.params(stub.clone());
    p.reinvestigate = Reinvestigate::Marker(1);
    assert_eq!(process(p).await.unwrap().analysis_count, 1);
    // The same wave again is a no-op; the entry carries the marker.
    assert_eq!(fx.read("a.ts").analysis_history[1].reinvestigate_marker, Some(Num::from(1u32)));
    let mut p = fx.params(stub.clone());
    p.reinvestigate = Reinvestigate::Marker(1);
    assert_eq!(process(p).await.unwrap().analysis_count, 0);
    assert_eq!(calls(&stub), 1);
}

#[tokio::test]
async fn quota_stops_new_batches_and_releases_unlaunched_claims() {
    let fx = setup(&["one/a.ts", "two/b.ts", "three/c.ts"]);
    fx.add(&["one/a.ts", "two/b.ts", "three/c.ts"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(|_| {
        Err(InvestigateError::QuotaExhausted("usage limit reached for the week".into()))
    }));
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(1);
    let out = process(p).await.unwrap();
    assert_eq!(calls(&stub), 1);
    assert_eq!(out.error_batch_count, 1);
    assert!(out.stopped.as_ref().and_then(|s| s.quota()).unwrap().contains("usage limit"));
    let st: Vec<_> =
        ["one/a.ts", "two/b.ts", "three/c.ts"].iter().map(|f| fx.read(f).status).collect();
    assert_eq!(st.iter().filter(|s| **s == FileStatus::Error).count(), 1);
    assert_eq!(st.iter().filter(|s| **s == FileStatus::Pending).count(), 2);
}

#[tokio::test]
async fn quota_cancels_the_batch_in_flight() {
    let fx = setup(&["x/a.ts", "y/b.ts"]);
    fx.add(&["x/a.ts", "y/b.ts"]);
    let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (f, o) = (first.clone(), observed.clone());
    let stub = StubInvestigator::new().with_investigate_async(move |_, cancel| {
        o.lock().unwrap().push(cancel.clone());
        let is_first = f.swap(false, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move {
            if is_first {
                tokio::task::yield_now().await;
                return Err(InvestigateError::QuotaExhausted("insufficient credits".into()));
            }
            cancel.cancelled().await;
            Err(InvestigateError::Cancelled)
        })
    });
    let mut p = fx.params(Arc::new(stub));
    p.concurrency = Some(2);
    let out = process(p).await.unwrap();
    let seen = observed.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|c| c.is_cancelled()));
    assert_eq!(out.stopped.as_ref().and_then(|s| s.quota()), Some("insufficient credits"));
}

#[tokio::test]
async fn files_left_out_of_the_results_are_marked_error() {
    let fx = setup(&["a.ts", "b.ts"]);
    fx.add(&["a.ts", "b.ts"]);
    let stub = StubInvestigator::new()
        .with_investigate(|p| Ok(empty_results(&p.batch[..1], BatchMeta::default())));
    let mut p = fx.params(Arc::new(stub));
    p.batch_size = Some(2);
    let out = process(p).await.unwrap();
    assert_eq!(out.analysis_count, 1);
    assert_eq!(out.error_batch_count, 0);
    let st: Vec<_> = ["a.ts", "b.ts"].iter().map(|f| fx.read(f).status).collect();
    assert!(st.contains(&FileStatus::Analyzed) && st.contains(&FileStatus::Error));
}

#[tokio::test]
async fn direct_mode_investigates_listed_files_whatever_their_status() {
    let fx = setup(&["a.ts", "b.ts"]);
    let mut a = fx.pending("a.ts");
    a.status = FileStatus::Analyzed;
    a.candidates.clear();
    fx.write(&a);
    fx.add(&["b.ts"]);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = fx.params(stub.clone());
    p.file_paths = Some(vec!["a.ts".into(), "missing.ts".into()]);
    p.source = Some("git-diff:origin/main".into());
    let out = process(p).await.unwrap();
    assert_eq!(out.analysis_count, 1);
    assert_eq!(out.finding_count, 0); // no candidates, no stub finding
    assert!(out.warnings[0].contains("missing.ts"), "{:?}", out.warnings);
    assert_eq!(fx.read("b.ts").status, FileStatus::Pending);
    let meta = fx.store.read_run_meta(&fx.pid, &out.run_id).unwrap();
    let pc = meta.processor_config.unwrap();
    assert_eq!(pc.source.as_deref(), Some("git-diff:origin/main"));
    assert_eq!(serde_json::to_value(pc.invocation_mode).unwrap(), "direct");
}

#[tokio::test]
async fn manifest_and_slug_filters() {
    let fx = setup(&["a.ts", "b.ts", "c.ts"]);
    fx.add(&["a.ts", "b.ts"]);
    let mut c = fx.pending("c.ts");
    c.candidates[0].vuln_slug = "xss".into();
    fx.write(&c);
    let manifest = fx.root().join("manifest.json");
    std::fs::write(&manifest, r#"["a.ts","c.ts"]"#).unwrap();
    let stub = Arc::new(StubInvestigator::new());
    let mut p = fx.params(stub.clone());
    p.manifest_path = Some(manifest);
    p.skip_slugs = vec!["auth-bypass".into()];
    let out = process(p).await.unwrap();
    assert_eq!(out.analysis_count, 1);
    assert_eq!(fx.read("c.ts").status, FileStatus::Analyzed);
    let mut p = fx.params(stub.clone());
    p.only_slugs = vec!["auth-bypass".into()];
    p.filter = Some("b".into());
    assert_eq!(process(p).await.unwrap().analysis_count, 1);
    assert_eq!(fx.read("a.ts").status, FileStatus::Pending);
}

#[tokio::test]
async fn orders_by_noise_tier_then_priority_then_candidate_count() {
    let fx = setup(&[]);
    let mk = |path: &str, slug: &str, n: usize| {
        let mut r = fx.pending(path);
        r.candidates = (0..n).map(|_| r.candidates[0].clone()).collect();
        for c in &mut r.candidates {
            c.vuln_slug = slug.into();
        }
        fx.write(&r);
    };
    std::fs::create_dir_all(fx.root().join("x")).unwrap();
    mk("x/noisy.ts", "noisy-one", 5);
    mk("x/few.ts", "normal-one", 1);
    mk("x/many.ts", "normal-one", 3);
    mk("x/pri.ts", "normal-one", 1);
    mk("x/precise.ts", "precise-one", 1);
    let mut empty = fx.pending("x/none.ts");
    empty.candidates.clear();
    fx.write(&empty);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = fx.params(stub.clone());
    p.batch_size = Some(10);
    p.priority_paths = vec!["x/pri".into()];
    p.noise_tier = Arc::new(|s| match s {
        "precise-one" => NoiseTier::Precise,
        "noisy-one" => NoiseTier::Noisy,
        _ => NoiseTier::Normal,
    });
    process(p).await.unwrap();
    let order: Vec<String> = stub.investigate_calls.lock().unwrap()[0]
        .batch
        .iter()
        .map(|r| r.file_path.clone())
        .collect();
    assert_eq!(
        order,
        ["x/precise.ts", "x/pri.ts", "x/many.ts", "x/few.ts", "x/noisy.ts", "x/none.ts"]
    );
}

#[tokio::test]
async fn reinvestigation_merges_and_never_loses_history() {
    let fx = setup(&["a.ts"]);
    fx.add(&["a.ts"]);
    let stub = Arc::new(StubInvestigator::new());
    for round in 1..=3 {
        let mut p = fx.params(stub.clone());
        p.reinvestigate = Reinvestigate::All;
        let out = process(p).await.unwrap();
        // The same finding again is not produced again.
        assert_eq!(out.finding_count, usize::from(round == 1));
        let r = fx.read("a.ts");
        assert_eq!(r.findings.len(), 1);
        assert_eq!(r.analysis_history.len(), round);
    }
}

// --- batch.test.ts ---

fn rec(path: &str) -> FileRecord {
    FileRecord::new("test", path)
}

#[test]
fn batches_group_by_directory() {
    let b =
        batch_candidates(vec![rec("src/api/a.ts"), rec("src/api/b.ts"), rec("src/lib/c.ts")], 10);
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].len(), 3);
}

#[test]
fn batches_split_large_groups() {
    let b = batch_candidates((0..15).map(|i| rec(&format!("src/api/file{i}.ts"))).collect(), 5);
    assert_eq!(b.len(), 3);
    assert_eq!(b[0].len(), 5);
}

#[test]
fn batches_of_nothing_are_empty() {
    assert!(batch_candidates(vec![], 10).is_empty());
}

#[test]
fn batches_respect_max_size_across_directories() {
    let recs = ["src/a/1.ts", "src/a/2.ts", "src/a/3.ts", "src/b/1.ts", "src/b/2.ts", "src/b/3.ts"];
    let b = batch_candidates(recs.iter().map(|p| rec(p)).collect(), 4);
    assert_eq!(b.len(), 2);
    assert!(b.iter().all(|x| x.len() <= 4));
}
