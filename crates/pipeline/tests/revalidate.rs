// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's revalidate tests in `process-revalidate.test.ts`: verdicts
//! attached, history entries, quota, `--force`, reconciliation, adaptive
//! splitting, artifacts, idempotence and accepted risk. Duplicate verdicts
//! are in `revalidate_dupes.rs`.

mod common;

use std::collections::HashSet;
use std::sync::Arc;

use common::{Fixture, setup, usage};
use isonomic_audit_core::Num;
use isonomic_audit_core::registry::{
    BatchMeta, InvestigateError, RawResponseKind, RevalidateOutput, RevalidateParams,
    RevalidateRawResponse, RevalidateVerdict,
};
use isonomic_audit_core::types::{
    AnalysisEntry, AnalysisPhase, FileRecord, FileStatus, Finding, Revalidation, Verdict,
};
use isonomic_audit_pipeline::{RevalidateOptions, revalidate};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::json;

pub fn finding(title: &str) -> Finding {
    serde_json::from_value(json!({"severity": "HIGH", "vulnSlug": "auth-bypass", "title": title,
        "description": format!("desc for {title}"), "lineNumbers": [1], "recommendation": "x",
        "confidence": "high"}))
    .unwrap()
}

fn with_findings(fx: &Fixture, path: &str, titles: &[&str]) -> FileRecord {
    let mut r = fx.pending(path);
    r.status = FileStatus::Analyzed;
    r.findings = titles.iter().map(|t| finding(t)).collect();
    fx.write(&r);
    r
}

fn rev(verdict: Verdict, run: &str) -> Revalidation {
    serde_json::from_value(json!({"verdict": verdict.as_str(), "reasoning": "team decision",
        "revalidatedAt": "2026-01-01T00:00:00.000Z", "runId": run, "model": "human"}))
    .unwrap()
}

fn opts(fx: &Fixture, inv: Arc<StubInvestigator>) -> RevalidateOptions {
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, inv);
    o.concurrency = Some(1);
    o
}

fn v(id: Option<String>, verdict: Verdict) -> RevalidateVerdict {
    RevalidateVerdict {
        finding_id: id,
        file_path: None,
        title: None,
        verdict,
        reasoning: "x".into(),
        adjusted_severity: None,
        duplicate_of: None,
    }
}

fn out(verdicts: Vec<RevalidateVerdict>) -> RevalidateOutput {
    RevalidateOutput {
        verdicts,
        meta: BatchMeta { duration_ms: 1.0, ..Default::default() },
        ..Default::default()
    }
}

fn calls(s: &StubInvestigator) -> usize {
    s.revalidate_calls.lock().unwrap().len()
}

#[tokio::test]
async fn attaches_verdicts() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["missing auth on /admin"]);
    let stub = Arc::new(StubInvestigator::new());
    let r = revalidate(opts(&fx, Arc::clone(&stub))).await.unwrap();
    assert_eq!(calls(&stub), 1);
    let after = fx.read("app.ts");
    assert_eq!(after.findings.len(), 1);
    let rv = after.findings[0].revalidation.as_ref().unwrap();
    assert_eq!(rv.verdict, Verdict::TruePositive);
    assert_eq!(rv.reasoning, "stub: confirmed");
    assert_eq!(rv.run_id, r.run_id);
    assert_eq!((r.requested, r.revalidated, r.true_positives), (1, 1, 1));
}

#[tokio::test]
async fn history_entry_per_file_with_divided_cost() {
    let fx = setup(&["x.ts", "y.ts"]);
    for f in ["x.ts", "y.ts"] {
        let mut r = with_findings(&fx, f, &[&format!("bug in {f}")]);
        r.analysis_history.push(
            serde_json::from_value::<AnalysisEntry>(json!({"runId": "earlier",
                "investigatedAt": "2026-01-01T00:00:00.000Z", "durationMs": 1, "agentType": "stub",
                "model": "stub", "modelConfig": {}, "findingCount": 1, "phase": "process"}))
            .unwrap(),
        );
        fx.write(&r);
    }
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        let mut o = out(vec![]);
        for r in p.batch {
            for f in &r.findings {
                o.verdicts.push(RevalidateVerdict {
                    file_path: Some(r.file_path.clone()),
                    title: Some(f.title.clone()),
                    ..v(None, Verdict::TruePositive)
                });
            }
        }
        o.meta = BatchMeta {
            duration_ms: 2000.0,
            cost_usd: Some(0.5),
            usage: Some(usage(2000, 200, 0, 0)),
            ..Default::default()
        };
        Ok(o)
    }));
    let mut o = opts(&fx, stub);
    o.batch_size = Some(2);
    let r = revalidate(o).await.unwrap();
    assert_eq!(r.total_cost_usd, 0.5);
    for f in ["x.ts", "y.ts"] {
        let rec = fx.read(f);
        assert_eq!(rec.analysis_history.len(), 2);
        let e = rec
            .analysis_history
            .iter()
            .find(|h| h.phase == Some(AnalysisPhase::Revalidate))
            .unwrap();
        assert_eq!(e.cost_usd, Some(Num(0.25)));
        assert_eq!(e.usage.as_ref().unwrap().input_tokens, Num(1000.0));
        assert_eq!(e.finding_count, Num::from(1u32));
        assert_eq!(e.agent_type, "stub");
        assert_eq!(e.duration_ms, Num(1000.0));
    }
}

#[tokio::test]
async fn quota_stops_new_batches() {
    let fx = setup(&["one/a.ts", "two/b.ts"]);
    with_findings(&fx, "one/a.ts", &["bug in a"]);
    with_findings(&fx, "two/b.ts", &["bug in b"]);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|_: &RevalidateParams<'_>| {
        Err(InvestigateError::QuotaExhausted("insufficient_quota".into()))
    }));
    let r = revalidate(opts(&fx, Arc::clone(&stub))).await.unwrap();
    assert_eq!(calls(&stub), 1);
    assert_eq!(r.stopped.as_ref().and_then(|s| s.quota()), Some("insufficient_quota"));
    assert_eq!(r.unresolved.len(), 1, "the launched batch's finding");
    let meta = fx.store.read_run_meta(&fx.pid, &r.run_id).unwrap();
    assert_eq!(meta.phase, isonomic_audit_core::types::RunPhase::Done);
}

#[tokio::test]
async fn skips_revalidated_unless_force() {
    let fx = setup(&["app.ts"]);
    let mut r = with_findings(&fx, "app.ts", &["already revalidated"]);
    r.findings[0].revalidation = Some(rev(Verdict::TruePositive, "earlier"));
    fx.write(&r);
    let stub = Arc::new(StubInvestigator::new());
    let out = revalidate(opts(&fx, Arc::clone(&stub))).await.unwrap();
    assert_eq!(calls(&stub), 0);
    assert_eq!(out.requested, 0);

    let mut o = opts(&fx, Arc::clone(&stub));
    o.force = true;
    let out = revalidate(o).await.unwrap();
    assert_eq!(calls(&stub), 1);
    assert!(stub.revalidate_calls.lock().unwrap()[0].force);
    assert_eq!(out.revalidated, 1);
    assert_eq!(fx.read("app.ts").findings[0].revalidation.as_ref().unwrap().run_id, out.run_id);
}

#[tokio::test]
async fn selection_by_severity_slug_filter_and_limit() {
    let fx = setup(&["a/low.ts", "a/high.ts", "b/crit.ts"]);
    let mut low = with_findings(&fx, "a/low.ts", &["low one"]);
    low.findings[0].severity = isonomic_audit_core::types::Severity::Low;
    fx.write(&low);
    with_findings(&fx, "a/high.ts", &["high one"]);
    let mut crit = with_findings(&fx, "b/crit.ts", &["crit one"]);
    crit.findings[0].severity = isonomic_audit_core::types::Severity::Critical;
    crit.findings[0].vuln_slug = "rce".into();
    fx.write(&crit);
    let seen = |s: &StubInvestigator| -> Vec<String> {
        s.revalidate_calls.lock().unwrap().iter().map(|c| c.batch[0].file_path.clone()).collect()
    };

    let stub = Arc::new(StubInvestigator::new());
    let mut o = opts(&fx, Arc::clone(&stub));
    o.min_severity = Some(isonomic_audit_core::types::Severity::High);
    o.limit = Some(1);
    revalidate(o).await.unwrap();
    assert_eq!(seen(&stub), ["b/crit.ts"], "most severe first, then the limit");

    let stub = Arc::new(StubInvestigator::new());
    let mut o = opts(&fx, Arc::clone(&stub));
    o.skip_slugs = vec!["rce".into()];
    o.filter = Some("a/".into());
    revalidate(o).await.unwrap();
    assert_eq!(seen(&stub), ["a/high.ts", "a/low.ts"]);
}

#[tokio::test]
async fn finding_id_only_verdicts_apply() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["finding one", "finding two"]);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        Ok(out(p
            .batch
            .iter()
            .flat_map(|r| r.findings.iter())
            .map(|f| v(f.finding_id.clone(), Verdict::FalsePositive))
            .collect()))
    }));
    let r = revalidate(opts(&fx, stub)).await.unwrap();
    assert_eq!((r.requested, r.revalidated, r.unresolved.len()), (2, 2, 0));
    let after = fx.read("app.ts");
    assert!(
        after
            .findings
            .iter()
            .all(|f| f.revalidation.as_ref().unwrap().verdict == Verdict::FalsePositive)
    );
}

#[tokio::test]
async fn mangled_titles_apply_in_one_call() {
    let fx = setup(&["srv/a.ts", "srv/b.ts"]);
    with_findings(
        &fx,
        "srv/a.ts",
        &[
            "Missing auth on /admin endpoint",
            "SQL injection in search query",
            "Path traversal in file download",
        ],
    );
    with_findings(
        &fx,
        "srv/b.ts",
        &[
            "CSV domain permission bypass",
            "Open redirect via next param",
            "XSS in error page rendering",
        ],
    );
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        let mut o = out(vec![]);
        for r in p.batch {
            for f in &r.findings {
                o.verdicts.push(RevalidateVerdict {
                    file_path: Some(format!("./{}", r.file_path)),
                    title: Some(format!("  `{}`.  ", f.title.to_uppercase())),
                    ..v(None, Verdict::TruePositive)
                });
            }
        }
        Ok(o)
    }));
    let mut o = opts(&fx, Arc::clone(&stub));
    o.batch_size = Some(5);
    let r = revalidate(o).await.unwrap();
    assert_eq!(calls(&stub), 1);
    assert_eq!((r.requested, r.revalidated, r.unresolved.len()), (6, 6, 0));
}

#[tokio::test]
async fn partial_results_then_per_file_and_per_finding_retries() {
    let fx = setup(&["ok.ts", "bad.ts"]);
    with_findings(&fx, "ok.ts", &["good one"]);
    with_findings(&fx, "bad.ts", &["tricky one", "tricky two"]);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        let wanted: Option<HashSet<&String>> =
            p.only_finding_ids.as_ref().map(|v| v.iter().collect());
        let single = p.only_finding_ids.as_ref().is_some_and(|v| v.len() == 1);
        let mut o = out(vec![]);
        for r in p.batch {
            for f in &r.findings {
                let id = f.finding_id.clone().unwrap();
                let want = match &wanted {
                    Some(w) => w.contains(&id),
                    None => f.revalidation.is_none(),
                };
                if !want {
                    continue;
                }
                o.verdicts.push(if r.file_path == "ok.ts" || single {
                    v(Some(id), Verdict::TruePositive)
                } else {
                    RevalidateVerdict {
                        title: Some("unrecognizable rewrite".into()),
                        ..v(Some("item_garbled".into()), Verdict::TruePositive)
                    }
                });
            }
        }
        Ok(o)
    }));
    let mut o = opts(&fx, Arc::clone(&stub));
    o.batch_size = Some(5);
    let r = revalidate(o).await.unwrap();
    let c = stub.revalidate_calls.lock().unwrap().clone();
    assert_eq!(c.len(), 4);
    assert_eq!(c[0].only_finding_ids, None);
    assert_eq!(c[1].only_finding_ids.as_ref().unwrap().len(), 2);
    assert_eq!(c[2].only_finding_ids.as_ref().unwrap().len(), 1);
    assert_eq!(c[3].only_finding_ids.as_ref().unwrap().len(), 1);
    assert_eq!((r.requested, r.revalidated, r.unresolved.len()), (3, 3, 0));
    assert!(fx.read("bad.ts").findings.iter().all(|f| f.revalidation.is_some()));
    assert!(fx.read("ok.ts").findings[0].revalidation.is_some());
}

#[tokio::test]
async fn unresolved_and_artifacts() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["never matched"]);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|_: &RevalidateParams<'_>| {
        let mut o = out(vec![
            v(Some("item_bogus".into()), Verdict::TruePositive),
            v(Some("item_bogus2".into()), Verdict::FalsePositive),
        ]);
        o.raw_responses = vec![RevalidateRawResponse {
            kind: RawResponseKind::Initial,
            prompt: None,
            raw_text: "raw model text".into(),
            parsed_count: None,
        }];
        Ok(o)
    }));
    let r = revalidate(opts(&fx, Arc::clone(&stub))).await.unwrap();
    assert_eq!(r.revalidated, 0);
    assert_eq!(r.unresolved.len(), 1);
    assert_eq!(r.unresolved[0].file_path, "app.ts");
    assert!(r.unresolved[0].finding_id.starts_with("finding_"));
    assert!(fx.read("app.ts").findings[0].revalidation.is_none());
    // One finding alone: the per-file retry ran, the per-finding one did not.
    assert_eq!(calls(&stub), 2);

    let dir = fx.store.root().data_dir(&fx.pid).unwrap().join("revalidation").join(&r.run_id);
    let mut names: Vec<_> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, ["invocation-000.json", "invocation-001.json"]);
    let first: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join(&names[0])).unwrap()).unwrap();
    assert_eq!(first["label"], "initial");
    assert_eq!(first["rawResponses"][0]["rawText"], "raw model text");
    assert_eq!(first["reconciliation"]["unknownVerdicts"].as_array().unwrap().len(), 2);
    assert_eq!(first["unresolvedFindingIds"].as_array().unwrap().len(), 1);
    assert_eq!(first["requested"][0]["alias"], "F1");
}

#[tokio::test]
async fn idempotent_across_restart() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["a", "b"]);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        Ok(out(p
            .batch
            .iter()
            .flat_map(|r| r.findings.iter())
            .filter(|f| f.revalidation.is_none())
            .map(|f| v(f.finding_id.clone(), Verdict::TruePositive))
            .collect()))
    }));
    let first = revalidate(opts(&fx, Arc::clone(&stub))).await.unwrap();
    assert_eq!(first.revalidated, 2);
    let after = fx.read("app.ts");
    let second = revalidate(opts(&fx, Arc::clone(&stub))).await.unwrap();
    assert_eq!((second.requested, second.revalidated, second.unresolved.len()), (0, 0, 0));
    assert_eq!(calls(&stub), 1);
    assert_eq!(fx.read("app.ts"), after);
}

#[tokio::test]
async fn accepted_risk_survives_force() {
    let fx = setup(&["app.ts"]);
    let mut r = with_findings(&fx, "app.ts", &["accepted thing"]);
    r.findings[0].revalidation = Some(rev(Verdict::AcceptedRisk, "manual"));
    fx.write(&r);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        Ok(out(p
            .batch
            .iter()
            .flat_map(|r| r.findings.iter())
            .map(|f| v(f.finding_id.clone(), Verdict::FalsePositive))
            .collect()))
    }));
    let mut o = opts(&fx, stub);
    o.force = true;
    let out = revalidate(o).await.unwrap();
    assert!(out.unresolved.is_empty());
    let rv = fx.read("app.ts").findings[0].revalidation.clone().unwrap();
    assert_eq!(rv.verdict, Verdict::AcceptedRisk);
    assert_eq!(rv.reasoning, "team decision");
}

#[tokio::test]
async fn adjusted_severity_and_missing_root() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["one"]);
    let stub = Arc::new(StubInvestigator::new().with_revalidate(|p: &RevalidateParams<'_>| {
        let id = p.batch[0].findings[0].finding_id.clone();
        Ok(out(vec![RevalidateVerdict {
            adjusted_severity: Some(isonomic_audit_core::types::Severity::Critical),
            ..v(id, Verdict::TruePositive)
        }]))
    }));
    revalidate(opts(&fx, Arc::clone(&stub))).await.unwrap();
    let f = &fx.read("app.ts").findings[0];
    assert_eq!(f.severity, isonomic_audit_core::types::Severity::Critical);
    assert_eq!(
        f.revalidation.as_ref().unwrap().adjusted_severity,
        Some(isonomic_audit_core::types::Severity::Critical)
    );

    let mut o = opts(&fx, stub);
    o.root_override = Some(fx.root().join("nope"));
    let err = revalidate(o).await.unwrap_err().to_string();
    assert!(err.starts_with("Project root does not exist"), "{err}");
}

#[tokio::test]
async fn concurrent_batches_all_apply() {
    let paths: Vec<String> = (0..6).map(|i| format!("d{i}/f.ts")).collect();
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let fx = setup(&refs);
    for p in &refs {
        with_findings(&fx, p, &["one", "two"]);
    }
    let stub = Arc::new(StubInvestigator::new());
    let mut o = opts(&fx, Arc::clone(&stub));
    o.concurrency = Some(3);
    let r = revalidate(o).await.unwrap();
    assert_eq!((r.requested, r.revalidated, calls(&stub)), (12, 12, 6));
    let meta = fx.store.read_run_meta(&fx.pid, &r.run_id).unwrap();
    assert_eq!(meta.stats.true_positives, Some(Num::from(12u32)));
}
