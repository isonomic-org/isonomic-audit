// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Lens passes in `process` (spec 5.10, section 9 "lenses"): selection by
//! tech and by the lenses setting, the lens name in `modelConfig`, lens
//! runs that add findings without losing any, failures and budget stops
//! between passes, a failed pass retried under the same reinvestigate
//! marker, a takeover during a pass, and duplicates across lenses ending
//! as duplicate verdicts.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::{Fixture, empty_results, setup};
use isonomic_audit_agent::prompt::Lens;
use isonomic_audit_core::config::LensScope;
use isonomic_audit_core::registry::{
    BatchMeta, InvestigateError, InvestigateOutput, InvestigateParams, InvestigateResult,
    RevalidateOutput, RevalidateVerdict,
};
use isonomic_audit_core::types::{FileStatus, Finding, Verdict};
use isonomic_audit_core::{FileRecord, Num};
use isonomic_audit_pipeline::{
    ProcessParams, Reinvestigate, RevalidateOptions, process, revalidate,
};
use isonomic_audit_scanner::tech::{DetectedTech, write_tech_json};
use isonomic_audit_testkit::stub::{StubInvestigator, stub_finding};

fn lens(name: &str, tags: &[&str], languages: &[&str]) -> Lens {
    Lens {
        name: name.into(),
        title: format!("{name} title"),
        tags: tags.iter().map(|s| (*s).into()).collect(),
        languages: languages.iter().map(|s| (*s).into()).collect(),
        requires: vec![],
        prompt: format!("Look only at {name}."),
    }
}

fn tags(fx: &Fixture, tags: &[&str]) {
    let tech = DetectedTech {
        tags: tags.iter().map(|s| (*s).into()).collect(),
        sentinels: vec![],
        detected_at: "2026-01-01T00:00:00.000Z".into(),
        root_path: fx.root().display().to_string(),
    };
    write_tech_json(fx.store.root(), &fx.pid, &tech).unwrap();
}

fn params(fx: &Fixture, stub: &Arc<StubInvestigator>, scope: LensScope) -> ProcessParams {
    let mut p = fx.params(stub.clone());
    p.lenses = scope;
    p.lens_catalog = vec![lens("sol-flow", &["solidity"], &["solidity"]), lens("any", &[], &[])];
    p
}

/// `(lens or "", file)` for every call, in order.
fn passes(stub: &StubInvestigator) -> Vec<(String, String)> {
    let calls = stub.investigate_calls.lock().unwrap();
    calls
        .iter()
        .flat_map(|c| {
            let lens = c.config.get("lens").and_then(|v| v.as_str()).unwrap_or("").to_owned();
            c.batch.iter().map(move |r| (lens.clone(), r.file_path.clone()))
        })
        .collect()
}

fn pair(l: &str, f: &str) -> (String, String) {
    (l.to_owned(), f.to_owned())
}

#[tokio::test]
async fn none_runs_the_default_pass_only() {
    let fx = setup(&["a.sol"]);
    fx.add(&["a.sol"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new());
    let out = process(params(&fx, &stub, LensScope::None)).await.unwrap();
    assert_eq!(passes(&stub), [pair("", "a.sol")]);
    assert_eq!((out.analysis_count, out.lens_pass_count), (1, 0));
    assert!(fx.read("a.sol").analysis_history[0].model_config.get("lens").is_none());
}

#[tokio::test]
async fn all_selects_lenses_by_tag_and_language() {
    let fx = setup(&["a.sol", "b.ts"]);
    fx.add(&["a.sol", "b.ts"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new());
    let out = process(params(&fx, &stub, LensScope::All)).await.unwrap();
    let mut got = passes(&stub);
    got.sort();
    let want = [
        pair("", "a.sol"),
        pair("", "b.ts"),
        pair("any", "a.sol"),
        pair("any", "b.ts"),
        pair("sol-flow", "a.sol"),
    ];
    assert_eq!(got, want);
    assert_eq!((out.analysis_count, out.lens_pass_count), (2, 3));

    // Without the project tag the Solidity lens never runs.
    let fx = setup(&["a.sol"]);
    fx.add(&["a.sol"]);
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, LensScope::All)).await.unwrap();
    assert_eq!(passes(&stub), [pair("", "a.sol"), pair("any", "a.sol")]);
}

/// The built-in Solidity set: a `.sol` file in a project without the
/// `solidity` tag gets no lens; with it, the twelve and units and decimals.
#[tokio::test]
async fn builtin_solidity_lenses_need_the_project_tag() {
    let fx = setup(&["a.sol"]);
    fx.add(&["a.sol"]);
    tags(&fx, &["rust"]);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, LensScope::All);
    p.lens_catalog = isonomic_audit_agent::prompt::builtin_lenses().to_vec();
    process(p).await.unwrap();
    assert_eq!(passes(&stub), [pair("", "a.sol")]);

    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, LensScope::All);
    p.lens_catalog = isonomic_audit_agent::prompt::builtin_lenses().to_vec();
    p.reinvestigate = isonomic_audit_pipeline::Reinvestigate::All;
    process(p).await.unwrap();
    let got = passes(&stub);
    // The default pass, C5's twelve and the units lens; the others need
    // an ERC-20 call, spec documents or a diff.
    assert_eq!(got.len(), 14);
    assert!(got[1..].iter().all(|(l, f)| l.starts_with("sol-") && f == "a.sol"));
}

#[tokio::test]
async fn changed_means_the_direct_mode_file_list() {
    let fx = setup(&["a.sol", "b.sol"]);
    fx.add(&["a.sol", "b.sol"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, LensScope::Changed);
    p.file_paths = Some(vec!["a.sol".into()]);
    process(p).await.unwrap();
    assert_eq!(passes(&stub), [pair("", "a.sol"), pair("sol-flow", "a.sol"), pair("any", "a.sol")]);

    // A standard run has no change set.
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, LensScope::Changed);
    p.reinvestigate = isonomic_audit_pipeline::Reinvestigate::All;
    process(p).await.unwrap();
    assert!(passes(&stub).iter().all(|(l, _)| l.is_empty()));
}

/// The default pass reports the stub finding; each lens pass reports it
/// again plus one finding of its own.
fn lens_findings(p: &InvestigateParams<'_>) -> Result<InvestigateOutput, InvestigateError> {
    let lens = p.config.get("lens").and_then(|v| v.as_str()).map(str::to_owned);
    Ok(InvestigateOutput {
        results: p
            .batch
            .iter()
            .map(|r| {
                let mut findings: Vec<Finding> = stub_finding(r).into_iter().collect();
                if let Some(l) = &lens {
                    let mut own = findings[0].clone();
                    own.title = format!("seen through {l}");
                    findings.push(own);
                }
                InvestigateResult { file_path: r.file_path.clone(), findings }
            })
            .collect(),
        meta: BatchMeta {
            duration_ms: 1.0,
            usage: Some(common::usage(1, 1, 0, 0)),
            ..Default::default()
        },
    })
}

#[tokio::test]
async fn lens_runs_add_findings_and_record_the_lens() {
    let fx = setup(&["a.sol"]);
    fx.add(&["a.sol"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(lens_findings));
    let out = process(params(&fx, &stub, LensScope::All)).await.unwrap();
    let rec = fx.read("a.sol");
    let titles: Vec<&str> = rec.findings.iter().map(|f| f.title.as_str()).collect();
    assert_eq!(titles, ["stub finding for a.sol", "seen through sol-flow", "seen through any"]);
    assert!(rec.findings.iter().all(|f| f.produced_by_run_id.as_deref() == Some(&*out.run_id)));
    assert_eq!(rec.status, FileStatus::Analyzed);
    assert!(rec.locked_by_run_id.is_none());
    let lenses: Vec<Option<&str>> = rec
        .analysis_history
        .iter()
        .map(|h| h.model_config.get("lens").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(lenses, [None, Some("sol-flow"), Some("any")]);
    let counts: Vec<Num> = rec.analysis_history.iter().map(|h| h.finding_count).collect();
    assert_eq!(counts, [Num::from(1u32), Num::from(1u32), Num::from(1u32)]);
    for h in &rec.analysis_history {
        assert_eq!(h.model_config["promptVersion"], "r1-895e0bc6.isonomic-9");
    }
    assert_eq!((out.analysis_count, out.lens_pass_count, out.finding_count), (1, 2, 3));
    let meta = fx.store.read_run_meta(&fx.pid, &out.run_id).unwrap();
    assert_eq!(meta.stats.files_processed, Some(Num::from(1u32)));
    assert_eq!(meta.stats.findings_count, Some(Num::from(3u32)));
    assert_eq!(meta.stats.total_input_tokens, Some(Num::from(3u32)));

    // Each lens prompt is the default prompt with the fragment appended.
    let prompts: Vec<String> =
        stub.investigate_calls.lock().unwrap().iter().map(|c| c.prompt_template.clone()).collect();
    let base = &prompts[0];
    // (with the file's context between them).
    assert!(prompts[1].starts_with(&format!("{base}\n\n## Function context\n\n")));
    assert!(prompts[1].contains("### `a.sol`\n\n```markdown\nstub context for a.sol\n```"));
    assert!(prompts[1].ends_with("\n\n## Lens: sol-flow title\n\nLook only at sol-flow."));
    assert!(!base.contains("## Lens:"));

    // A second run loses nothing and adds nothing new.
    let stub = Arc::new(StubInvestigator::new().with_investigate(lens_findings));
    let mut p = params(&fx, &stub, LensScope::All);
    p.reinvestigate = isonomic_audit_pipeline::Reinvestigate::All;
    let again = process(p).await.unwrap();
    let rec = fx.read("a.sol");
    assert_eq!(rec.findings.len(), 3);
    assert_eq!(rec.analysis_history.len(), 6);
    assert_eq!(again.finding_count, 0);
}

#[tokio::test]
async fn a_failed_lens_pass_keeps_findings_and_marks_the_file_error() {
    let fx = setup(&["a.sol"]);
    fx.add(&["a.sol"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(|p| {
        if p.config.contains_key("lens") {
            return Err(InvestigateError::Failed("lens broke".into()));
        }
        lens_findings(p)
    }));
    let out = process(params(&fx, &stub, LensScope::All)).await.unwrap();
    assert_eq!(out.error_batch_count, 1);
    let rec = fx.read("a.sol");
    assert_eq!(rec.status, FileStatus::Error);
    assert!(rec.locked_by_run_id.is_none());
    assert_eq!(rec.findings.len(), 1, "the default pass's finding is kept");
    assert_eq!(rec.analysis_history.len(), 1);
    assert_eq!(passes(&stub), [pair("", "a.sol"), pair("sol-flow", "a.sol")]);
}

#[tokio::test]
async fn a_budget_stop_runs_no_further_lens_pass() {
    let fx = setup(&["a.sol"]);
    fx.add(&["a.sol"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(lens_findings));
    let mut p = params(&fx, &stub, LensScope::All);
    p.budgets.max_tokens = Some(2);
    let out = process(p).await.unwrap();
    assert_eq!(passes(&stub), [pair("", "a.sol")]);
    assert_eq!(
        out.stopped,
        Some(isonomic_audit_pipeline::StopReason::Tokens { limit: 2, used: 2 })
    );
    let rec = fx.read("a.sol");
    assert_eq!(rec.status, FileStatus::Error, "its review is incomplete");
    assert_eq!(rec.findings.len(), 1);
}

#[tokio::test]
async fn duplicates_across_lenses_end_as_duplicate_verdicts() {
    let fx = setup(&["a.sol"]);
    fx.add(&["a.sol"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(lens_findings));
    let mut p = params(&fx, &stub, LensScope::All);
    p.lens_catalog.truncate(1);
    process(p).await.unwrap();

    // The lens finding is the same issue as the default pass's.
    let judge = StubInvestigator::new().with_revalidate(|p| {
        let verdict = |title: &str, v: Verdict, dup: Option<&str>| RevalidateVerdict {
            finding_id: None,
            file_path: Some(p.batch[0].file_path.clone()),
            title: Some(title.into()),
            verdict: v,
            reasoning: "r".into(),
            adjusted_severity: None,
            duplicate_of: dup.map(Into::into),
        };
        Ok(RevalidateOutput {
            verdicts: vec![
                verdict("stub finding for a.sol", Verdict::TruePositive, None),
                verdict(
                    "seen through sol-flow",
                    Verdict::Duplicate,
                    Some("stub finding for a.sol"),
                ),
            ],
            meta: BatchMeta { duration_ms: 1.0, ..Default::default() },
            ..Default::default()
        })
    });
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, Arc::new(judge));
    o.concurrency = Some(1);
    let r = revalidate(o).await.unwrap();
    assert_eq!((r.true_positives, r.duplicates, r.duplicates_rejected), (1, 1, 0));
    let rec = fx.read("a.sol");
    let dupe = rec.findings[1].revalidation.as_ref().unwrap();
    assert_eq!(dupe.verdict, Verdict::Duplicate);
    assert_eq!(dupe.duplicate_of, rec.findings[0].finding_id);
}

#[tokio::test]
async fn a_failed_lens_pass_is_retried_under_the_same_marker() {
    let fx = setup(&["a.ts"]);
    fx.add(&["a.ts"]);
    let stub = Arc::new(StubInvestigator::new().with_investigate(|p| {
        if p.config.contains_key("lens") {
            return Err(InvestigateError::Failed("lens broke".into()));
        }
        lens_findings(p)
    }));
    let mut p = params(&fx, &stub, LensScope::All);
    p.reinvestigate = Reinvestigate::Marker(7);
    let out = process(p).await.unwrap();
    assert_eq!(out.error_batch_count, 1);
    let rec = fx.read("a.ts");
    assert_eq!(rec.status, FileStatus::Error);
    assert!(rec.analysis_history.iter().all(|h| h.reinvestigate_marker.is_none()));

    let stub = Arc::new(StubInvestigator::new().with_investigate(lens_findings));
    let mut p = params(&fx, &stub, LensScope::All);
    p.reinvestigate = Reinvestigate::Marker(7);
    process(p).await.unwrap();
    assert_eq!(passes(&stub), [pair("", "a.ts"), pair("any", "a.ts")]);
    let rec = fx.read("a.ts");
    assert_eq!(rec.status, FileStatus::Analyzed);
    let marked = rec.analysis_history.iter().filter(|h| h.reinvestigate_marker.is_some()).count();
    assert_eq!(marked, 2, "both passes of the finished run carry the marker");

    // Done in wave 7 now: the same marker takes nothing.
    let stub = Arc::new(StubInvestigator::new().with_investigate(lens_findings));
    let mut p = params(&fx, &stub, LensScope::All);
    p.reinvestigate = Reinvestigate::Marker(7);
    process(p).await.unwrap();
    assert!(passes(&stub).is_empty());
}

/// Another run takes `a.ts` over while the first pass runs.
async fn taken_over(scope: LensScope) -> (FileRecord, usize) {
    let fx = setup(&["a.ts"]);
    fx.add(&["a.ts"]);
    let (store, pid) = (fx.store.clone(), fx.pid.clone());
    let n = Arc::new(AtomicUsize::new(0));
    let stub = Arc::new(StubInvestigator::new().with_investigate_async(move |batch, _| {
        let (store, pid, n) = (store.clone(), pid.clone(), n.clone());
        Box::pin(async move {
            if n.fetch_add(1, Ordering::SeqCst) == 0 {
                let mut r = store.read_file_record(&pid, "a.ts").unwrap().unwrap();
                r.locked_by_run_id = Some("20260101000000-00000000000f00d0".into());
                store.write_file_record(&r).unwrap();
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            Ok(empty_results(&batch, BatchMeta::default()))
        })
    }));
    let mut p = params(&fx, &stub, scope);
    p.heartbeat = Duration::from_millis(20);
    process(p).await.unwrap();
    let calls = stub.investigate_calls.lock().unwrap().len();
    (fx.read("a.ts"), calls)
}

#[tokio::test]
async fn a_takeover_during_a_pass_ends_the_same_with_or_without_lenses() {
    let (none, none_calls) = taken_over(LensScope::None).await;
    let (all, all_calls) = taken_over(LensScope::All).await;
    assert_eq!((none_calls, all_calls), (1, 1), "a taken-over file gets no lens pass");
    assert_eq!(none.status, all.status);
    assert_eq!(none.locked_by_run_id, all.locked_by_run_id);
    assert_ne!(all.status, FileStatus::Processing, "not left claimed by this run");
}
