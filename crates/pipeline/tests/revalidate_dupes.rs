// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's "revalidate() duplicate verdict" tests and the alias and
//! finding-ID `duplicateOf` cases.

mod common;

use std::sync::Arc;

use common::{Fixture, setup};
use isonomic_audit_core::registry::{
    BatchMeta, RevalidateOutput, RevalidateParams, RevalidateVerdict,
};
use isonomic_audit_core::types::{FileRecord, FileStatus, Finding, Revalidation, Verdict};
use isonomic_audit_pipeline::{RevalidateOptions, RevalidateOutcome, revalidate};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::json;

fn with_findings(fx: &Fixture, path: &str, titles: &[&str]) -> FileRecord {
    let mut r = fx.pending(path);
    r.status = FileStatus::Analyzed;
    r.findings = titles
        .iter()
        .map(|t| {
            serde_json::from_value::<Finding>(json!({"severity": "HIGH", "vulnSlug": "auth-bypass",
                "title": t, "description": "d", "lineNumbers": [1], "recommendation": "x",
                "confidence": "high"}))
            .unwrap()
        })
        .collect();
    fx.write(&r);
    r
}

/// `(title, verdict, duplicateOf)`, matched by path and title.
type Spec = (&'static str, Verdict, Option<&'static str>);

fn by_title(
    spec: &'static [Spec],
) -> impl Fn(
    &RevalidateParams<'_>,
) -> Result<RevalidateOutput, isonomic_audit_core::registry::InvestigateError>
+ Send
+ Sync {
    move |_p| {
        Ok(RevalidateOutput {
            verdicts: spec
                .iter()
                .map(|(t, verdict, dup)| RevalidateVerdict {
                    finding_id: None,
                    file_path: Some("app.ts".into()),
                    title: Some((*t).into()),
                    verdict: *verdict,
                    reasoning: "r".into(),
                    adjusted_severity: None,
                    duplicate_of: dup.map(Into::into),
                })
                .collect(),
            meta: BatchMeta { duration_ms: 1.0, ..Default::default() },
            ..Default::default()
        })
    }
}

async fn run(fx: &Fixture, stub: StubInvestigator) -> RevalidateOutcome {
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, Arc::new(stub));
    o.concurrency = Some(1);
    revalidate(o).await.unwrap()
}

fn get<'a>(r: &'a FileRecord, title: &str) -> &'a Finding {
    r.findings.iter().find(|f| f.title == title).unwrap()
}

fn verdict(r: &FileRecord, title: &str) -> Option<Verdict> {
    get(r, title).revalidation.as_ref().map(|v| v.verdict)
}

#[tokio::test]
async fn dupe_of_fresh_primary_in_same_batch() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["primary issue", "dupe of primary"]);
    const S: &[Spec] = &[
        ("primary issue", Verdict::TruePositive, None),
        ("dupe of primary", Verdict::Duplicate, Some("primary issue")),
    ];
    let r = run(&fx, StubInvestigator::new().with_revalidate(by_title(S))).await;
    let rec = fx.read("app.ts");
    let primary = get(&rec, "primary issue");
    assert_eq!(verdict(&rec, "primary issue"), Some(Verdict::TruePositive));
    let dupe = get(&rec, "dupe of primary").revalidation.as_ref().unwrap();
    assert_eq!(dupe.verdict, Verdict::Duplicate);
    assert_eq!(dupe.duplicate_of, primary.finding_id);
    assert_eq!((r.true_positives, r.duplicates, r.duplicates_rejected), (1, 1, 0));
}

#[tokio::test]
async fn dupe_of_primary_from_prior_run() {
    let fx = setup(&["app.ts"]);
    let mut rec = with_findings(&fx, "app.ts", &["primary issue", "new dupe"]);
    rec.findings[0].revalidation = Some(
        serde_json::from_value::<Revalidation>(
            json!({"verdict": "true-positive", "reasoning": "prior",
            "revalidatedAt": "2026-01-01T00:00:00.000Z", "runId": "earlier", "model": "stub"}),
        )
        .unwrap(),
    );
    fx.write(&rec);
    const S: &[Spec] = &[("new dupe", Verdict::Duplicate, Some("primary issue"))];
    let stub = StubInvestigator::new().with_revalidate(by_title(S));
    let r = run(&fx, stub).await;
    let after = fx.read("app.ts");
    let dupe = get(&after, "new dupe").revalidation.as_ref().unwrap();
    assert_eq!(dupe.duplicate_of, get(&after, "primary issue").finding_id);
    assert_eq!((r.duplicates, r.duplicates_rejected), (1, 0));
}

#[tokio::test]
async fn rejects_dupe_of_ghost() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["the only one"]);
    const S: &[Spec] = &[("the only one", Verdict::Duplicate, Some("nonexistent"))];
    let r = run(&fx, StubInvestigator::new().with_revalidate(by_title(S))).await;
    assert!(fx.read("app.ts").findings[0].revalidation.is_none());
    assert_eq!((r.duplicates, r.duplicates_rejected, r.unresolved.len()), (0, 1, 1));
}

#[tokio::test]
async fn rejects_all_dupe_group() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["a", "b"]);
    const S: &[Spec] =
        &[("a", Verdict::Duplicate, Some("b")), ("b", Verdict::Duplicate, Some("a"))];
    let r = run(&fx, StubInvestigator::new().with_revalidate(by_title(S))).await;
    assert!(fx.read("app.ts").findings.iter().all(|f| f.revalidation.is_none()));
    assert_eq!((r.duplicates, r.duplicates_rejected), (0, 2));
}

#[tokio::test]
async fn rejects_missing_and_self_reference() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["self", "blank"]);
    const S: &[Spec] =
        &[("self", Verdict::Duplicate, Some("self")), ("blank", Verdict::Duplicate, None)];
    let r = run(&fx, StubInvestigator::new().with_revalidate(by_title(S))).await;
    assert!(fx.read("app.ts").findings.iter().all(|f| f.revalidation.is_none()));
    assert_eq!(r.duplicates_rejected, 2);
}

#[tokio::test]
async fn many_dupes_one_primary() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["primary", "d1", "d2"]);
    const S: &[Spec] = &[
        ("primary", Verdict::FalsePositive, None),
        ("d1", Verdict::Duplicate, Some("primary")),
        ("d2", Verdict::Duplicate, Some("primary")),
    ];
    let r = run(&fx, StubInvestigator::new().with_revalidate(by_title(S))).await;
    let after = fx.read("app.ts");
    assert_eq!(verdict(&after, "primary"), Some(Verdict::FalsePositive));
    assert_eq!(verdict(&after, "d1"), Some(Verdict::Duplicate));
    assert_eq!(verdict(&after, "d2"), Some(Verdict::Duplicate));
    assert_eq!((r.duplicates, r.duplicates_rejected, r.false_positives), (2, 0, 1));
}

fn by_id(
    f: impl Fn(&FileRecord) -> Vec<(Option<String>, Verdict, Option<String>)> + Send + Sync + 'static,
) -> StubInvestigator {
    StubInvestigator::new().with_revalidate(move |p: &RevalidateParams<'_>| {
        Ok(RevalidateOutput {
            verdicts: f(&p.batch[0])
                .into_iter()
                .map(|(id, verdict, dup)| RevalidateVerdict {
                    finding_id: id,
                    file_path: None,
                    title: None,
                    verdict,
                    reasoning: "r".into(),
                    adjusted_severity: None,
                    duplicate_of: dup,
                })
                .collect(),
            meta: BatchMeta { duration_ms: 1.0, ..Default::default() },
            ..Default::default()
        })
    })
}

#[tokio::test]
async fn aliases_including_duplicate_of() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["first thing", "second thing", "third thing"]);
    let s = |x: &str| Some(x.to_owned());
    let stub = by_id(move |_| {
        vec![
            (s("F1"), Verdict::TruePositive, None),
            (s("#2"), Verdict::FalsePositive, None),
            (s("f3"), Verdict::Duplicate, s("F1")),
        ]
    });
    let r = run(&fx, stub).await;
    assert_eq!((r.revalidated, r.duplicates, r.unresolved.len()), (3, 1, 0));
    let after = fx.read("app.ts");
    assert_eq!(verdict(&after, "second thing"), Some(Verdict::FalsePositive));
    let third = get(&after, "third thing").revalidation.as_ref().unwrap();
    assert_eq!(third.duplicate_of, get(&after, "first thing").finding_id);
}

#[tokio::test]
async fn duplicate_of_by_finding_id() {
    let fx = setup(&["app.ts"]);
    with_findings(&fx, "app.ts", &["the primary", "the dupe"]);
    let stub = by_id(|r| {
        let (p, d) = (r.findings[0].finding_id.clone(), r.findings[1].finding_id.clone());
        vec![(p.clone(), Verdict::TruePositive, None), (d, Verdict::Duplicate, p)]
    });
    let r = run(&fx, stub).await;
    assert_eq!((r.duplicates, r.unresolved.len()), (1, 0));
    let after = fx.read("app.ts");
    let dupe = get(&after, "the dupe").revalidation.as_ref().unwrap();
    assert_eq!(dupe.duplicate_of, get(&after, "the primary").finding_id);
}
