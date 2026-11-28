// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `reconcile.test.ts`: normalisation, reconciliation,
//! duplicate references, the id-repair loop and short aliases.

use std::collections::VecDeque;

use isonomic_audit_agent::prompt::build_revalidate_prompt;
use isonomic_audit_agent::reconcile::{
    ExpectedFinding, MatchedBy, alias_map, expected_findings, normalize_alias_ref, normalize_path,
    normalize_title, reconcile, resolve_duplicate_ref,
};
use isonomic_audit_agent::revalidate::{FollowUp, MAX_ID_REPAIRS, run_id_repair_loop};
use isonomic_audit_core::registry::{InvestigateError, RawResponseKind, RevalidateVerdict};
use isonomic_audit_core::types::{FileRecord, Verdict};
use serde_json::json;

fn exp(id: &str, path: &str, title: &str) -> ExpectedFinding {
    ExpectedFinding {
        finding_id: id.into(),
        file_path: path.into(),
        title: title.into(),
        alias: String::new(),
    }
}

fn aliased() -> Vec<ExpectedFinding> {
    let mut v = vec![
        exp("finding_aaa", "src/a.ts", "one"),
        exp("finding_bbb", "src/a.ts", "two"),
        exp("finding_ccc", "src/b.ts", "three"),
    ];
    for (i, e) in v.iter_mut().enumerate() {
        e.alias = format!("F{}", i + 1);
    }
    v
}

fn v() -> RevalidateVerdict {
    RevalidateVerdict {
        finding_id: None,
        file_path: None,
        title: None,
        verdict: Verdict::TruePositive,
        reasoning: "r".into(),
        adjusted_severity: None,
        duplicate_of: None,
    }
}
fn by_id(id: &str) -> RevalidateVerdict {
    RevalidateVerdict { finding_id: Some(id.into()), ..v() }
}
fn by_title(path: Option<&str>, title: &str) -> RevalidateVerdict {
    RevalidateVerdict { file_path: path.map(Into::into), title: Some(title.into()), ..v() }
}

fn mk(path: &str, findings: &[(&str, Option<&str>)]) -> FileRecord {
    let fs: Vec<_> = findings
        .iter()
        .map(|(t, id)| {
            let mut f = json!({"severity": "HIGH", "vulnSlug": "s", "title": t, "description": "d",
                "lineNumbers": [1], "recommendation": "r", "confidence": "high"});
            if let Some(id) = id {
                f["findingId"] = json!(id);
            }
            f
        })
        .collect();
    serde_json::from_value(json!({"filePath": path, "projectId": "p", "candidates": [],
        "lastScannedAt": "", "lastScannedRunId": "", "fileHash": "", "findings": fs,
        "analysisHistory": [], "status": "analyzed"}))
    .unwrap()
}

#[test]
fn normalisation() {
    assert_eq!(normalize_title("  `SQL   Injection` in *login*!  "), "sql injection in login");
    assert_eq!(normalize_title("SQL Injection"), normalize_title("sql injection"));
    assert_eq!(normalize_title("“Smart quotes”"), "smart quotes");
    assert_eq!(normalize_title("ﬁle upload"), "file upload");
    assert_eq!(normalize_path("./src/app.ts"), "src/app.ts");
    assert_eq!(normalize_path("src\\app.ts"), "src/app.ts");
}

fn three() -> Vec<ExpectedFinding> {
    vec![
        exp("finding_aaa", "src/a.ts", "Missing auth on /admin"),
        exp("finding_bbb", "src/a.ts", "SQL injection in search"),
        exp("finding_ccc", "src/b.ts", "Open redirect"),
    ]
}

#[test]
fn matches_by_finding_id_despite_noise() {
    let r = reconcile(
        &three(),
        &[RevalidateVerdict {
            title: Some("completely rewritten title".into()),
            ..by_id("finding_bbb")
        }],
    );
    assert_eq!(r.matches.len(), 1);
    assert_eq!(r.matches[0].expected.finding_id, "finding_bbb");
    assert_eq!(r.matches[0].matched_by, MatchedBy::FindingId);
    let missing: Vec<_> = r.missing.iter().map(|e| e.finding_id.as_str()).collect();
    assert_eq!(missing, ["finding_aaa", "finding_ccc"]);
    assert!(r.unknown.is_empty());
}

#[test]
fn matches_exact_and_normalised_titles() {
    let r = reconcile(&three(), &[by_title(Some("src/a.ts"), "Missing auth on /admin")]);
    assert_eq!(r.matches[0].expected.finding_id, "finding_aaa");
    assert_eq!(r.matches[0].matched_by, MatchedBy::ExactTitle);
    let r = reconcile(&three(), &[by_title(Some("./src\\a.ts"), "  `missing  AUTH` on /admin.  ")]);
    assert_eq!(r.matches[0].expected.finding_id, "finding_aaa");
    assert_eq!(r.matches[0].matched_by, MatchedBy::NormalizedTitle);
}

#[test]
fn valid_id_beats_wrong_title() {
    let r = reconcile(
        &three(),
        &[RevalidateVerdict {
            file_path: Some("src/a.ts".into()),
            title: Some("totally wrong".into()),
            ..by_id("finding_ccc")
        }],
    );
    assert_eq!(r.matches[0].expected.finding_id, "finding_ccc");
    assert_eq!(r.matches[0].matched_by, MatchedBy::FindingId);
}

#[test]
fn unique_remainder_only_one_to_one() {
    let r = reconcile(
        &three(),
        &[
            by_id("finding_aaa"),
            by_id("finding_bbb"),
            by_title(None, "some paraphrased redirect thing"),
        ],
    );
    assert_eq!(r.matches.len(), 3);
    let m = r.matches.iter().find(|m| m.expected.finding_id == "finding_ccc").unwrap();
    assert_eq!(m.matched_by, MatchedBy::UniqueRemainder);
    assert!(r.missing.is_empty());

    let r = reconcile(&three(), &[by_title(None, "who knows")]);
    assert!(r.matches.is_empty());
    assert_eq!(r.missing.len(), 3);
    assert_eq!(r.unknown.len(), 1);
}

#[test]
fn ambiguous_never_guesses() {
    let e = vec![
        exp("finding_x", "src/a.ts", "SQL Injection"),
        exp("finding_y", "src/a.ts", "sql injection"),
        exp("finding_z", "src/a.ts", "other thing"),
    ];
    let r = reconcile(&e, &[by_title(Some("src/a.ts"), "SQL INJECTION!")]);
    assert!(r.matches.is_empty());
    assert_eq!(r.ambiguous.len(), 1);
    assert_eq!(r.missing.len(), 3);
}

#[test]
fn first_match_wins() {
    let r = reconcile(
        &three(),
        &[
            by_id("finding_aaa"),
            RevalidateVerdict { verdict: Verdict::FalsePositive, ..by_id("finding_aaa") },
        ],
    );
    assert_eq!(r.matches.len(), 1);
    assert_eq!(r.matches[0].verdict.verdict, Verdict::TruePositive);
}

#[test]
fn duplicate_refs() {
    let none = Default::default();
    let b = [mk("a.ts", &[("Primary Thing", Some("finding_p"))])];
    for r in ["finding_p", "Primary Thing", "`primary thing`"] {
        assert_eq!(resolve_duplicate_ref(r, 0, &b, false, &none), Some((0, 0)), "{r}");
    }
    assert_eq!(resolve_duplicate_ref("nope", 0, &b, false, &none), None);

    let b = [mk("a.ts", &[("Same Title", Some("finding_1")), ("same title", Some("finding_2"))])];
    assert_eq!(resolve_duplicate_ref("SAME TITLE", 0, &b, false, &none), None);

    let b = [
        mk("a.ts", &[("dupe", Some("finding_d"))]),
        mk("b.ts", &[("the primary", Some("finding_p"))]),
    ];
    assert_eq!(resolve_duplicate_ref("finding_p", 0, &b, false, &none), None);
    assert_eq!(resolve_duplicate_ref("finding_p", 0, &b, true, &none), Some((1, 0)));
}

/// Scripted follow-up answers; `None` is a failed call.
struct Script {
    answers: VecDeque<Option<String>>,
    prompts: Vec<String>,
}

impl Script {
    fn new(answers: Vec<Option<String>>) -> Self {
        Script { answers: answers.into(), prompts: vec![] }
    }
    fn repeat(answer: &str) -> Self {
        Script::new(vec![Some(answer.into()); 8])
    }
}

impl FollowUp for Script {
    async fn follow_up(&mut self, prompt: &str) -> Result<Option<String>, InvestigateError> {
        self.prompts.push(prompt.to_owned());
        Ok(self.answers.pop_front().flatten())
    }
}

fn simple() -> Vec<ExpectedFinding> {
    vec![
        exp("finding_aaa", "a.ts", "one"),
        exp("finding_bbb", "a.ts", "two"),
        exp("finding_ccc", "b.ts", "three"),
    ]
}

async fn repair(
    verdicts: Vec<RevalidateVerdict>,
    s: Option<&mut Script>,
) -> isonomic_audit_agent::revalidate::IdRepairOutcome {
    run_id_repair_loop(&simple(), verdicts, "raw-initial", s, MAX_ID_REPAIRS, &|_| {})
        .await
        .unwrap()
}

#[tokio::test]
async fn repair_skipped_when_complete() {
    let mut s = Script::repeat("[]");
    let all = simple().iter().map(|e| by_id(&e.finding_id)).collect();
    let out = repair(all, Some(&mut s)).await;
    assert!(s.prompts.is_empty());
    assert_eq!(out.repair_attempts, 0);
    assert_eq!(out.verdicts.len(), 3);
}

#[tokio::test]
async fn repair_asks_for_missing_and_merges() {
    let answer = json!([
        {"findingId": "finding_bbb", "verdict": "false-positive", "reasoning": "fp"},
        {"findingId": "finding_ccc", "verdict": "fixed", "reasoning": "gone"}
    ]);
    let mut s = Script::new(vec![Some(answer.to_string())]);
    let mangled = RevalidateVerdict { title: Some("mangled".into()), ..by_id("item_zzz") };
    let out = repair(vec![by_id("finding_aaa"), mangled], Some(&mut s)).await;
    assert_eq!(out.repair_attempts, 1);
    assert_eq!(s.prompts.len(), 1);
    let p = &s.prompts[0];
    assert!(p.contains("finding_bbb") && p.contains("finding_ccc") && p.contains("item_zzz"));
    assert!(!p.contains("- finding_aaa —"));
    assert!(reconcile(&simple(), &out.verdicts).missing.is_empty());
    let kinds: Vec<_> = out.raw_responses.iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [RawResponseKind::Initial, RawResponseKind::IdRepair]);
    assert_eq!(out.raw_responses[0].raw_text, "raw-initial");
}

#[tokio::test]
async fn repair_stops_after_two() {
    let mut s = Script::repeat(
        &json!([{"findingId": "still_wrong", "verdict": "uncertain", "reasoning": "x"}])
            .to_string(),
    );
    let out = repair(vec![], Some(&mut s)).await;
    assert_eq!(s.prompts.len(), 2);
    assert_eq!(out.repair_attempts, 2);
}

#[tokio::test]
async fn repair_stops_on_unparseable_or_failed_or_absent() {
    let mut s = Script::repeat("not json at all");
    let out = repair(vec![by_id("finding_aaa")], Some(&mut s)).await;
    assert_eq!(out.repair_attempts, 1);
    assert_eq!(out.verdicts.len(), 1);
    assert_eq!(out.raw_responses.last().unwrap().kind, RawResponseKind::IdRepair);

    let mut s = Script::new(vec![None]);
    let out = repair(vec![], Some(&mut s)).await;
    assert_eq!(out.repair_attempts, 1);
    assert_eq!(out.raw_responses.last().unwrap().raw_text, "(follow-up failed)");

    let out = repair(vec![], None::<&mut Script>).await;
    assert_eq!(out.repair_attempts, 0);
}

#[test]
fn alias_forms() {
    for (s, want) in [
        ("F3", Some("3")),
        ("f3", Some("3")),
        ("#3", Some("3")),
        (" 3 ", Some("3")),
        ("F03", Some("3")),
    ] {
        assert_eq!(normalize_alias_ref(s).as_deref(), want, "{s}");
    }
    for s in ["finding_abc123", "Fix the thing", ""] {
        assert_eq!(normalize_alias_ref(s), None, "{s}");
    }
}

#[test]
fn aliases_in_prompt_order() {
    let mut b = [mk("a.ts", &[("x", None), ("y", None)]), mk("b.ts", &[("z", None)])];
    let out = expected_findings(&mut b, false, None);
    let a: Vec<_> = out.iter().map(|e| e.alias.as_str()).collect();
    assert_eq!(a, ["F1", "F2", "F3"]);
}

#[test]
fn reconciles_alias_echoes() {
    let r = reconcile(&aliased(), &[by_id("F1"), by_id("#2"), by_id("f3")]);
    let mut ids: Vec<_> = r.matches.iter().map(|m| m.expected.finding_id.clone()).collect();
    ids.sort();
    assert_eq!(ids, ["finding_aaa", "finding_bbb", "finding_ccc"]);
    assert!(r.matches.iter().all(|m| m.matched_by == MatchedBy::FindingId));
    assert!(r.missing.is_empty());

    let r = reconcile(&aliased(), &[by_id("finding_bbb")]);
    assert_eq!(r.matches[0].expected.finding_id, "finding_bbb");

    let r = reconcile(&aliased(), &[by_id("F9"), by_id("F8")]);
    assert!(r.matches.is_empty());
    assert_eq!(r.unknown.len(), 2);
}

#[test]
fn alias_map_translates_duplicate_refs() {
    let b = [mk("src/a.ts", &[("one", Some("finding_aaa"))])];
    let m = alias_map(&aliased());
    assert_eq!(resolve_duplicate_ref("F1", 0, &b, false, &m), Some((0, 0)));
    assert_eq!(resolve_duplicate_ref("F1", 0, &b, false, &Default::default()), None);
}

#[test]
fn prompt_shows_aliases_not_ids() {
    let b = [mk("src/a.ts", &[("alpha issue", None), ("beta issue", None)])];
    let built = build_revalidate_prompt(&b, None, "", false, None);
    let a: Vec<_> = built.expected.iter().map(|e| e.alias.as_str()).collect();
    assert_eq!(a, ["F1", "F2"]);
    for s in [
        "- **Finding ID:** F1",
        "- **Finding ID:** F2",
        "- F1 — \"alpha issue\"",
        "- F2 — \"beta issue\"",
    ] {
        assert!(built.prompt.contains(s), "{s}");
    }
    assert!(!built.prompt.contains("finding_"));
}
