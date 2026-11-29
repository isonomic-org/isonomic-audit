// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `report --maturity`'s content (from C6's code maturity assessment):
//! refused for a project not tagged Solidity; the facts from a seeded
//! store and checkout; the model pass's answer read, salvaged or refused;
//! the budgets, the cancel and a quota stop; snapshots of the prompt and
//! the report under `tests/fixtures/maturity/` (set
//! `ISONOMIC_UPDATE_SNAPSHOTS=1` to rewrite them after a deliberate
//! change).

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::maturity::{answer, fenced, full_answer, params, seeded, tag};
use isonomic_audit_agent::prompt::maturity::MAX_MATURITY_ANSWER_BYTES;
use isonomic_audit_core::registry::InvestigateError;
use isonomic_audit_pipeline::maturity::render::{json, markdown};
use isonomic_audit_pipeline::maturity::{MaturityError, PassStatus, maturity};
use isonomic_audit_testkit::stub::StubInvestigator;

const NOW: &str = "2026-11-29T00:00:00.000Z";

fn stub(text: String) -> Arc<StubInvestigator> {
    Arc::new(StubInvestigator::new().with_assess(move |_| Ok(Some(answer(text.clone())))))
}

#[tokio::test]
async fn a_project_not_tagged_solidity_is_refused() {
    let fx = seeded();
    tag(&fx, &["nextjs"]);
    let s = stub(fenced(&full_answer()));
    let err = maturity(params(&fx, s.clone())).await.err().expect("refused");
    assert!(matches!(&err, MaturityError::NotSolidity { tags, .. } if tags == "nextjs"), "{err}");
    assert!(err.to_string().contains("for Solidity projects"), "{err}");
    assert!(s.assess_calls.lock().unwrap().is_empty(), "no model pass");
}

#[tokio::test]
async fn the_facts_come_from_the_store_and_the_checkout() {
    let fx = seeded();
    let o = maturity(params(&fx, stub(fenced(&full_answer())))).await.unwrap();
    let f = &o.facts;
    assert_eq!((f.records, f.investigated, f.findings), (2, 1, 3));
    let status: Vec<_> = f.by_status.clone();
    assert_eq!(status, [("confirmed", 1), ("false-positive", 1), ("not-revalidated", 1)]);
    let slug = |s: &str| f.slugs.iter().find(|x| x.slug == s).unwrap();
    assert_eq!(slug("sol-overflow-underflow").category, Some("arithmetic"));
    assert_eq!(slug("sol-insufficient-access-control").standing, 0, "rejected on revalidation");
    assert_eq!(slug("sol-reentrancy").standing, 1);
    assert_eq!(f.runs, [1, 0, 0]);
    assert_eq!(f.checks, ["sol", "solidity-delegatecall"]);
    let lenses: Vec<&str> = f.lenses.iter().map(|(l, _)| l.as_str()).collect();
    assert_eq!(lenses, ["sol-access-control", "sol-math-precision"]);
    // Interfaces, tests and vendored code are not entry points; views are not.
    let e = &f.entry_points;
    assert_eq!((e.total, e.files_with, e.sol_files, e.skipped), (2, 1, 1, 0), "{e:?}");
    assert!(e.lines[0].starts_with("src/Vault.sol:6: Vault.deposit()"), "{:?}", e.lines);
    let c = &f.checkout;
    assert_eq!((c.test_files, c.fuzz_functions, c.invariant_functions), (1, 1, 1));
    assert_eq!(c.ci_workflows, [".github/workflows/test.yml"]);
    assert_eq!(c.docs_sample, ["README.md", "docs/spec.md"]);
}

#[tokio::test]
async fn a_full_answer_is_rated_and_rendered() {
    let fx = seeded();
    let s = stub(fenced(&full_answer()));
    let o = maturity(params(&fx, s.clone())).await.unwrap();
    assert_eq!(o.pass.status, PassStatus::Rated);
    assert_eq!((o.pass.turns, o.pass.input_tokens, o.pass.output_tokens), (3, 1000, 200));
    assert_eq!(o.pass.cost_usd, Some(0.0125));
    let a = o.answer.as_ref().unwrap();
    assert_eq!(a.ratings.len(), 9);
    assert!(a.unrated.is_empty() && a.notes.is_empty(), "{:?}", a.notes);
    let prompt = s.assess_calls.lock().unwrap()[0].clone();
    assert!(prompt.contains("### 9. Testing and verification"));
    assert!(prompt.contains("src/Vault.sol:6: Vault.deposit() external payable"));
    let v = json(&o, NOW);
    assert_eq!(v["overall"]["score"], 1.9);
    assert_eq!(v["categories"][2]["rating"], "satisfactory");
    assert_eq!(v["categories"][8]["facts"][2], "CI workflows: .github/workflows/test.yml");
    assert_eq!(v["pass"]["status"], "rated");
    common::snapshot::check("prompt", &prompt);
    common::snapshot::check("report", &markdown(&o, NOW));
    common::snapshot::check("report-json", &(serde_json::to_string_pretty(&v).unwrap() + "\n"));
}

#[tokio::test]
async fn a_partial_answer_keeps_what_it_can() {
    let fx = seeded();
    let text = serde_json::json!({"categories": [
        {"id": "Arithmetic", "rating": "Weak (1)", "justification": "x\n  y",
            "evidence": ["a", "b", "c", "d", "e", "f", "g"]},
        {"id": "gas", "rating": "weak"},
        {"id": "testing", "rating": "excellent"},
        {"id": "auditing", "justification": "no rating given"},
        {"id": "low-level", "rating": 3},
        {"id": "low-level", "rating": 0},
    ]})
    .to_string();
    let o = maturity(params(&fx, stub(text))).await.unwrap();
    assert_eq!(o.pass.status, PassStatus::Partial);
    let a = o.answer.as_ref().unwrap();
    let got: Vec<(&str, u8)> =
        a.ratings.iter().map(|r| (r.category.id, r.rating.score())).collect();
    assert_eq!(got, [("arithmetic", 1), ("low-level", 3)]);
    assert_eq!(a.ratings[0].justification, "x y");
    assert_eq!(a.ratings[0].evidence.len(), 6);
    assert_eq!(a.unrated.len(), 7);
    let notes = a.notes.join("\n");
    for n in [
        "unknown category \"gas\"",
        "testing: no rating",
        "auditing: no rating",
        "rated twice",
        "7 evidence entries",
    ] {
        assert!(notes.contains(n), "{n}: {notes}");
    }
    let md = markdown(&o, NOW);
    assert!(md.contains("| Testing and verification | Not rated | |"), "{md}");
    assert!(md.contains("**Overall**: 2.0 / 4.0 (2 of 9 categories rated)"), "{md}");
}

#[tokio::test]
async fn an_unusable_answer_leaves_the_facts_and_is_kept() {
    for (text, why) in [
        ("I could not finish the assessment.".to_owned(), "no JSON object"),
        (
            "{\"categories\": [{\"id\": \"gas\", \"rating\": \"weak\"}]}".to_owned(),
            "rates no category",
        ),
        ("{\"verdict\": 1}".to_owned(), "no `categories` array"),
        ("x".repeat(MAX_MATURITY_ANSWER_BYTES + 1), "bytes; at most"),
    ] {
        let fx = seeded();
        let o = maturity(params(&fx, stub(text))).await.unwrap();
        let PassStatus::Invalid(reason) = &o.pass.status else { panic!("{:?}", o.pass.status) };
        assert!(reason.contains(why), "{reason}");
        assert!(o.answer.is_none());
        assert_eq!(o.facts.findings, 3, "the facts are still there");
        let md = markdown(&o, NOW);
        assert!(md.contains("Model pass: invalid") && md.contains("No ratings:"), "{md}");
        let debug = fx.store.root().debug_dir(&fx.pid).unwrap();
        let kept: Vec<_> = std::fs::read_dir(debug).unwrap().flatten().collect();
        assert_eq!(kept.len(), 1, "the answer is kept for a look");
    }
}

#[tokio::test]
async fn a_spent_budget_or_the_cancel_stops_the_pass_before_it_starts() {
    let budgets = [
        (Some(0), None, None, "Token limit 0"),
        (None, Some(0.0), None, "Cost limit $0.00"),
        (None, None, Some(Duration::ZERO), "Duration limit 0s"),
    ];
    for (tokens, cost, duration, why) in budgets {
        let fx = seeded();
        let s = stub(fenced(&full_answer()));
        let mut p = params(&fx, s.clone());
        p.budgets.max_tokens = tokens;
        p.budgets.max_cost_usd = cost;
        p.budgets.max_duration = duration;
        let o = maturity(p).await.unwrap();
        assert!(matches!(&o.pass.status, PassStatus::Stopped(r) if r.starts_with(why)), "{why}");
        assert!(s.assess_calls.lock().unwrap().is_empty(), "{why}: no model pass");
        assert_eq!(o.facts.entry_points.total, 2);
    }
    let fx = seeded();
    let s = stub(fenced(&full_answer()));
    let p = params(&fx, s.clone());
    p.cancel.cancel();
    let o = maturity(p).await.unwrap();
    assert_eq!(o.pass.status, PassStatus::Stopped("cancelled".into()));
    assert!(s.assess_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn the_budgets_reach_the_pass_and_its_stops_are_reported() {
    let fx = seeded();
    let s = Arc::new(StubInvestigator::new().with_assess(|p| {
        assert!(!p.tokens.exhausted());
        p.tokens.add(500);
        assert!(p.tokens.exhausted(), "the token limit is the meter's");
        assert_eq!(p.max_cost_usd, Some(0.5));
        assert_eq!(p.config["promptVersion"], isonomic_audit_agent::prompt::PROMPT_VERSION);
        let mut out = answer(fenced(&full_answer()));
        out.limit = Some("token budget".into());
        Ok(Some(out))
    }));
    let mut p = params(&fx, s);
    p.budgets.max_tokens = Some(400);
    p.budgets.max_cost_usd = Some(0.5);
    let o = maturity(p).await.unwrap();
    assert_eq!(o.pass.status, PassStatus::Rated, "a wound-down pass still answers");
    assert!(markdown(&o, NOW).contains("reached its token budget and gave its final answer early"));

    for (err, want) in [
        (InvestigateError::QuotaExhausted("empty".into()), "stopped"),
        (InvestigateError::Cancelled, "stopped"),
        (InvestigateError::Failed("boom".into()), "failed"),
    ] {
        let fx = seeded();
        let e = std::sync::Mutex::new(Some(err));
        let s =
            StubInvestigator::new().with_assess(move |_| Err(e.lock().unwrap().take().unwrap()));
        let o = maturity(params(&fx, Arc::new(s))).await.unwrap();
        assert_eq!(o.pass.status.as_str(), want);
        assert!(o.answer.is_none());
    }
}
