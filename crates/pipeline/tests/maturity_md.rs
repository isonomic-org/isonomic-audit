// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `report --maturity`'s Markdown and what the pass reports however it
//! ends: model text and store or checkout values are escaped so none of
//! them opens a fence, link, image, heading or tag; the facts block is a
//! fence longer than any backtick run in it; a stopped or failed pass
//! still reports what it spent; a cost limit with no price is noted; the
//! dump of an unreadable answer is capped.

mod common;

use std::sync::Arc;

use common::maturity::{answer, fenced, finding, full_answer, params, seeded, write};
use isonomic_audit_core::registry::InvestigateError;
use isonomic_audit_pipeline::maturity::render::{markdown, md};
use isonomic_audit_pipeline::maturity::{MAX_DUMP_BYTES, PassStatus, maturity};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::json;

const NOW: &str = "2026-11-29T00:00:00.000Z";

/// Lines of `md` outside its fenced blocks (backtick fences only; the
/// document writes no other kind).
fn outside_fences(md: &str) -> Vec<String> {
    let (mut out, mut fence): (Vec<String>, Option<usize>) = (Vec::new(), None);
    for line in md.lines() {
        let ticks = line.chars().take_while(|c| *c == '`').count();
        match fence {
            Some(n) if ticks >= n && line.trim_start_matches('`').trim().is_empty() => fence = None,
            Some(_) => {}
            None if ticks >= 3 => fence = Some(ticks),
            None => out.push(line.to_owned()),
        }
    }
    out
}

/// Whether `bad` occurs in `text` with no backslash before it.
fn live(text: &str, bad: &str) -> bool {
    text.match_indices(bad).any(|(i, _)| !text[..i].ends_with('\\'))
}

#[test]
fn md_escapes_markdown_and_html() {
    assert_eq!(md("~~~ hidden"), "\\~\\~\\~ hidden");
    assert_eq!(md("![x](https://e.example/b.png)"), "\\!\\[x\\]\\(https://e.example/b.png\\)");
    assert_eq!(md("# Heading"), "\\# Heading");
    assert_eq!(md("- item"), "\\- item");
    assert_eq!(md("12. item"), "12\\. item");
    assert_eq!(md("<script>a & b</script>"), "\\<script\\>a \\& b\\</script\\>");
    assert_eq!(md("a\n\n# b"), "a \\# b", "one line");
    assert_eq!(md("plain text, 1.5 x"), "plain text, 1.5 x");
}

#[tokio::test]
async fn hostile_answers_and_facts_render_as_text() {
    let fx = seeded();
    let mut r = fx.read("src/Vault.sol");
    r.findings.push(finding("LOW", "sol-oracle-<img src=x onerror=1>", None));
    fx.write(&r);
    write(&fx, "docs/<b>x</b>.md", "x\n");
    write(&fx, ".github/workflows/~~~ [w](javascript:alert(1)).yml", "on: push\n");
    write(&fx, "src/```Evil.sol", "contract Evil {\n    function go() external {}\n}\n");
    let mut a = full_answer();
    a["summary"] = json!("~~~ hidden\nthe rest");
    let c = &mut a["categories"][8];
    c["justification"] = json!("<script>alert(1)</script> | cell");
    c["evidence"] = json!(["![x](https://e.example/b.png)", "[ok](javascript:alert(1))"]);
    c["gaps"] = json!(["# Heading", "1. list", "```"]);
    let text = fenced(&a);
    let s = Arc::new(StubInvestigator::new().with_assess(move |_| Ok(Some(answer(text.clone())))));
    let o = maturity(params(&fx, s)).await.unwrap();
    assert_eq!(o.pass.status, PassStatus::Rated);
    let doc = markdown(&o, NOW);
    let text = outside_fences(&doc).join("\n");
    for bad in ["~~~", "![", "](", "<script", "<img", "<b>", "\n# Heading", "\n1. list"] {
        assert!(!live(&text, bad), "{bad:?} is live in:\n{text}");
    }
    assert!(text.contains("\\~\\~\\~ hidden the rest"), "{text}");
    assert!(
        text.contains("sol-oracle-\\<img src=x onerror=1\\>"),
        "the slug in the category facts"
    );
    assert!(text.contains("docs/\\<b\\>x\\</b\\>.md"), "{text}");
    // The facts block holds the backtick path and still closes: everything
    // after it is outside a fence.
    assert!(doc.contains("````text\n"), "the fence is longer than the path's backticks");
    assert!(doc.contains("src/```Evil.sol:2: Evil.go() external"), "{doc}");
    assert!(text.ends_with(&format!("Prompt version: {}", o.prompt_version)), "{text}");
}

#[tokio::test]
async fn a_stopped_or_failed_pass_reports_what_it_spent() {
    for err in [
        InvestigateError::Failed("boom".into()),
        InvestigateError::QuotaExhausted("empty".into()),
        InvestigateError::Cancelled,
    ] {
        let fx = seeded();
        let e = std::sync::Mutex::new(Some(err));
        let s = StubInvestigator::new().with_assess(move |p| {
            p.spend.add(700, 40, Some(0.02));
            p.spend.add(300, 10, Some(0.01));
            Err(e.lock().unwrap().take().unwrap())
        });
        let o = maturity(params(&fx, Arc::new(s))).await.unwrap();
        assert!(!o.pass.status.rated());
        let p = &o.pass;
        assert_eq!((p.turns, p.input_tokens, p.output_tokens), (2, 1000, 50));
        assert!((p.cost_usd.unwrap() - 0.03).abs() < 1e-9);
        assert!(markdown(&o, NOW).contains("2 turn(s), 1000 input and 50 output tokens, $0.0300"));
    }
}

#[tokio::test]
async fn a_cost_limit_with_no_price_is_noted() {
    for (cost, noted) in [(None, true), (Some(0.01), false)] {
        let fx = seeded();
        let s = StubInvestigator::new().with_assess(move |_| {
            let mut out = answer(fenced(&full_answer()));
            out.meta.cost_usd = cost;
            Ok(Some(out))
        });
        let mut p = params(&fx, Arc::new(s));
        p.budgets.max_cost_usd = Some(1.0);
        let o = maturity(p).await.unwrap();
        assert_eq!(o.pass.cost_unenforced, noted);
        let doc = markdown(&o, NOW);
        assert_eq!(doc.contains("the cost limit could not be enforced"), noted, "{doc}");
    }
}

#[tokio::test]
async fn the_dump_of_an_unreadable_answer_is_capped() {
    let fx = seeded();
    let text = "x".repeat(MAX_DUMP_BYTES * 2);
    let s = StubInvestigator::new().with_assess(move |_| Ok(Some(answer(text.clone()))));
    let o = maturity(params(&fx, Arc::new(s))).await.unwrap();
    assert!(matches!(o.pass.status, PassStatus::Invalid(_)));
    let debug = fx.store.root().debug_dir(&fx.pid).unwrap();
    let dump = std::fs::read_dir(debug).unwrap().flatten().next().unwrap().path();
    let len = std::fs::metadata(&dump).unwrap().len() as usize;
    assert!(len > MAX_DUMP_BYTES && len < MAX_DUMP_BYTES + 512, "{len}");
    let tail = std::fs::read_to_string(dump).unwrap();
    assert!(
        tail.ends_with(&format!("(cut at {MAX_DUMP_BYTES} of {} bytes)\n", MAX_DUMP_BYTES * 2))
    );
}
