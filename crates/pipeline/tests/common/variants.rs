// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the variant-analysis tests share.

use std::sync::Arc;

use isonomic_audit_core::registry::{
    BatchMeta, InvestigateOutput, InvestigateParams, InvestigateResult,
};
use isonomic_audit_core::types::Finding;
use isonomic_audit_pipeline::{RevalidateOptions, process};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::json;

use super::{Fixture, setup, usage};

/// Runs `process` with the default stub (one finding per file with a
/// scanner hit) over `hits` and `plain` files; `direct` runs it over the
/// file list, as the pull request job does.
pub async fn audit(hits: &[&str], plain: &[&str], direct: bool) -> Fixture {
    let all: Vec<&str> = hits.iter().chain(plain).copied().collect();
    let fx = setup(&all);
    fx.add(hits);
    for p in plain {
        fx.write(&isonomic_audit_core::FileRecord::new(&fx.pid, p));
    }
    let mut p = fx.params(Arc::new(StubInvestigator::new()));
    if direct {
        p.file_paths = Some(all.iter().map(|s| s.to_string()).collect());
    }
    process(p).await.unwrap();
    fx
}

pub fn variant(title: String) -> Finding {
    serde_json::from_value(json!({"severity": "MEDIUM", "vulnSlug": "variant-bypass",
        "title": title, "description": "same root cause", "lineNumbers": [2],
        "recommendation": "x", "confidence": "medium"}))
    .unwrap()
}

pub fn is_variant(p: &InvestigateParams<'_>) -> bool {
    p.config.contains_key("variantOf")
}

/// A variant pass reports one variant in `into` (when it is a target) and
/// costs 0.1 and 20 tokens.
pub fn hunter(into: &'static str) -> StubInvestigator {
    hunter_with(move |p| {
        let of = p.config["variantOf"].as_str().unwrap().to_owned();
        let into = p.batch.iter().filter(|r| r.file_path == into);
        into.map(|r| (r.file_path.clone(), vec![variant(format!("variant of {of}"))])).collect()
    })
}

/// A variant pass answers what `answer` gives, by file, whatever the
/// targets, and costs 0.1 and 20 tokens.
pub fn hunter_with(
    answer: impl Fn(&InvestigateParams<'_>) -> Vec<(String, Vec<Finding>)> + Send + Sync + 'static,
) -> StubInvestigator {
    StubInvestigator::new().with_investigate(move |p| {
        assert!(is_variant(p), "only variant passes investigate here");
        Ok(InvestigateOutput {
            results: answer(p)
                .into_iter()
                .map(|(file_path, findings)| InvestigateResult { file_path, findings })
                .collect(),
            meta: BatchMeta {
                duration_ms: 1.0,
                cost_usd: Some(0.1),
                usage: Some(usage(10, 10, 0, 0)),
                ..Default::default()
            },
        })
    })
}

pub fn opts(fx: &Fixture, inv: Arc<StubInvestigator>, max: usize) -> RevalidateOptions {
    let mut o = RevalidateOptions::new(Arc::clone(&fx.store), &fx.pid, inv);
    o.concurrency = Some(1);
    o.max_variant_passes = max;
    o
}

/// The `variantOfFile` of each variant pass, in order.
pub fn passes(s: &StubInvestigator) -> Vec<String> {
    let calls = s.investigate_calls.lock().unwrap();
    calls.iter().map(|c| c.config["variantOfFile"].as_str().unwrap().to_owned()).collect()
}

/// Another full `process` run, over the files `hits` (new records with a
/// scanner hit).
pub async fn audit_more(fx: &Fixture, hits: &[&str]) {
    for h in hits {
        std::fs::write(fx.root().join(h), "// test file\n").unwrap();
    }
    fx.add(hits);
    process(fx.params(Arc::new(StubInvestigator::new()))).await.unwrap();
}
