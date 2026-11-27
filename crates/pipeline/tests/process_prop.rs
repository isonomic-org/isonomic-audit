// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Spec 9, pipeline property: re-running process never loses a finding or
//! an analysisHistory entry, whatever the investigator returns.

mod common;

use std::sync::Arc;

use common::setup;
use isonomic_audit_core::registry::{
    BatchMeta, InvestigateError, InvestigateOutput, InvestigateResult,
};
use isonomic_audit_pipeline::{Reinvestigate, process};
use isonomic_audit_testkit::stub::{StubInvestigator, stub_finding};
use proptest::prelude::*;

/// One round: per file, either a failure or a set of finding titles.
fn round() -> impl Strategy<Value = Vec<Option<Vec<u8>>>> {
    prop::collection::vec(prop::option::weighted(0.8, prop::collection::vec(0u8..4, 0..3)), 3)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, ..ProptestConfig::default() })]

    #[test]
    fn never_loses_findings_or_history(rounds in prop::collection::vec(round(), 1..5)) {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let files = ["a.ts", "b/c.ts", "d/e.ts"];
        let fx = setup(&files);
        fx.add(&files);
        let mut prev: Vec<(Vec<String>, usize)> = vec![(vec![], 0); 3];
        for r in rounds {
            let plan = Arc::new(r);
            let pl = plan.clone();
            let stub = StubInvestigator::new().with_investigate(move |p| {
                let idx = files.iter().position(|f| *f == p.batch[0].file_path).unwrap();
                match &pl[idx] {
                    None => Err(InvestigateError::Failed("boom".into())),
                    Some(titles) => Ok(InvestigateOutput {
                        results: vec![InvestigateResult {
                            file_path: p.batch[0].file_path.clone(),
                            findings: titles.iter().map(|t| {
                                let mut f = stub_finding(&p.batch[0]).unwrap();
                                f.title = format!("finding {t}");
                                f
                            }).collect(),
                        }],
                        meta: BatchMeta::default(),
                    }),
                }
            });
            let mut p = fx.params(Arc::new(stub));
            p.reinvestigate = Reinvestigate::All;
            rt.block_on(process(p)).unwrap();
            for (i, f) in files.iter().enumerate() {
                let rec = fx.read(f);
                let ids: Vec<String> = rec.findings.iter().map(|x| x.finding_id.clone().unwrap()).collect();
                for old in &prev[i].0 {
                    prop_assert!(ids.contains(old), "lost finding {old} in {f}");
                }
                prop_assert!(rec.analysis_history.len() >= prev[i].1);
                prev[i] = (ids, rec.analysis_history.len());
            }
        }
    }
}
