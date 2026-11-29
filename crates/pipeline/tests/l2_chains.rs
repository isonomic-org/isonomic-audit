// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The L2 highlight in `process` (spec 5.10): `[sol] chains` selects it;
//! without it, the chains a Solidity project's `foundry.toml` names do; an
//! L1 alone, or no chain, adds nothing; only Solidity batches get it, and
//! the analyses record which chains selected it. Chain names come from
//! the table in `crates/core/data/l2-chains.json`.

mod common;

use std::fs;
use std::sync::Arc;

use common::{Fixture, setup};
use isonomic_audit_core::chains::{Chain, known_chains};
use isonomic_audit_pipeline::{ProcessParams, Reinvestigate, process};
use isonomic_audit_scanner::tech::{DetectedTech, write_tech_json};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::Value;

const HEADING: &str = "### L2 deployment";

fn l2() -> &'static Chain {
    known_chains().iter().find(|c| c.l2 && !c.aliases.is_empty()).unwrap()
}

fn l1() -> &'static Chain {
    known_chains().iter().find(|c| !c.l2).unwrap()
}

fn fixture(foundry: &str) -> Fixture {
    let fx = setup(&["src/Sale.sol", "src/app.ts"]);
    let write = |rel: &str, text: &str| {
        let p = fx.root().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    };
    write("src/Sale.sol", "contract Sale {}\n");
    write("foundry.toml", foundry);
    fx.add(&["src/Sale.sol", "src/app.ts"]);
    let tech = DetectedTech {
        tags: vec!["solidity".into(), "nextjs".into()],
        sentinels: vec![],
        detected_at: "2026-01-01T00:00:00.000Z".into(),
        root_path: fx.root().display().to_string(),
    };
    write_tech_json(fx.store.root(), &fx.pid, &tech).unwrap();
    fx
}

fn params(
    fx: &Fixture,
    stub: &Arc<StubInvestigator>,
    chains: Option<Vec<String>>,
) -> ProcessParams {
    let mut p = fx.params(stub.clone());
    p.reinvestigate = Reinvestigate::All;
    p.l2_chains = chains;
    p
}

/// `(file, prompt, l2Chains)` of every default pass.
fn calls(stub: &StubInvestigator) -> Vec<(String, String, Option<Value>)> {
    let calls = stub.investigate_calls.lock().unwrap();
    let mut out: Vec<_> = calls
        .iter()
        .map(|c| {
            let file = c.batch.first().map(|r| r.file_path.clone()).unwrap_or_default();
            (file, c.prompt_template.clone(), c.config.get("l2Chains").cloned())
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn rpc(c: &Chain) -> String {
    format!("[rpc_endpoints]\n{}_testnet = \"${{RPC_URL}}\"\n", c.aliases[0])
}

#[tokio::test]
async fn from_the_config() {
    let fx = fixture("");
    let stub = Arc::new(StubInvestigator::new());
    let chains = vec![l1().name.clone(), l2().name.clone()];
    process(params(&fx, &stub, Some(chains.clone()))).await.unwrap();
    let got = calls(&stub);
    assert_eq!(got.len(), 2);
    let (sol, ts) = (&got[0], &got[1]);
    assert_eq!(sol.0, "src/Sale.sol");
    assert!(sol.1.contains(HEADING), "a Solidity batch gets the notes");
    assert!(sol.1.find("### Solidity").unwrap() < sol.1.find(HEADING).unwrap());
    assert!(!ts.1.contains(HEADING), "a batch without Solidity does not");
    let want = Value::Array(chains.into_iter().map(Value::String).collect());
    assert_eq!(sol.2.as_ref(), Some(&want), "the analyses record the chains");
    assert_eq!(ts.2, None, "only analyses whose prompt had the notes");
    let recorded =
        |rel: &str| fx.read(rel).analysis_history[0].model_config.get("l2Chains").cloned();
    assert_eq!(recorded("src/Sale.sol"), Some(want));
    assert_eq!(recorded("src/app.ts"), None);
}

#[tokio::test]
async fn from_foundry_toml_when_the_config_is_silent() {
    let fx = fixture(&rpc(l2()));
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, None)).await.unwrap();
    let got = calls(&stub);
    assert!(got[0].1.contains(HEADING));
    assert_eq!(got[0].2, Some(Value::Array(vec![Value::String(l2().name.clone())])));
}

#[tokio::test]
async fn the_config_wins_over_foundry_toml() {
    for chains in [vec![], vec![l1().name.clone()]] {
        let fx = fixture(&rpc(l2()));
        let stub = Arc::new(StubInvestigator::new());
        process(params(&fx, &stub, Some(chains.clone()))).await.unwrap();
        for (file, prompt, recorded) in calls(&stub) {
            assert!(!prompt.contains(HEADING), "{chains:?}: {file}");
            assert_eq!(recorded, None, "{chains:?}: nothing recorded without an L2");
        }
    }
}

#[tokio::test]
async fn nothing_without_an_l2() {
    for foundry in [String::new(), rpc(l1()), format!("{}[[[", rpc(l2()))] {
        let fx = fixture(&foundry);
        let stub = Arc::new(StubInvestigator::new());
        process(params(&fx, &stub, None)).await.unwrap();
        for (file, prompt, recorded) in calls(&stub) {
            assert!(!prompt.contains(HEADING), "{foundry:?}: {file}");
            assert_eq!(recorded, None);
        }
    }
}

#[tokio::test]
async fn lens_passes_record_the_chains_too() {
    use isonomic_audit_agent::prompt::builtin_lenses;
    use isonomic_audit_core::config::LensScope;
    let fx = fixture("");
    let stub = Arc::new(StubInvestigator::new());
    let chains = vec![l2().name.clone()];
    let mut p = params(&fx, &stub, Some(chains.clone()));
    p.lenses = LensScope::All;
    p.lens_catalog =
        builtin_lenses().iter().filter(|l| l.name == "sol-units-decimals").cloned().collect();
    process(p).await.unwrap();
    let want = Value::Array(chains.into_iter().map(Value::String).collect());
    let calls = stub.investigate_calls.lock().unwrap();
    let lens: Vec<_> = calls.iter().filter(|c| c.config.contains_key("lens")).collect();
    assert_eq!(lens.len(), 1, "one lens pass over the Solidity file");
    assert!(lens[0].prompt_template.contains(HEADING));
    assert_eq!(lens[0].config.get("l2Chains"), Some(&want));
    let history = fx.read("src/Sale.sol").analysis_history;
    let lensed = history.iter().find(|h| h.model_config.contains_key("lens")).unwrap();
    assert_eq!(lensed.model_config.get("l2Chains"), Some(&want));
}
