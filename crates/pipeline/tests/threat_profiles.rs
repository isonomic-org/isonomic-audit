// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C5's threat profiles in `process` (spec 5.10): `[sol] profiles`
//! selects them; without it, the types detected from the run's Solidity
//! do; only Solidity batches get them, and the analyses whose prompt
//! carried them record which as `threatProfiles`.

mod common;

use std::fs;
use std::sync::Arc;

use common::{Fixture, setup};
use isonomic_audit_pipeline::{ProcessParams, Reinvestigate, process};
use isonomic_audit_scanner::tech::{DetectedTech, write_tech_json};
use isonomic_audit_testkit::stub::StubInvestigator;
use serde_json::{Value, json};

const HEADING: &str = "### Protocol threat profile: ";

const POOL: &str = "contract Pool {\n  function borrow(uint256 a) external {}\n  function \
                    repay(uint256 a) external {}\n  uint256 healthFactor;\n}\n";

fn fixture(sol: &str) -> Fixture {
    let fx = setup(&["src/Pool.sol", "src/app.ts"]);
    let write = |rel: &str, text: &str| {
        let p = fx.root().join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    };
    write("src/Pool.sol", sol);
    fx.add(&["src/Pool.sol", "src/app.ts"]);
    let tech = DetectedTech {
        tags: vec!["solidity".into(), "nextjs".into()],
        sentinels: vec![],
        detected_at: "2026-01-01T00:00:00.000Z".into(),
        root_path: fx.root().display().to_string(),
    };
    write_tech_json(fx.store.root(), &fx.pid, &tech).unwrap();
    fx
}

fn params(fx: &Fixture, stub: &Arc<StubInvestigator>, tp: Option<Vec<&str>>) -> ProcessParams {
    let mut p = fx.params(stub.clone());
    p.reinvestigate = Reinvestigate::All;
    p.l2_chains = Some(vec![]);
    p.threat_profiles = tp.map(|v| v.into_iter().map(str::to_owned).collect());
    p
}

/// `(file, prompt, threatProfiles)` of every pass, sorted by file.
fn calls(stub: &StubInvestigator) -> Vec<(String, String, Option<Value>)> {
    let calls = stub.investigate_calls.lock().unwrap();
    let mut out: Vec<_> = calls
        .iter()
        .map(|c| {
            let file = c.batch.first().map(|r| r.file_path.clone()).unwrap_or_default();
            (file, c.prompt_template.clone(), c.config.get("threatProfiles").cloned())
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

#[tokio::test]
async fn detected_from_the_source() {
    let fx = fixture(POOL);
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, None)).await.unwrap();
    let got = calls(&stub);
    let (sol, ts) = (&got[0], &got[1]);
    assert_eq!(sol.0, "src/Pool.sol");
    assert!(sol.1.contains(&format!("{HEADING}Lending / Borrowing")));
    assert!(sol.1.find("### Solidity").unwrap() < sol.1.find(HEADING).unwrap());
    assert_eq!(sol.2, Some(json!(["lending"])));
    assert!(!ts.1.contains(HEADING) && ts.2.is_none(), "not in a batch without Solidity");
    let recorded =
        |rel: &str| fx.read(rel).analysis_history[0].model_config.get("threatProfiles").cloned();
    assert_eq!(recorded("src/Pool.sol"), Some(json!(["lending"])));
    assert_eq!(recorded("src/app.ts"), None);
}

#[tokio::test]
async fn the_config_wins_over_detection() {
    let fx = fixture(POOL);
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, Some(vec!["bridge", "dex"]))).await.unwrap();
    let got = calls(&stub);
    assert!(!got[0].1.contains("Lending / Borrowing"));
    let (b, d) = (got[0].1.find("Bridge\n").unwrap(), got[0].1.find("DEX / AMM\n").unwrap());
    assert!(b < d, "in the configured order");
    assert_eq!(got[0].2, Some(json!(["bridge", "dex"])));

    let fx = fixture(POOL);
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, Some(vec![]))).await.unwrap();
    for (file, prompt, recorded) in calls(&stub) {
        assert!(!prompt.contains(HEADING) && recorded.is_none(), "[] turns them off: {file}");
    }
}

#[tokio::test]
async fn nothing_detected_nothing_recorded() {
    for sol in
        ["contract Sale {}\n", "contract {", "interface IPool { function borrow() external; }"]
    {
        let fx = fixture(sol);
        let stub = Arc::new(StubInvestigator::new());
        process(params(&fx, &stub, None)).await.unwrap();
        for (file, prompt, recorded) in calls(&stub) {
            assert!(!prompt.contains(HEADING) && recorded.is_none(), "{sol:?}: {file}");
        }
    }
}

#[tokio::test]
async fn a_custom_template_carries_none() {
    let fx = fixture(POOL);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, None);
    p.prompt_template = Some("custom".into());
    // A worker that cannot start is never asked: no detection, no warning.
    p.sol_worker = Some(fx.root().join("no-such-executable"));
    let out = process(p).await.unwrap();
    assert!(out.warnings.iter().all(|w| !w.contains("threat-profile")), "{:?}", out.warnings);
    for (_, prompt, recorded) in calls(&stub) {
        assert_eq!(prompt, "custom");
        assert!(recorded.is_none());
    }
}

#[tokio::test]
async fn lens_passes_record_them_too() {
    use isonomic_audit_agent::prompt::builtin_lenses;
    use isonomic_audit_core::config::LensScope;
    let fx = fixture(POOL);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, None);
    p.lenses = LensScope::All;
    p.lens_catalog =
        builtin_lenses().iter().filter(|l| l.name == "sol-units-decimals").cloned().collect();
    process(p).await.unwrap();
    let calls = stub.investigate_calls.lock().unwrap();
    let lens: Vec<_> = calls.iter().filter(|c| c.config.contains_key("lens")).collect();
    assert_eq!(lens.len(), 1, "one lens pass over the Solidity file");
    assert!(lens[0].prompt_template.contains(HEADING));
    assert_eq!(lens[0].config.get("threatProfiles"), Some(&json!(["lending"])));
}

#[tokio::test]
async fn a_failed_detection_is_a_run_warning() {
    let fx = fixture(POOL);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, None);
    p.sol_worker = Some(fx.root().join("no-such-executable"));
    let out = process(p).await.unwrap();
    let want = "[isonomic-audit] process: threat-profile detection failed (the parser could \
                not be started); no profiles were added; `[sol] profiles` names them instead";
    assert!(out.warnings.iter().any(|w| w == want), "{:?}", out.warnings);
    for (file, prompt, recorded) in calls(&stub) {
        assert!(!prompt.contains(HEADING) && recorded.is_none(), "{file}");
    }
    // Nothing matched is not a failure.
    let fx = fixture("contract Sale {}\n");
    let out = process(params(&fx, &Arc::new(StubInvestigator::new()), None)).await.unwrap();
    assert!(out.warnings.iter().all(|w| !w.contains("threat-profile")), "{:?}", out.warnings);
}

#[tokio::test]
async fn no_detection_without_a_solidity_file_to_process() {
    // Only the TypeScript file is selected: the worker, which cannot
    // start, is never asked, so no warning.
    let fx = fixture(POOL);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, None);
    p.sol_worker = Some(fx.root().join("no-such-executable"));
    p.file_paths = Some(vec!["src/app.ts".into()]);
    let out = process(p).await.unwrap();
    assert!(out.warnings.iter().all(|w| !w.contains("threat-profile")), "{:?}", out.warnings);
    assert_eq!(calls(&stub).len(), 1);
}
