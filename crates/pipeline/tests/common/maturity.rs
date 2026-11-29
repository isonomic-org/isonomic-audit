// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A seeded Solidity project for the `report --maturity` tests: three
//! findings with different verdicts, lens entries, a scan run, and a
//! checkout with an interface, a test with fuzz and invariant functions,
//! vendored code, documents and a CI workflow.

use std::sync::Arc;

use isonomic_audit_core::registry::{AssessOutput, BatchMeta, CancelToken, Investigator};
use isonomic_audit_core::run::{NewRun, create_run_meta};
use isonomic_audit_core::types::{AnalysisEntry, Finding, RunType, ScannerConfig};
use isonomic_audit_pipeline::Budgets;
use isonomic_audit_pipeline::maturity::MaturityParams;
use isonomic_audit_scanner::tech::{DetectedTech, write_tech_json};
use serde_json::{Value, json};

use super::{Fixture, setup, usage};

pub const VAULT: &str = "pragma solidity ^0.8.20;\n\ncontract Vault {\n    mapping(address => uint256) public balances;\n\n    function deposit() external payable {\n        balances[msg.sender] += msg.value;\n    }\n\n    function withdraw(uint256 a) external {\n        balances[msg.sender] -= a;\n        (bool ok, ) = msg.sender.call{value: a}(\"\");\n        require(ok);\n    }\n\n    function total() external view returns (uint256) {\n        return address(this).balance;\n    }\n}\n";

const TEST: &str = "contract VaultTest {\n    function testDeposit() public {}\n    function testFuzz_withdraw(uint256 a) public {}\n    function invariant_solvent() public {}\n}\n";

pub fn write(fx: &Fixture, rel: &str, text: &str) {
    let p = fx.root().join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

pub fn tag(fx: &Fixture, tags: &[&str]) {
    let tech = DetectedTech {
        tags: tags.iter().map(|t| t.to_string()).collect(),
        sentinels: vec![],
        detected_at: "2026-01-01T00:00:00.000Z".into(),
        root_path: fx.root().display().to_string(),
    };
    write_tech_json(fx.store.root(), &fx.pid, &tech).unwrap();
}

pub fn finding(sev: &str, slug: &str, verdict: Option<&str>) -> Finding {
    let mut v = json!({"severity": sev, "vulnSlug": slug, "title": format!("{slug} in Vault"),
        "description": "d", "lineNumbers": [11], "recommendation": "r", "confidence": "high"});
    if let Some(verdict) = verdict {
        v["revalidation"] = json!({"verdict": verdict, "reasoning": "checked",
            "revalidatedAt": "2026-01-02T00:00:00.000Z", "runId": "rv-1", "model": "m"});
    }
    serde_json::from_value(v).unwrap()
}

fn entry(lens: &str) -> AnalysisEntry {
    serde_json::from_value(json!({"runId": "run-1", "investigatedAt": "2026-01-01T00:00:00.000Z",
        "durationMs": 1, "agentType": "stub", "model": "m", "findingCount": 0,
        "modelConfig": {"lens": lens}}))
    .unwrap()
}

/// The seeded project.
pub fn seeded() -> Fixture {
    let fx = setup(&[]);
    write(&fx, "src/Vault.sol", VAULT);
    write(
        &fx,
        "src/interfaces/IVault.sol",
        "interface IVault {\n    function deposit() external payable;\n}\n",
    );
    write(&fx, "test/Vault.t.sol", TEST);
    write(&fx, "lib/dep/src/Dep.sol", "contract Dep {\n    function f() external {}\n}\n");
    write(&fx, "lib/dep/test/Dep.t.sol", TEST);
    write(&fx, "README.md", "# Vault\n");
    write(&fx, "docs/spec.md", "# Spec\n");
    write(&fx, ".github/workflows/test.yml", "on: push\n");
    let mut r = fx.pending("src/Vault.sol");
    r.findings = vec![
        finding("HIGH", "sol-overflow-underflow", Some("true-positive")),
        finding("CRITICAL", "sol-insufficient-access-control", Some("false-positive")),
        finding("MEDIUM", "sol-reentrancy", None),
    ];
    r.analysis_history = vec![entry("sol-math-precision"), entry("sol-access-control")];
    fx.write(&r);
    fx.write(&fx.pending("test/Vault.t.sol"));
    let mut scan = create_run_meta(
        &isonomic_audit_core::clock::SystemClock,
        NewRun {
            project_id: &fx.pid,
            root_path: fx.root(),
            kind: RunType::Scan,
            scanner_config: Some(ScannerConfig {
                matcher_slugs: vec!["sol".into(), "solidity-delegatecall".into()],
                mode: None,
                source: None,
                file_count: None,
                extra: Default::default(),
            }),
            processor_config: None,
            run_id: None,
        },
    )
    .unwrap();
    scan.created_at = "2026-01-01T00:00:00.000Z".into();
    fx.store.write_run_meta(&scan).unwrap();
    tag(&fx, &["solidity"]);
    fx
}

pub fn params(fx: &Fixture, inv: Arc<dyn Investigator>) -> MaturityParams {
    MaturityParams {
        store: Arc::clone(&fx.store),
        project_id: fx.pid.clone(),
        investigator: inv,
        model: "stub-model".into(),
        config: Default::default(),
        root_override: None,
        budgets: Budgets::default(),
        cancel: CancelToken::new(),
        sol_worker: None,
        on_progress: None,
    }
}

/// An answer rating every category.
pub fn full_answer() -> Value {
    let ids = [
        ("arithmetic", "moderate"),
        ("auditing", "weak"),
        ("access-controls", "satisfactory"),
        ("complexity", "moderate"),
        ("decentralization", "weak"),
        ("documentation", "weak"),
        ("transaction-ordering", "moderate"),
        ("low-level", "satisfactory"),
        ("testing", "moderate"),
    ];
    let cats: Vec<Value> = ids
        .iter()
        .map(|(id, r)| {
            json!({"id": id, "rating": r, "justification": format!("Rated {r} for {id}."),
                "evidence": [format!("src/Vault.sol:11: {id}")], "gaps": ["No document says why"]})
        })
        .collect();
    json!({"summary": "Ready for an audit once the gaps are written down.", "categories": cats})
}

/// The stub's answer: `text`, with a cost and token use.
pub fn answer(text: String) -> AssessOutput {
    AssessOutput {
        text,
        meta: BatchMeta {
            duration_ms: 5.0,
            num_turns: Some(3.0),
            cost_usd: Some(0.0125),
            usage: Some(usage(1000, 200, 0, 0)),
            ..Default::default()
        },
        limit: None,
    }
}

pub fn fenced(v: &Value) -> String {
    format!(
        "Here is the assessment.\n\n```json\n{}\n```\n",
        serde_json::to_string_pretty(v).unwrap()
    )
}
