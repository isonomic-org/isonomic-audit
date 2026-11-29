// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The built-in C6 lenses in `process` (spec 5.10, section 9 "lenses"):
//! Rust lenses run only on files of crates tagged `rust-chain`, and only
//! on the changed files of a run over a diff; C6's gated clusters run
//! only where the crate has what they need; the key-material lenses come
//! with the rest; the token-integration lens runs only on Solidity files
//! that call ERC-20 functions on another contract. With the stub investigator.

mod common;

use std::sync::Arc;

use common::{Fixture, setup};
use isonomic_audit_agent::prompt::builtin_lenses;
use isonomic_audit_core::config::LensScope;
use isonomic_audit_pipeline::{ProcessParams, Reinvestigate, process};
use isonomic_audit_scanner::tech::{DetectedTech, write_tech_json};
use isonomic_audit_testkit::stub::StubInvestigator;

fn tags(fx: &Fixture, tags: &[&str]) {
    let tech = DetectedTech {
        tags: tags.iter().map(|s| (*s).into()).collect(),
        sentinels: vec![],
        detected_at: "2026-01-01T00:00:00.000Z".into(),
        root_path: fx.root().display().to_string(),
    };
    write_tech_json(fx.store.root(), &fx.pid, &tech).unwrap();
}

fn write(fx: &Fixture, rel: &str, text: &str) {
    let path = fx.root().join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn params(fx: &Fixture, stub: &Arc<StubInvestigator>, scope: LensScope) -> ProcessParams {
    let mut p = fx.params(stub.clone());
    p.lenses = scope;
    p.lens_catalog = builtin_lenses().to_vec();
    p.reinvestigate = Reinvestigate::All;
    p
}

/// The lenses each file got, sorted, without the default pass.
fn lenses_for(stub: &StubInvestigator, file: &str) -> Vec<String> {
    let calls = stub.investigate_calls.lock().unwrap();
    let mut out: Vec<String> = calls
        .iter()
        .filter(|c| c.batch.iter().any(|r| r.file_path == file))
        .filter_map(|c| c.config.get("lens").and_then(|v| v.as_str()).map(str::to_owned))
        .collect();
    out.sort();
    out
}

/// A workspace with a key-handling crate (unsafe code, no async) and a
/// web crate that is not `rust-chain`.
fn workspace() -> Fixture {
    let fx = setup(&["keys/src/lib.rs", "keys/src/raw.rs", "web/src/main.rs", "tools/x.rs"]);
    write(&fx, "Cargo.toml", "[workspace]\nmembers = [\"keys\", \"web\"]\n");
    write(&fx, "keys/Cargo.toml", "[package]\nname = \"keys\"\n[dependencies]\nk256 = \"0.13\"\n");
    write(&fx, "keys/src/raw.rs", "pub fn get(p: *const u8) -> u8 { unsafe { *p } }\n");
    write(&fx, "web/Cargo.toml", "[package]\nname = \"web\"\n[dependencies]\ntokio = \"1\"\n");
    fx.add(&["keys/src/lib.rs", "keys/src/raw.rs", "web/src/main.rs", "tools/x.rs"]);
    tags(&fx, &["rust", "rust-chain"]);
    fx
}

#[tokio::test]
async fn rust_lenses_only_on_rust_chain_crates() {
    let fx = workspace();
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, LensScope::All)).await.unwrap();
    let keys = lenses_for(&stub, "keys/src/lib.rs");
    // Every cluster but those gated on what this crate lacks, and the two
    // key-material lenses.
    let mut want: Vec<String> = [
        "rs-unsafe-boundary",
        "rs-memory-safety",
        "rs-panic-dos",
        "rs-recursion-dos",
        "rs-error-handling",
        "rs-logic-correctness",
        "rs-static-hygiene",
        "rs-resource-handling",
        "rs-info-disclosure",
        "rs-zeroization",
        "rs-constant-time",
    ]
    .map(String::from)
    .to_vec();
    want.sort();
    assert_eq!(keys, want, "the gate is the crate's, not the file's");
    assert_eq!(lenses_for(&stub, "keys/src/raw.rs"), want);
    assert!(lenses_for(&stub, "web/src/main.rs").is_empty(), "not a rust-chain crate");
    assert!(lenses_for(&stub, "tools/x.rs").is_empty(), "in no crate");
}

#[tokio::test]
async fn rust_lenses_need_the_project_tag_and_the_change_set() {
    let fx = workspace();
    tags(&fx, &["rust"]);
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, LensScope::All)).await.unwrap();
    assert!(lenses_for(&stub, "keys/src/lib.rs").is_empty());

    tags(&fx, &["rust", "rust-chain"]);
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, LensScope::Changed);
    p.file_paths = Some(vec!["keys/src/raw.rs".into(), "web/src/main.rs".into()]);
    process(p).await.unwrap();
    assert_eq!(lenses_for(&stub, "keys/src/raw.rs").len(), 11);
    assert!(lenses_for(&stub, "keys/src/lib.rs").is_empty(), "not changed");
    assert!(lenses_for(&stub, "web/src/main.rs").is_empty());
}

#[tokio::test]
async fn async_and_concurrency_clusters_follow_the_crate() {
    let fx = workspace();
    write(
        &fx,
        "keys/Cargo.toml",
        "[package]\nname = \"keys\"\n[dependencies]\nk256 = \"0.13\"\ntokio = \"1\"\n",
    );
    write(&fx, "keys/src/lib.rs", "use std::sync::Mutex;\n");
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, LensScope::All)).await.unwrap();
    let got = lenses_for(&stub, "keys/src/lib.rs");
    for l in ["rs-async-runtime", "rs-concurrency-locking", "rs-concurrency-data-race"] {
        assert!(got.iter().any(|g| g == l), "{l} in {got:?}");
    }
    for l in ["rs-ffi-cross-language", "rs-layout-safety", "rs-input-os-safety"] {
        assert!(!got.iter().any(|g| g == l), "{l} in {got:?}");
    }
}

#[tokio::test]
async fn token_integration_only_where_an_erc20_is_called() {
    let fx = setup(&["src/Sale.sol", "src/Token.sol"]);
    write(
        &fx,
        "src/Sale.sol",
        "contract Sale {\n  function buy(uint256 a) external {\n    payToken.transferFrom(msg.sender, address(this), a);\n  }\n}\n",
    );
    write(
        &fx,
        "src/Token.sol",
        "contract Token {\n  function transfer(address to, uint256 v) external returns (bool) {}\n}\n",
    );
    fx.add(&["src/Sale.sol", "src/Token.sol"]);
    tags(&fx, &["solidity"]);
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, LensScope::All)).await.unwrap();
    let sale = lenses_for(&stub, "src/Sale.sol");
    let token = lenses_for(&stub, "src/Token.sol");
    // C5's twelve and units and decimals, and the token lens for Sale.
    assert_eq!(sale.len(), 14);
    assert!(sale.iter().any(|l| l == "sol-token-integration"));
    assert_eq!(token.len(), 13);
    assert!(!token.iter().any(|l| l == "sol-token-integration"));
}
