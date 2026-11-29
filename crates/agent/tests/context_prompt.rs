// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Snapshots of the context-building prompt and of lens passes carrying
//! what the run attaches (spec 5.10): the context ahead of the lens, the
//! spec documents after the specification-compliance lens and the blast
//! radius after the differential-review lens. Committed under
//! `tests/fixtures/context-prompts/`; set `ISONOMIC_UPDATE_SNAPSHOTS=1` to
//! rewrite them after a deliberate change.

use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_agent::prompt::blast_radius::{ChangedFile, Radius, outline, render};
use isonomic_audit_agent::prompt::{
    LensAttachments, SpecDoc, builtin_lenses, context_prompt, lens_prompt_with,
};

const SALE: &str = "\
pragma solidity ^0.8.20;

contract Sale {
    uint256 public price; // D18{UoA/tok}

    function buy(uint256 usdc) external returns (uint256 tokens) {
        tokens = usdc * 1e18 / price;
        payToken.transferFrom(msg.sender, address(this), usdc);
    }
}
";

/// The investigation prompt the lens is appended to; its own snapshots are
/// in `lens-prompts/`.
const BASE: &str = "<investigation prompt>";

fn check(name: &str, got: &str) {
    let path: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/context-prompts").join(name);
    if std::env::var_os("ISONOMIC_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, got).unwrap();
        return;
    }
    let want = fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!("{}: no snapshot (set ISONOMIC_UPDATE_SNAPSHOTS=1)", path.display())
    });
    assert_eq!(got, want, "{name} changed");
}

fn lens(name: &str) -> &'static isonomic_audit_agent::prompt::Lens {
    builtin_lenses().iter().find(|l| l.name == name).unwrap()
}

fn tail(prompt: &str) -> &str {
    // The lens text itself is in the lens-prompt snapshots; keep what is
    // around it.
    &prompt[prompt.rfind("#### Cross-contract patterns").unwrap()..]
}

#[test]
fn the_context_prompt_matches_its_snapshot() {
    check("context.md", &context_prompt("src/Sale.sol", SALE));
}

#[test]
fn lens_passes_carry_what_the_run_attaches() {
    let contexts = vec![(
        "src/Sale.sol".to_owned(),
        "##### `Sale.buy` (L6-L9)\n- Assumes: `price` is D18 (`nothing found`).".to_owned(),
    )];
    let docs = vec![SpecDoc {
        path: "docs/SPEC.md".into(),
        text: "Buyers pay in a 6-decimal stablecoin.\n```\nprice = 0.10 USD\n```\n".into(),
        truncated: false,
    }];
    let file = ChangedFile {
        path: "src/Sale.sol".into(),
        ranges: Some(vec![(7, 7)]),
        outline: outline(SALE),
    };
    let mut radius = Radius::default();
    radius.calls.entry("buy".into()).or_default().add("src/Router.sol", 12);
    radius.tests.entry("Sale".into()).or_default().insert("test/Sale.t.sol".into(), 2);
    radius.notes.push("Searched 3 files.".into());
    let blast = render("`origin/main`", &[&file], &radius);
    let a = LensAttachments { contexts: &contexts, spec_docs: &docs, blast_radius: Some(&blast) };

    let spec = lens_prompt_with(BASE, lens("sol-spec-compliance"), &a);
    let head = &spec[..spec.find("## Lens:").unwrap()];
    check("with-context.md", head);
    check("spec-compliance-tail.md", tail(&spec));
    assert!(!spec.contains("Blast radius"));

    let diff = lens_prompt_with(BASE, lens("sol-differential-review"), &a);
    assert!(diff.starts_with(head), "the same context goes ahead of every lens");
    check("differential-review-tail.md", tail(&diff));
    assert!(!diff.contains("Buyers pay"));

    let units = lens_prompt_with(BASE, lens("sol-units-decimals"), &a);
    assert!(
        units.starts_with(head) && !units.contains("Buyers pay") && !units.contains("Blast radius")
    );
}
