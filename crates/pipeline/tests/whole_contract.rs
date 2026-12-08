// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The context-building pass and C6's whole-contract lenses in `process`
//! (spec 5.10): the context is built once per file content and prompt
//! version, cached across runs and put ahead of every lens pass; a
//! failure leaves the lenses without it; spec documents gate and feed the
//! specification-compliance lens; the differential-review lens runs only
//! over a diff, on its changed contracts, with their blast radius.

mod common;

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};

use common::{Fixture, setup};
use isonomic_audit_agent::prompt::{Lens, PROMPT_VERSION, builtin_lenses};
use isonomic_audit_core::config::LensScope;
use isonomic_audit_core::registry::{BatchMeta, ContextOutput, InvestigateError};
use isonomic_audit_core::types::Usage;
use isonomic_audit_pipeline::{DiffBase, ProcessParams, Reinvestigate, process};
use isonomic_audit_scanner::tech::{DetectedTech, write_tech_json};
use isonomic_audit_testkit::stub::StubInvestigator;

const SALE: &str = "contract Sale {\n    function buy(uint256 a) external returns (uint256) {\n        return a * 1e12;\n    }\n}\n";

fn solidity(fx: &Fixture) {
    let tech = DetectedTech {
        tags: vec!["solidity".into()],
        sentinels: vec![],
        detected_at: "2026-01-01T00:00:00.000Z".into(),
        root_path: fx.root().display().to_string(),
    };
    write_tech_json(fx.store.root(), &fx.pid, &tech).unwrap();
}

fn write(fx: &Fixture, rel: &str, text: &str) {
    let p = fx.root().join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, text).unwrap();
}

fn builtin(names: &[&str]) -> Vec<Lens> {
    builtin_lenses().iter().filter(|l| names.contains(&l.name.as_str())).cloned().collect()
}

fn params(fx: &Fixture, stub: &Arc<StubInvestigator>, lenses: &[&str]) -> ProcessParams {
    let mut p = fx.params(stub.clone());
    p.lenses = LensScope::All;
    p.lens_catalog = builtin(lenses);
    p.reinvestigate = Reinvestigate::All;
    p
}

/// `(lens, prompt)` of every lens pass.
fn lens_prompts(stub: &StubInvestigator) -> Vec<(String, String)> {
    let calls = stub.investigate_calls.lock().unwrap();
    calls
        .iter()
        .filter_map(|c| {
            let lens = c.config.get("lens")?.as_str()?.to_owned();
            Some((lens, c.prompt_template.clone()))
        })
        .collect()
}

fn context_calls(stub: &StubInvestigator) -> Vec<String> {
    stub.context_calls.lock().unwrap().iter().map(|c| c.file_path.clone()).collect()
}

fn fixture() -> Fixture {
    let fx = setup(&["src/Sale.sol", "src/app.ts"]);
    write(&fx, "src/Sale.sol", SALE);
    fx.add(&["src/Sale.sol", "src/app.ts"]);
    solidity(&fx);
    fx
}

#[tokio::test]
async fn context_is_built_once_cached_and_invalidated() {
    let fx = fixture();
    let entry = fx.store.root().context_record_path(&fx.pid, "src/Sale.sol").unwrap();

    let stub = Arc::new(StubInvestigator::new());
    let out = process(params(&fx, &stub, &["sol-units-decimals"])).await.unwrap();
    assert_eq!(context_calls(&stub), ["src/Sale.sol"], "Solidity files with a lens pass only");
    assert!(stub.context_calls.lock().unwrap()[0].prompt.contains("return a * 1e12;"));
    assert_eq!((out.context_pass_count, out.context_cache_hits), (1, 0));
    let prompts = lens_prompts(&stub);
    assert_eq!(prompts.len(), 1);
    let (ctx, lens) = (
        prompts[0].1.find("stub context for src/Sale.sol").unwrap(),
        prompts[0].1.find("## Lens: Units and decimals").unwrap(),
    );
    assert!(ctx < lens, "the context goes ahead of the lens");
    let cached: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&entry).unwrap()).unwrap();
    assert_eq!(cached["promptVersion"], PROMPT_VERSION);
    assert_eq!(cached["context"], "stub context for src/Sale.sol");

    // A rerun over the same bytes uses the cache.
    let stub = Arc::new(StubInvestigator::new());
    let out = process(params(&fx, &stub, &["sol-units-decimals"])).await.unwrap();
    assert!(context_calls(&stub).is_empty());
    assert_eq!((out.context_pass_count, out.context_cache_hits), (0, 1));
    assert!(lens_prompts(&stub)[0].1.contains("stub context for src/Sale.sol"));

    // An edit to the file makes it stale.
    write(&fx, "src/Sale.sol", &SALE.replace("1e12", "1e6"));
    let stub = Arc::new(
        StubInvestigator::new()
            .with_context(|_| Ok(Some(ContextOutput { text: "v2".into(), ..Default::default() }))),
    );
    let out = process(params(&fx, &stub, &["sol-units-decimals"])).await.unwrap();
    assert_eq!((out.context_pass_count, out.context_cache_hits), (1, 0));
    assert!(fs::read_to_string(&entry).unwrap().contains("\"v2\""));

    // So does another prompt version.
    let text = fs::read_to_string(&entry).unwrap().replace(PROMPT_VERSION, "r1-old");
    fs::write(&entry, text).unwrap();
    let stub = Arc::new(StubInvestigator::new());
    let out = process(params(&fx, &stub, &["sol-units-decimals"])).await.unwrap();
    assert_eq!((out.context_pass_count, out.context_cache_hits), (1, 0));

    // No lens pass, no context pass.
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, &["sol-units-decimals"]);
    p.lenses = LensScope::None;
    process(p).await.unwrap();
    assert!(context_calls(&stub).is_empty());
}

#[tokio::test]
async fn a_failed_context_pass_leaves_the_lenses_without_it() {
    let fx = fixture();
    let stub = Arc::new(
        StubInvestigator::new().with_context(|_| Err(InvestigateError::Failed("boom".into()))),
    );
    let out = process(params(&fx, &stub, &["sol-units-decimals"])).await.unwrap();
    assert_eq!(out.error_batch_count, 0);
    assert!(
        out.warnings.iter().any(|w| w.contains("src/Sale.sol failed (boom)")),
        "{:?}",
        out.warnings
    );
    let prompts = lens_prompts(&stub);
    assert_eq!(prompts.len(), 1);
    assert!(!prompts[0].1.contains("## Function context"));
    assert!(!fx.store.root().context_record_path(&fx.pid, "src/Sale.sol").unwrap().exists());

    // A quota stop fails the batch and the run stops.
    let stub = Arc::new(
        StubInvestigator::new()
            .with_context(|_| Err(InvestigateError::QuotaExhausted("out".into()))),
    );
    let out = process(params(&fx, &stub, &["sol-units-decimals"])).await.unwrap();
    assert_eq!(out.error_batch_count, 1);
    assert_eq!(out.stopped.as_ref().and_then(|s| s.quota()), Some("out"));
    assert!(lens_prompts(&stub).is_empty());
}

#[tokio::test]
async fn a_large_file_gets_no_context() {
    let fx = fixture();
    let big = format!("{SALE}{}", "// pad\n".repeat(40_000));
    write(&fx, "src/Sale.sol", &big);
    let stub = Arc::new(StubInvestigator::new());
    let out = process(params(&fx, &stub, &["sol-units-decimals"])).await.unwrap();
    assert!(context_calls(&stub).is_empty());
    assert_eq!(lens_prompts(&stub).len(), 1);
    assert!(out.warnings.iter().any(|w| w.contains("larger than 192 KiB")), "{:?}", out.warnings);
}

#[tokio::test]
async fn spec_compliance_needs_readable_spec_docs() {
    let fx = fixture();
    let lenses = ["sol-spec-compliance"];
    // None listed: the lens does not run, and so no context is built.
    let stub = Arc::new(StubInvestigator::new());
    process(params(&fx, &stub, &lenses)).await.unwrap();
    assert!(lens_prompts(&stub).is_empty());
    assert!(context_calls(&stub).is_empty());

    // Listed but unreadable: the same, with warnings.
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, &lenses);
    p.spec_docs = vec!["docs/SPEC.md".into(), "../outside.md".into()];
    let out = process(p).await.unwrap();
    assert!(lens_prompts(&stub).is_empty());
    assert!(out.warnings.iter().any(|w| w.contains("none could be read")), "{:?}", out.warnings);

    // Readable: the lens runs on Solidity files with the documents.
    write(&fx, "docs/SPEC.md", "Buyers pay 1 token per 0.10 of the stablecoin.\n");
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, &lenses);
    p.spec_docs = vec!["docs/SPEC.md".into()];
    process(p).await.unwrap();
    let prompts = lens_prompts(&stub);
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].1.contains("#### `docs/SPEC.md`\n\n```text\nBuyers pay 1 token"));
    assert!(prompts[0].1.contains("## Function context"));
}

fn git(root: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["-c", "user.name=T", "-c", "user.email=t@example.invalid"])
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap()
        .success();
    assert!(ok, "git {args:?}");
}

#[tokio::test]
async fn differential_review_only_on_a_diffs_changed_contracts() {
    let fx = setup(&[]);
    let root = fx.root().to_owned();
    write(&fx, "src/Sale.sol", SALE);
    write(
        &fx,
        "src/Router.sol",
        "contract Router { function go(Sale s) external { s.buy(1); } }\n",
    );
    write(
        &fx,
        "test/Sale.t.sol",
        "contract SaleTest { function test_buy() public { sale.buy(2); } }\n",
    );
    write(&fx, "src/app.ts", "export const a = 1;\n");
    git(&root, &["init", "-q"]);
    git(&root, &["add", "."]);
    git(&root, &["commit", "-q", "-m", "base"]);
    write(&fx, "src/Sale.sol", &SALE.replace("1e12", "1e6"));
    write(
        &fx,
        "test/Sale.t.sol",
        "contract SaleTest { Sale sale; function test_buy() public { sale.buy(3); } }\n",
    );
    let changed = ["src/Sale.sol", "test/Sale.t.sol", "src/app.ts"];
    fx.add(&changed);
    solidity(&fx);
    let lenses = ["sol-differential-review"];

    // Over listed files, without a diff, it does not run.
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, &lenses);
    p.file_paths = Some(changed.map(str::to_owned).to_vec());
    process(p).await.unwrap();
    assert!(lens_prompts(&stub).is_empty());

    // Over a diff: on the changed contract only, not its test or the script.
    let stub = Arc::new(StubInvestigator::new());
    let mut p = params(&fx, &stub, &lenses);
    p.file_paths = Some(changed.map(str::to_owned).to_vec());
    p.diff_base = Some(DiffBase::Ref("HEAD".into()));
    process(p).await.unwrap();
    let calls = stub.investigate_calls.lock().unwrap().clone();
    let lens_files: Vec<&str> = calls
        .iter()
        .filter(|c| c.config.get("lens").is_some())
        .flat_map(|c| c.batch.iter().map(|r| r.file_path.as_str()))
        .collect();
    assert_eq!(lens_files, ["src/Sale.sol"]);
    let prompts = lens_prompts(&stub);
    let blast = &prompts[0].1[prompts[0].1.find("### Blast radius of the change").unwrap()..];
    assert!(blast.contains("taken against `HEAD`"), "{blast}");
    assert!(blast.contains("#### `src/Sale.sol`\n\nChanged lines: 3.\n"), "{blast}");
    assert!(
        blast.contains("- `Sale.buy` (L2-L4): 1 call site(s), blast radius LOW (src/Router.sol:1); tests naming it: test/Sale.t.sol (1 line(s))."),
        "{blast}"
    );
    assert!(blast.contains("Contract `Sale`: tests naming it: test/Sale.t.sol"), "{blast}");
    assert_eq!(context_calls(&stub), ["src/Sale.sol"]);
}

/// Two Solidity files in one batch, so that both context passes are in
/// the same batch.
fn two_files() -> Fixture {
    let fx = setup(&["src/A.sol", "src/B.sol"]);
    write(&fx, "src/A.sol", SALE);
    write(&fx, "src/B.sol", SALE);
    fx.add(&["src/A.sol", "src/B.sol"]);
    solidity(&fx);
    fx
}

fn costly(text: &str) -> ContextOutput {
    let usage =
        Usage { input_tokens: 100u64.into(), output_tokens: 20u64.into(), ..Default::default() };
    let meta = BatchMeta { cost_usd: Some(0.25), usage: Some(usage), ..Default::default() };
    ContextOutput { text: text.into(), meta }
}

fn batched(fx: &Fixture, stub: &Arc<StubInvestigator>) -> ProcessParams {
    let mut p = params(fx, stub, &["sol-units-decimals"]);
    p.batch_size = Some(2);
    p
}

#[tokio::test]
async fn context_passes_count_toward_the_totals() {
    let base = {
        let fx = two_files();
        let stub = Arc::new(StubInvestigator::new());
        process(batched(&fx, &stub)).await.unwrap()
    };
    let fx = two_files();
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = events.clone();
    let stub = Arc::new(StubInvestigator::new().with_context(|_| Ok(Some(costly("c")))));
    let mut p = batched(&fx, &stub);
    p.on_progress = Some(Arc::new(move |e| seen.lock().unwrap().push(e.message)));
    let out = process(p).await.unwrap();
    assert_eq!(out.context_pass_count, 2);
    let cost = out.total_cost_usd.unwrap_or(0.0) - base.total_cost_usd.unwrap_or(0.0);
    assert!((cost - 0.5).abs() < 1e-9, "{out:?}");
    assert_eq!(out.total_tokens - base.total_tokens, 240);
    let events = events.lock().unwrap();
    assert!(events.iter().any(|m| m == "Building the function context of src/B.sol"), "{events:?}");
}

#[tokio::test]
async fn a_spend_limit_stops_between_context_passes() {
    let fx = two_files();
    let stub = Arc::new(StubInvestigator::new().with_context(|_| Ok(Some(costly("c")))));
    let mut p = batched(&fx, &stub);
    p.budgets.max_cost_usd = Some(0.1);
    let out = process(p).await.unwrap();
    assert_eq!(context_calls(&stub).len(), 1, "the limit is checked before each pass");
    assert!(matches!(out.stopped, Some(isonomic_audit_pipeline::StopReason::Cost { .. })));
    assert!(lens_prompts(&stub).is_empty());
}

#[tokio::test]
async fn a_cancelled_run_stops_between_context_passes() {
    let fx = two_files();
    // The first pass succeeds; the run is cancelled while it runs.
    let stub = Arc::new(StubInvestigator::new().with_context(|p| {
        p.cancel.cancel();
        Ok(Some(ContextOutput { text: "c".into(), ..Default::default() }))
    }));
    let out = process(batched(&fx, &stub)).await.unwrap();
    assert_eq!(context_calls(&stub), ["src/A.sol"]);
    assert!(lens_prompts(&stub).is_empty());
    assert_eq!(out.error_batch_count, 1);
}

#[tokio::test]
async fn cached_contexts_are_used_without_a_context_pass() {
    let fx = two_files();
    let stub = Arc::new(StubInvestigator::new());
    process(batched(&fx, &stub)).await.unwrap();
    // A is stale, and this investigator has no context pass: B's cached
    // context is still used.
    write(&fx, "src/A.sol", &SALE.replace("1e12", "1e6"));
    let stub = Arc::new(StubInvestigator::new().with_context(|_| Ok(None)));
    let out = process(batched(&fx, &stub)).await.unwrap();
    assert_eq!((out.context_pass_count, out.context_cache_hits), (0, 1));
    let prompts = lens_prompts(&stub);
    assert_eq!(prompts.len(), 1);
    assert!(prompts[0].1.contains("stub context for src/B.sol"));
    assert!(!prompts[0].1.contains("stub context for src/A.sol"));
}
