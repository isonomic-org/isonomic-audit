// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C5's protocol threat profiles as tech highlights (spec 5.10): after the
//! Solidity and L2 highlights, only with the Solidity one, ranked, and the
//! first blocks to give way to R1's size budget, before its one-line
//! fallback. The section of each profile's prompt, and of all of them
//! with and without the L2 notes, is committed under
//! `tests/fixtures/threat-profiles/`; `ISONOMIC_UPDATE_SNAPSHOTS=1`
//! rewrites them. `xtask/c5/lenses.py --check` keeps the text equal to
//! C5's at the pin.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_agent::prompt::profiles::{FIRST_CHECKS, Form, plans, threat_profile};
use isonomic_audit_agent::prompt::{AssembleParams, Assembled, TECH_HIGHLIGHTS, assemble_prompt};
use isonomic_audit_core::chains::known_chains;
use isonomic_audit_core::profiles::known_profiles;

/// R1's section budget, in UTF-16 units.
const BUDGET: usize = 6000;
const HEADING: &str = "### Protocol threat profile: ";

fn strings(t: &[&str]) -> Vec<String> {
    t.iter().map(|s| (*s).to_owned()).collect()
}

fn every_profile() -> Vec<String> {
    known_profiles().iter().map(|p| p.name.clone()).collect()
}

fn every_chain() -> Vec<String> {
    known_chains().iter().map(|c| c.name.clone()).collect()
}

fn assemble(tags: &[&str], langs: Option<&[&str]>, chains: &[String], tp: &[String]) -> Assembled {
    let (tags, langs) = (strings(tags), langs.map(strings));
    assemble_prompt(&AssembleParams {
        detected_tags: &tags,
        batch_languages: langs.as_deref(),
        l2_chains: chains,
        threat_profiles: tp,
        ..Default::default()
    })
}

fn sol(chains: &[String], tp: &[String]) -> Assembled {
    assemble(&["solidity"], Some(&["solidity"]), chains, tp)
}

/// The tech highlights section of a prompt.
fn section(p: &str) -> &str {
    let start = p.find("## Threat highlights").or_else(|| p.find("## Tech in this repo")).unwrap();
    let end = p[start + 1..].find("\n\n## ").map_or(p.len(), |i| start + 1 + i);
    &p[start..end]
}

fn units(s: &str) -> usize {
    s.encode_utf16().count()
}

#[test]
fn each_profile_follows_the_solidity_highlight_in_full() {
    for p in known_profiles() {
        let t = threat_profile(&p.name).unwrap();
        let a = sol(&[], std::slice::from_ref(&p.name));
        assert_eq!(a.meta.threat_profiles, [p.name.as_str()], "{}", p.name);
        assert_eq!(a.meta.included_tags, ["solidity"], "{}: not a tech tag", p.name);
        let head = format!("{HEADING}{}\nProtocol classified as: **{}**.\n\n", p.title, p.title);
        let at = a.prompt.find(&head).unwrap_or_else(|| panic!("{}", p.name));
        assert!(a.prompt.find("### Solidity").unwrap() < at, "{}", p.name);
        assert!(a.prompt[at..].starts_with(&format!("{head}{}", t.full)), "{}: in full", p.name);
        assert!(units(section(&a.prompt)) < 4000, "{}: docs/solidity.md says so", p.name);
    }
}

#[test]
fn after_the_l2_highlight_and_ranked() {
    let names = strings(&["governance", "dex"]);
    let a = sol(&strings(&["l2"]), &names);
    let at = |s: &str| a.prompt.find(s).unwrap_or_else(|| panic!("{s}"));
    let (sol, l2) = (at("### Solidity"), at("### L2 deployment"));
    let (g, d) = (at(&format!("{HEADING}Governance")), at(&format!("{HEADING}DEX / AMM")));
    assert!(sol < l2 && l2 < g && g < d, "Solidity, L2, then the profiles in their order");
    assert!(
        a.prompt
            .contains("Protocol classified as: **Governance** with **DEX / AMM** characteristics.")
    );
    assert_eq!(a.meta.threat_profiles, names);
}

#[test]
fn only_with_the_solidity_highlight() {
    let all = every_profile();
    let rust = assemble(&["solidity", "rust"], Some(&["rust"]), &[], &all);
    assert!(rust.meta.threat_profiles.is_empty() && !rust.prompt.contains(HEADING));
    let untagged = assemble(&["rust"], Some(&["solidity"]), &[], &all);
    assert!(untagged.meta.threat_profiles.is_empty() && !untagged.prompt.contains(HEADING));
    let bare = assemble(&[], None, &[], &all);
    assert_eq!(bare.meta.framework_tokens, 0, "no section of their own");
    let mixed = assemble(&["rust", "solidity", "nextjs"], None, &[], &strings(&["bridge"]));
    let p = &mixed.prompt;
    assert!(p.find(HEADING).unwrap() < p.find("### Next.js").unwrap(), "right after Solidity");
}

#[test]
fn unknown_names_are_ignored() {
    let a = sol(&[], &strings(&["nft", "bridge", "token-sale"]));
    assert_eq!(a.meta.threat_profiles, ["bridge"]);
    assert_eq!(sol(&[], &[]).prompt, sol(&[], &strings(&["nft"])).prompt);
}

/// The forms a section took, read back from the prompt.
fn forms(p: &str, names: &[String]) -> Vec<Form> {
    names
        .iter()
        .map(|n| {
            let t = threat_profile(n).unwrap();
            let Some(at) = p.find(&format!("{HEADING}{}\n", t.title)) else { return Form::Dropped };
            let rest = &p[at..];
            let end = rest[1..].find("\n### ").map_or(rest.len(), |i| i + 1);
            if rest[..end].contains(t.full) { Form::Full } else { Form::Short }
        })
        .collect()
}

#[test]
fn the_budget_takes_the_first_plan_that_fits() {
    let all = every_profile();
    for chains in [vec![], strings(&["l2"]), every_chain()] {
        let a = sol(&chains, &all);
        let s = section(&a.prompt);
        assert!(!a.meta.dropped_to_fallback && units(s) <= BUDGET, "{chains:?}");
        let got = forms(&a.prompt, &all);
        let plans = plans(all.len());
        let i = plans.iter().position(|p| *p == got).expect("one of the plans");
        // No plan before it fits: no more was given up than needed.
        for (j, earlier) in plans[..i].iter().enumerate() {
            let more = render_with(&chains, &all, earlier);
            assert!(units(&more) > BUDGET, "{chains:?}: plan {j} fits too");
        }
        assert_eq!(section(&a.prompt), render_with(&chains, &all, &got), "{chains:?}");
        assert!(got[0] != Form::Dropped, "{chains:?}: the primary stays");
        let kept: Vec<&str> = all
            .iter()
            .zip(&got)
            .filter(|(_, f)| **f != Form::Dropped)
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(a.meta.threat_profiles, kept, "{chains:?}");
    }
    // Every L2 family on top of the Solidity highlight leaves the primary
    // its first checks; without the L2 notes it stays in full.
    assert_eq!(forms(&sol(&every_chain(), &all).prompt, &all)[0], Form::Short);
    assert_eq!(forms(&sol(&[], &all).prompt, &all)[0], Form::Full);
}

/// The section a plan gives, assembled by hand as `assemble_prompt` does.
fn render_with(chains: &[String], names: &[String], forms: &[Form]) -> String {
    let base = section(&sol(chains, &[]).prompt).to_owned();
    let ranked: Vec<_> = names.iter().map(|n| threat_profile(n).unwrap()).collect();
    let blocks = isonomic_audit_agent::prompt::profiles::render(&ranked, forms);
    if blocks.is_empty() { base } else { format!("{base}\n\n{}", blocks.join("\n\n")) }
}

#[test]
fn profiles_give_way_before_the_fallback() {
    // However many tech highlights fit without the profiles, they still
    // fit with them: the profiles are dropped first.
    let all = every_profile();
    let mut tags = vec!["solidity"];
    let mut checked = 0;
    for h in TECH_HIGHLIGHTS.iter().filter(|h| h.tag != "solidity") {
        tags.push(&h.tag);
        let without = assemble(&tags, None, &every_chain(), &[]);
        let with = assemble(&tags, None, &every_chain(), &all);
        assert_eq!(with.meta.dropped_to_fallback, without.meta.dropped_to_fallback, "{tags:?}");
        if without.meta.dropped_to_fallback {
            assert!(with.meta.threat_profiles.is_empty() && !with.prompt.contains(HEADING));
            assert_eq!(with.prompt, without.prompt, "the fallback names no profile");
            break;
        }
        assert!(units(section(&with.prompt)) <= BUDGET);
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn short_form_is_the_first_checks() {
    let names = strings(&["lending", "dex"]);
    let a = sol(&every_chain(), &names);
    let got = forms(&a.prompt, &names);
    assert!(got.iter().all(|f| *f != Form::Full), "{got:?}");
    for (n, f) in names.iter().zip(&got) {
        if *f == Form::Short {
            let t = threat_profile(n).unwrap();
            assert!(t.short.starts_with(FIRST_CHECKS));
            assert!(a.prompt.contains(t.short) && !a.prompt.contains(t.full));
        }
    }
}

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/threat-profiles")
}

#[test]
fn snapshots() {
    let update = std::env::var_os("ISONOMIC_UPDATE_SNAPSHOTS").is_some();
    let mut cases: Vec<(String, Vec<String>, Vec<String>)> =
        every_profile().into_iter().map(|n| (n.clone(), vec![], vec![n])).collect();
    cases.push(("all".to_owned(), vec![], every_profile()));
    cases.push(("all-with-l2".to_owned(), every_chain(), every_profile()));
    let mut seen = BTreeSet::new();
    for (name, chains, tp) in cases {
        let path = dir().join(format!("{name}.md"));
        let text = format!("{}\n", section(&sol(&chains, &tp).prompt));
        seen.insert(format!("{name}.md"));
        if update {
            fs::create_dir_all(dir()).unwrap();
            fs::write(&path, &text).unwrap();
        }
        let want = fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(text, want, "{name}: snapshot differs (ISONOMIC_UPDATE_SNAPSHOTS=1)");
    }
    let on_disk: BTreeSet<String> = fs::read_dir(dir())
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(on_disk, seen, "a snapshot without a case");
}
