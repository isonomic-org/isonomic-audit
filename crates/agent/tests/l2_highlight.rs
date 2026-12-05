// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The L2 highlight (spec 5.10): C9's notes, common and per chain family,
//! join the Solidity highlight for the chains `[sol] chains` or
//! `foundry.toml` names, only in batches with Solidity, inside R1's size
//! cap and its one-line fallback. Chain names come from the table in
//! `crates/core/data/l2-chains.json`, never from this file. The tech
//! highlights section of each family's prompt is committed under
//! `tests/fixtures/l2-highlights/<family>.md`; `ISONOMIC_UPDATE_SNAPSHOTS=1`
//! rewrites them. `xtask/c9/highlights.py --check` keeps `c9.json` equal
//! to what C9 at the pin and the catalogue give.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_agent::prompt::{
    AssembleParams, Assembled, L2_HIGHLIGHT, TECH_HIGHLIGHTS, assemble_prompt, l2_highlight,
};
use isonomic_audit_core::chains::{families, known_chains};
use serde_json::Value;

/// R1's section budget, in UTF-16 units.
const BUDGET: usize = 6000;
const HEADING: &str = "### L2 deployment";

fn strings(t: &[&str]) -> Vec<String> {
    t.iter().map(|s| (*s).to_owned()).collect()
}

fn names(pick: impl Fn(&isonomic_audit_core::chains::Chain) -> bool) -> Vec<String> {
    known_chains().iter().filter(|c| pick(c)).map(|c| c.name.clone()).collect()
}

/// One chain of the family, or of no family for `common`.
fn chain_of(family: &str) -> String {
    let want = (family != "common").then_some(family);
    names(|c| c.l2 && c.family.as_deref() == want).remove(0)
}

fn assemble(tags: &[&str], langs: Option<&[&str]>, chains: &[String]) -> Assembled {
    let (tags, langs) = (strings(tags), langs.map(strings));
    assemble_prompt(&AssembleParams {
        detected_tags: &tags,
        batch_languages: langs.as_deref(),
        l2_chains: chains,
        ..Default::default()
    })
}

fn sol(chains: &[String]) -> Assembled {
    assemble(&["solidity"], Some(&["solidity"]), chains)
}

#[test]
fn an_l2_from_the_config_joins_the_solidity_highlight() {
    for family in std::iter::once("common".to_owned()).chain(families()) {
        let mut chains = names(|c| !c.l2);
        chains.push(chain_of(&family));
        let a = sol(&chains);
        assert_eq!(a.meta.included_tags, ["solidity", "l2"], "{family}");
        let (s, l) = (a.prompt.find("### Solidity").unwrap(), a.prompt.find(HEADING).unwrap());
        assert!(s < l, "{family}: right after the Solidity highlight");
        for b in &L2_HIGHLIGHT.common {
            assert!(a.prompt.contains(b.as_str()), "{family}: common bullet {b}");
        }
        for (f, bullets) in &L2_HIGHLIGHT.families {
            for b in bullets {
                assert_eq!(a.prompt.contains(b.as_str()), *f == family, "{family}: {f}'s {b}");
            }
        }
    }
}

#[test]
fn no_l2_no_highlight() {
    for chains in [vec![], names(|c| !c.l2), strings(&["not-a-chain"])] {
        let a = sol(&chains);
        assert_eq!(a.meta.included_tags, ["solidity"], "{chains:?}");
        assert!(!a.prompt.contains(HEADING));
        assert!(l2_highlight(&chains).is_none());
    }
}

#[test]
fn only_with_solidity() {
    let all = names(|_| true);
    let rust = assemble(&["solidity", "rust"], Some(&["rust"]), &all);
    assert_eq!(rust.meta.included_tags, ["rust"], "not in a batch without Solidity");
    let untagged = assemble(&["rust"], Some(&["solidity", "rust"]), &all);
    assert_eq!(untagged.meta.included_tags, ["rust"], "not without the Solidity highlight");
    let mixed = assemble(&["rust", "solidity"], Some(&["rust", "solidity"]), &all);
    assert_eq!(mixed.meta.included_tags, ["rust", "solidity", "l2"]);
    let unfiltered = assemble(&["solidity"], None, &all);
    assert_eq!(unfiltered.meta.included_tags, ["solidity", "l2"]);
}

#[test]
fn fits_with_solidity_and_falls_back_with_the_rest() {
    let all = names(|_| true);
    let h = l2_highlight(&all).unwrap();
    let rendered: Vec<String> = h.bullets.iter().map(|b| format!("- {b}")).collect();
    let rendered = format!("### {}\n{}", h.title, rendered.join("\n"));
    assert!(rendered.encode_utf16().count() <= 3600, "{}", rendered.len());
    let a = sol(&all);
    assert!(!a.meta.dropped_to_fallback && a.meta.framework_tokens * 4 <= BUDGET);

    // Tags that fit without the L2 notes and not with them: the section
    // falls back to one line naming every highlight, the L2 one included.
    let mut tags = vec!["solidity"];
    let mut tipped = None;
    for h in TECH_HIGHLIGHTS.iter().filter(|h| h.tag != "solidity") {
        tags.push(&h.tag);
        let (without, with) = (assemble(&tags, None, &[]), assemble(&tags, None, &all));
        if without.meta.dropped_to_fallback {
            break;
        }
        if with.meta.dropped_to_fallback {
            tipped = Some(with);
            break;
        }
    }
    let a = tipped.expect("some set of highlights the L2 notes tip over the cap");
    assert!(a.prompt.contains("## Tech in this repo") && !a.prompt.contains(HEADING));
    assert!(a.prompt.contains(&format!("Solidity, {}", L2_HIGHLIGHT.title)), "named in the line");
    assert!(a.meta.included_tags.contains(&"l2".to_owned()));
}

#[test]
fn data_agrees_with_the_chain_table_and_the_catalogue() {
    let ours: BTreeSet<&str> = L2_HIGHLIGHT.families.keys().map(String::as_str).collect();
    let table = families();
    assert_eq!(ours, table.iter().map(String::as_str).collect(), "one bullet list per family");
    assert_eq!(L2_HIGHLIGHT.tag, "l2");
    assert_eq!(L2_HIGHLIGHT.languages, ["solidity"]);
    assert!(TECH_HIGHLIGHTS.iter().all(|h| h.tag != L2_HIGHLIGHT.tag), "a tag of its own");
    assert!((3..=8).contains(&L2_HIGHLIGHT.common.len()));
    for bullets in L2_HIGHLIGHT.families.values() {
        assert!((1..=3).contains(&bullets.len()));
    }

    // The generated file holds the catalogue's bullets, in its order.
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cat: Value =
        serde_json::from_str(&fs::read_to_string(repo.join("xtask/c9/catalogue.json")).unwrap())
            .unwrap();
    let mut want: Vec<(String, String)> = Vec::new();
    for b in cat["bullets"].as_array().unwrap() {
        let (f, text) = (b["family"].as_str().unwrap(), b["text"].as_str().unwrap());
        let text = match cat["families"][f].as_str() {
            Some(label) => format!("{label}: {text}"),
            None => text.to_owned(),
        };
        want.push((f.to_owned(), text));
    }
    let mut have: Vec<(String, String)> =
        L2_HIGHLIGHT.common.iter().map(|b| ("common".to_owned(), b.clone())).collect();
    for (f, bullets) in &L2_HIGHLIGHT.families {
        have.extend(bullets.iter().map(|b| (f.clone(), b.clone())));
    }
    want.sort_by_key(|(f, _)| (f != "common", f.clone()));
    assert_eq!(have, want);
    assert_eq!(cat["title"], L2_HIGHLIGHT.title.as_str());
}

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/l2-highlights")
}

/// The tech highlights section of a Solidity batch's prompt.
fn section(chains: &[String]) -> String {
    let p = sol(chains).prompt;
    let start = p.find("## Threat highlights").unwrap();
    let end = p[start + 1..].find("\n\n## ").map_or(p.len(), |i| start + 1 + i);
    format!("{}\n", &p[start..end])
}

#[test]
fn snapshots() {
    let update = std::env::var_os("ISONOMIC_UPDATE_SNAPSHOTS").is_some();
    let mut cases: Vec<(String, Vec<String>)> = std::iter::once("common".to_owned())
        .chain(families())
        .map(|f| {
            let chain = chain_of(&f);
            (f, vec![chain])
        })
        .collect();
    cases.push(("all".to_owned(), names(|_| true)));
    let mut seen = BTreeSet::new();
    for (name, chains) in cases {
        let path = dir().join(format!("{name}.md"));
        let text = section(&chains);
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
