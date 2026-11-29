// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C7's slug catalogue (spec 5.10): the files `xtask/c7/slugs.py` writes
//! agree with each other, every slug has a one-line note and an SC label,
//! no slug collides with R1's notes or the Solidity analyzer's lints, and
//! every Solidity lens carries the list. `slugs.py --check` keeps the
//! files equal to what C7 at the pin gives.

use std::collections::BTreeMap;

use isonomic_audit_agent::prompt::{builtin_lenses, note_for_slug};
use isonomic_audit_core::sc_label::{sc_label, sc_labels};
use isonomic_audit_sol::sol::SolLint;

const NOTES: &str = include_str!("../prompts/slug-notes/c7.json");
const LIST: &str = include_str!("../prompts/lenses/sol-slugs.md");
const R1_NOTES: &[&str] = &[
    include_str!("../prompts/slug-notes/r1-01.json"),
    include_str!("../prompts/slug-notes/r1-02.json"),
];

fn notes() -> BTreeMap<String, String> {
    serde_json::from_str(NOTES).unwrap()
}

/// Snapshot of the catalogue's shape: its size, and a few slugs with the
/// labels `docs/slugs.md` gives them.
#[test]
fn catalogue_snapshot() {
    let notes = notes();
    assert_eq!(notes.len(), 38);
    let keys: Vec<&str> = notes.keys().map(String::as_str).collect();
    assert_eq!(keys.first(), Some(&"sol-arbitrary-storage-location"));
    assert_eq!(keys.last(), Some(&"sol-weak-sources-randomness"));
    for (slug, label) in [
        ("sol-authorization-txorigin", "SC01"),
        ("sol-insufficient-access-control", "SC01"),
        ("sol-lack-of-precision", "SC03"),
        ("sol-requirement-violation", "SC04"),
        ("sol-reentrancy", "SC05"),
        ("sol-unchecked-return-values", "SC06"),
        ("sol-overflow-underflow", "SC08"),
        ("sol-weak-sources-randomness", "SC09"),
        ("sol-dos-gas-limit", "SC10"),
    ] {
        assert_eq!(sc_label(slug), Some(label), "{slug}");
    }
}

#[test]
fn every_slug_has_a_note_and_a_label() {
    let notes = notes();
    let labelled: Vec<&str> = sc_labels().map(|(s, _)| s).collect();
    let noted: Vec<&str> = notes.keys().map(String::as_str).collect();
    assert_eq!(labelled, noted, "the SC labels and the notes list the same slugs");
    for (slug, note) in &notes {
        assert!(slug.starts_with("sol-"), "{slug}");
        assert!(!note.trim().is_empty() && !note.contains('\n'), "{slug}: one line");
        assert_eq!(note_for_slug(slug), Some(note.as_str()), "{slug}: read with R1's notes");
    }
}

#[test]
fn no_slug_collides() {
    for file in R1_NOTES {
        let r1: BTreeMap<String, String> = serde_json::from_str(file).unwrap();
        for slug in notes().keys() {
            assert!(!r1.contains_key(slug), "{slug} is one of R1's slugs");
        }
    }
    for slug in notes().keys() {
        let id = slug.strip_prefix("sol-").unwrap();
        assert!(id.parse::<SolLint>().is_err(), "{slug} is a Solidity analyzer slug");
    }
}

#[test]
fn every_solidity_lens_lists_the_slugs() {
    let notes = notes();
    let lines: Vec<&str> = LIST.lines().filter(|l| l.starts_with("- `")).collect();
    assert_eq!(lines.len(), notes.len());
    for (line, (slug, note)) in lines.iter().zip(&notes) {
        assert!(line.starts_with(&format!("- `{slug}` (")), "{line}");
        assert!(line.ends_with(&format!("): {note}")), "{line}");
    }
    let mut solidity = 0;
    for lens in builtin_lenses() {
        let listed = lens.prompt.contains("### Known Solidity slugs");
        if lens.languages.iter().any(|l| l == "solidity") {
            solidity += 1;
            assert!(listed && lens.prompt.ends_with(LIST.trim()), "{}", lens.name);
        } else {
            assert!(!listed, "{}", lens.name);
        }
    }
    assert_eq!(
        solidity, 16,
        "C5's twelve lenses, the token-integration lens and C6's three whole-contract lenses"
    );
}

/// `docs/slugs.md` justifies each label; its table must give the same ones.
#[test]
fn the_docs_table_gives_the_labels() {
    let doc = include_str!("../../../docs/slugs.md");
    let rows: Vec<(&str, &str)> = doc
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| {
            let (slug, rest) = l.split_once("` | ")?;
            Some((slug, rest.split_once(' ')?.0))
        })
        .collect();
    let labels: Vec<(&str, &str)> = sc_labels().collect();
    assert_eq!(rows, labels);
}
