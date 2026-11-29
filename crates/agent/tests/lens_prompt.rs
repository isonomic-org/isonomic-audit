// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Snapshots of every assembled lens prompt (spec section 9, "lenses"):
//! the whole prompt a lens pass sends, for one file the lens applies to,
//! is committed under `tests/fixtures/lens-prompts/<lens>.md`. A built-in
//! lens without a snapshot, or a snapshot without a lens, fails. Set
//! `ISONOMIC_UPDATE_SNAPSHOTS=1` to rewrite them after a deliberate change.
//! A prompt longer than [`PART_BYTES`] is committed in parts split at line
//! ends, `<lens>.md`, `<lens>.2.md` and on, to keep files small.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_agent::prompt::{
    AssembleParams, Lens, assemble_prompt, batch_slugs, build_investigate_prompt, builtin_lenses,
    languages_for_batch, lens_prompt,
};
use isonomic_audit_core::types::{CandidateMatch, FileRecord};

/// The most bytes in one snapshot file.
const PART_BYTES: usize = 19 * 1024;

/// Exercises the mechanism on its own, apart from any built-in lens.
const FIXTURE: &str = "fixture";

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lens-prompts")
}

/// A file path in the lens's first language.
fn sample_path(lens: &Lens) -> String {
    let ext = match lens.languages.first().map(String::as_str) {
        None | Some("typescript") => "ts",
        Some("solidity") => "sol",
        Some("rust") => "rs",
        Some("python") => "py",
        Some("go") => "go",
        Some(other) => panic!("add an extension for {other} to sample_path"),
    };
    format!("src/sample.{ext}")
}

/// The lens pass's whole prompt for one file the lens applies to.
fn render(lens: &Lens) -> String {
    let path = sample_path(lens);
    assert!(lens.applies(&lens.tags, &path), "{}: the sample file is not selected", lens.name);
    let mut record = FileRecord::new("sample", &path);
    record.candidates.push(CandidateMatch::new("auth-bypass", &[3], String::new(), "sample hit"));
    let batch = vec![record];
    let slugs = batch_slugs(&batch);
    let langs = languages_for_batch(&[path.as_str()]);
    let base = assemble_prompt(&AssembleParams {
        detected_tags: &lens.tags,
        batch_slugs: &slugs,
        batch_languages: Some(&langs),
        project_info: Some("Sample project."),
        prompt_append: None,
    })
    .prompt;
    let template = lens_prompt(&base, lens);
    assert!(template.starts_with(&base), "{}: the lens is appended", lens.name);
    build_investigate_prompt(&template, "", &batch)
}

/// `text` in parts of at most [`PART_BYTES`], each ending at a line end
/// where the text has one.
fn parts(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = text;
    while rest.len() > PART_BYTES {
        let mut cut = PART_BYTES;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        let cut = rest[..cut].rfind('\n').map_or(cut, |i| i + 1);
        out.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    out.push(rest);
    out
}

fn part_path(name: &str, i: usize) -> PathBuf {
    dir().join(if i == 0 { format!("{name}.md") } else { format!("{name}.{}.md", i + 1) })
}

fn check(name: &str, got: &str) {
    let want_parts = parts(got);
    if std::env::var_os("ISONOMIC_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(dir()).unwrap();
        for (i, part) in want_parts.iter().enumerate() {
            fs::write(part_path(name, i), part).unwrap();
        }
        let mut stale = want_parts.len();
        while part_path(name, stale).is_file() {
            fs::remove_file(part_path(name, stale)).unwrap();
            stale += 1;
        }
        return;
    }
    let mut want = String::new();
    let mut i = 0;
    while let Ok(part) = fs::read_to_string(part_path(name, i)) {
        want.push_str(&part);
        i += 1;
    }
    assert!(
        i > 0,
        "{}: no snapshot (set ISONOMIC_UPDATE_SNAPSHOTS=1)",
        part_path(name, 0).display()
    );
    assert_eq!(got, want, "{name}: the assembled lens prompt changed");
    assert_eq!(i, want_parts.len(), "{name}: the snapshot's parts are not split as they would be");
}

fn fixture_lens() -> Lens {
    Lens {
        name: FIXTURE.into(),
        title: "Fixture lens".into(),
        tags: vec!["solidity".into()],
        languages: vec!["solidity".into()],
        requires: vec![],
        prompt: "\nTrace every external call to its callee before judging it.\n".into(),
    }
}

#[test]
fn every_assembled_lens_prompt_matches_its_snapshot() {
    let mut names = BTreeSet::new();
    for lens in builtin_lenses().iter().chain(std::iter::once(&fixture_lens())) {
        assert!(names.insert(lens.name.clone()), "{} is listed twice", lens.name);
        check(&lens.name, &render(lens));
    }
    let on_disk: BTreeSet<String> = fs::read_dir(dir())
        .unwrap()
        .filter_map(|e| {
            let stem = e.ok()?.file_name().to_str()?.strip_suffix(".md")?.to_owned();
            Some(match stem.rsplit_once('.') {
                Some((name, n)) if n.parse::<usize>().is_ok() => name.to_owned(),
                _ => stem,
            })
        })
        .collect();
    assert_eq!(on_disk, names, "a snapshot without a lens, or a lens without one");
}

#[test]
fn fixture_prompt_ends_with_the_lens_before_the_files() {
    let got = render(&fixture_lens());
    let lens_at = got.find("## Lens: Fixture lens\n\nTrace every external call").unwrap();
    let files_at = got.find("src/sample.sol").unwrap();
    assert!(lens_at < files_at, "the fragment belongs to the prompt, ahead of the target files");
    assert!(got.contains("### Solidity"), "the tech highlight is still there");
}
