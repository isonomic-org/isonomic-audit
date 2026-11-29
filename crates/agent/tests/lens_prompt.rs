// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Snapshots of every assembled lens prompt (spec section 9, "lenses"):
//! the whole prompt a lens pass sends, for one file the lens applies to,
//! is committed under `tests/fixtures/lens-prompts/<lens>.md`. A built-in
//! lens without a snapshot, or a snapshot without a lens, fails. Set
//! `ISONOMIC_UPDATE_SNAPSHOTS=1` to rewrite them after a deliberate change.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_agent::prompt::{
    AssembleParams, Lens, assemble_prompt, batch_slugs, build_investigate_prompt, builtin_lenses,
    languages_for_batch, lens_prompt,
};
use isonomic_audit_core::types::{CandidateMatch, FileRecord};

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

fn check(name: &str, got: &str) {
    let path = dir().join(format!("{name}.md"));
    if std::env::var_os("ISONOMIC_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(dir()).unwrap();
        fs::write(&path, got).unwrap();
        return;
    }
    let want = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{}: {e} (set ISONOMIC_UPDATE_SNAPSHOTS=1)", path.display()));
    assert_eq!(got, want, "{name}: the assembled lens prompt changed");
}

fn fixture_lens() -> Lens {
    Lens {
        name: FIXTURE.into(),
        title: "Fixture lens".into(),
        tags: vec!["solidity".into()],
        languages: vec!["solidity".into()],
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
        .filter_map(|e| e.ok()?.file_name().to_str()?.strip_suffix(".md").map(str::to_owned))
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
