// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Prompt parity with R1's eleven committed prompt samples, and a port of
//! R1's `prompt-assemble.test.ts`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use isonomic_audit_agent::prompt::{
    AssembleParams, CORE_PROMPT, TECH_HIGHLIGHTS, WRAPPER_DIFFERENCES, assemble_prompt,
    batch_slugs, build_investigate_prompt, languages_for_batch,
};
use isonomic_audit_core::types::{CandidateMatch, FileRecord};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Scenario {
    name: String,
    detected_tags: Vec<String>,
    files: Vec<ScenarioFile>,
    project_info: Option<String>,
    prompt_append: Option<String>,
}

#[derive(Deserialize)]
struct ScenarioFile {
    path: String,
    candidates: Vec<ScenarioCandidate>,
}

#[derive(Deserialize)]
struct ScenarioCandidate {
    slug: String,
    lines: Vec<u32>,
    pattern: String,
}

#[derive(Deserialize)]
struct Difference {
    r1: String,
    ours: String,
}

fn batch(s: &Scenario) -> Vec<FileRecord> {
    s.files
        .iter()
        .map(|f| {
            let mut r = FileRecord::new("sample", &f.path);
            r.candidates = f
                .candidates
                .iter()
                .map(|c| CandidateMatch::new(&c.slug, &c.lines, String::new(), &c.pattern))
                .collect();
            r
        })
        .collect()
}

#[test]
fn prompt_samples_match_r1() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/prompt-samples");
    let diffs: Vec<Difference> = serde_json::from_str(WRAPPER_DIFFERENCES).unwrap();
    let mut names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    names.sort();
    assert_eq!(names.len(), 11, "R1 commits eleven samples");
    for path in names {
        let s: Scenario = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        let b = batch(&s);
        let slugs = batch_slugs(&b);
        let langs =
            languages_for_batch(&b.iter().map(|r| r.file_path.as_str()).collect::<Vec<_>>());
        let assembled = assemble_prompt(&AssembleParams {
            detected_tags: &s.detected_tags,
            batch_slugs: &slugs,
            batch_languages: Some(&langs),
            project_info: s.project_info.as_deref(),
            prompt_append: s.prompt_append.as_deref(),
            l2_chains: &[],
            threat_profiles: &[],
        });
        let ours = build_investigate_prompt(&assembled.prompt, "", &b);
        let mut want = fs::read_to_string(dir.join(format!("{}.md", s.name))).unwrap();
        for d in &diffs {
            assert_eq!(want.matches(&d.r1).count(), 1, "{}: {}", s.name, d.r1);
            want = want.replacen(&d.r1, &d.ours, 1);
        }
        if ours != want {
            let at = ours.bytes().zip(want.bytes()).take_while(|(a, b)| a == b).count();
            panic!(
                "{}: first difference at byte {at}\nours: {:?}\nwant: {:?}",
                s.name,
                &ours[at.saturating_sub(40)..(at + 80).min(ours.len())],
                &want[at.saturating_sub(40)..(at + 80).min(want.len())]
            );
        }
    }
}

fn tags(t: &[&str]) -> Vec<String> {
    t.iter().map(|s| (*s).to_owned()).collect()
}

fn assemble(detected: &[&str], slugs: &[&str]) -> isonomic_audit_agent::prompt::Assembled {
    let (d, s) = (tags(detected), tags(slugs));
    assemble_prompt(&AssembleParams { detected_tags: &d, batch_slugs: &s, ..Default::default() })
}

#[test]
fn core_only_without_tech_or_slugs() {
    let a = assemble(&[], &[]);
    assert_eq!(a.prompt, CORE_PROMPT);
    assert!(a.meta.included_tags.is_empty() && !a.meta.dropped_to_fallback);
}

#[test]
fn only_detected_highlights() {
    let a = assemble(&["nextjs", "react"], &[]);
    assert!(a.prompt.contains("### Next.js") && a.prompt.contains("### React"));
    assert!(!a.prompt.contains("### Django") && !a.prompt.contains("### Laravel"));
    assert_eq!(a.meta.included_tags, ["nextjs", "react"]);
    assert!(!a.meta.dropped_to_fallback);
}

#[test]
fn unknown_tags_ignored() {
    let a = assemble(&["bogus-framework", "another-fake"], &[]);
    assert_eq!(a.prompt, CORE_PROMPT);
    assert!(a.meta.included_tags.is_empty());
}

#[test]
fn slug_notes_only_for_batch_slugs() {
    let a = assemble(&[], &["xss", "sql-injection"]);
    assert!(a.prompt.contains("`xss`") && a.prompt.contains("`sql-injection`"));
    assert!(!a.prompt.contains("`open-redirect`"));
    assert_eq!(a.meta.slugs_with_notes, 2);
}

#[test]
fn info_and_append_come_last() {
    let (d, s) = (tags(&["nextjs"]), tags(&["xss"]));
    let a = assemble_prompt(&AssembleParams {
        detected_tags: &d,
        batch_slugs: &s,
        batch_languages: None,
        project_info: Some("## Internal stuff\n\nPay attention to the auth shim."),
        prompt_append: Some("Custom: also flag any logger that swallows errors."),
        l2_chains: &[],
        threat_profiles: &[],
    });
    let p = &a.prompt;
    assert!(p.find("## Internal stuff").unwrap() > p.find("### Next.js").unwrap());
    assert!(p.find("Custom: also flag").unwrap() > p.find("## Internal stuff").unwrap());
    assert!(!p.contains("## Project context"));
}

#[test]
fn polyglot_fallback() {
    let all: Vec<&str> = TECH_HIGHLIGHTS.iter().map(|h| h.tag.as_str()).collect();
    let a = assemble(&all, &[]);
    assert!(a.meta.dropped_to_fallback);
    assert!(a.prompt.contains("This repo uses") && !a.prompt.contains("### Next.js"));
}

#[test]
fn highlights_stay_compact_and_unique() {
    let mut seen = HashSet::new();
    for h in TECH_HIGHLIGHTS.iter() {
        assert!(seen.insert(h.tag.as_str()), "duplicate tag {}", h.tag);
        let bullets: Vec<String> = h.bullets.iter().map(|b| format!("- {b}")).collect();
        let rendered = format!("### {}\n{}", h.title, bullets.join("\n"));
        assert!(rendered.encode_utf16().count() <= 1200, "{}: {}", h.tag, rendered.len());
        assert!((3..=7).contains(&h.bullets.len()), "{}", h.tag);
    }
    for tag in ["rust", "gpui", "solidity"] {
        assert!(seen.contains(tag), "Isonomic highlight {tag}");
    }
}

#[test]
fn isonomic_highlights_scope_by_language() {
    let (d, s, l) = (tags(&["rust", "gpui", "solidity", "nextjs"]), tags(&[]), tags(&["rust"]));
    let a = assemble_prompt(&AssembleParams {
        detected_tags: &d,
        batch_slugs: &s,
        batch_languages: Some(&l),
        ..Default::default()
    });
    assert_eq!(a.meta.included_tags, ["rust", "gpui"]);
}
