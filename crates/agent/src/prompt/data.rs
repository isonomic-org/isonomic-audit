// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The prompt data files under `crates/agent/prompts/`. The `r1-*` files
//! are extracted from R1 at the pin by `cargo xtask prompts`; the rest are
//! ours (docs/parity.md, "Prompts"), `slug-notes/c7.json` written from C7
//! by `xtask/c7/slugs.py`.

use std::collections::HashMap;
use std::sync::LazyLock;

use serde::Deserialize;

/// Recorded in each analysis entry's model config. Bump it whenever a file
/// under `prompts/` changes.
pub const PROMPT_VERSION: &str = "r1-895e0bc6.isonomic-7";

/// R1's core prompt, exact.
pub const CORE_PROMPT: &str = include_str!("../../prompts/core.md");

/// R1's refusal follow-up prompt, exact.
pub const REFUSAL_FOLLOWUP_PROMPT: &str = include_str!("../../prompts/refusal.md");

/// R1's investigate wrapper as a template, with the listed differences.
pub(crate) const INVESTIGATE_TEMPLATE: &str = include_str!("../../prompts/investigate.md");

/// R1's JSON repair follow-up, with `{{files}}`.
pub(crate) const JSON_REPAIR_TEMPLATE: &str = include_str!("../../prompts/json-repair.md");

/// R1's field repair follow-up, with `{{count}}` and `{{findings}}`.
pub(crate) const FIELD_REPAIR_TEMPLATE: &str = include_str!("../../prompts/field-repair.md");

/// Ours: the final-answer ask when a batch runs out of turns or tokens,
/// with `{{limit}}`.
pub(crate) const FINAL_ANSWER_TEMPLATE: &str = include_str!("../../prompts/final-answer.md");

/// Ours: the corrective reply to a malformed tool call, with `{{reason}}`.
pub(crate) const MALFORMED_TOOL_TEMPLATE: &str = include_str!("../../prompts/malformed-tool.md");

/// The wrapper differences, for the parity test and the docs.
pub const WRAPPER_DIFFERENCES: &str = include_str!("../../prompts/wrapper-differences.json");

const HIGHLIGHT_FILES: &[&str] = &[
    include_str!("../../prompts/highlights/r1-01.json"),
    include_str!("../../prompts/highlights/r1-02.json"),
    include_str!("../../prompts/highlights/r1-03.json"),
    include_str!("../../prompts/highlights/isonomic.json"),
];

const SLUG_NOTE_FILES: &[&str] = &[
    include_str!("../../prompts/slug-notes/r1-01.json"),
    include_str!("../../prompts/slug-notes/r1-02.json"),
    // Ours: C7's classes as Solidity slugs (`xtask/c7/slugs.py`).
    include_str!("../../prompts/slug-notes/c7.json"),
];

/// One tech's threat highlights (R1's `TechHighlight`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TechHighlight {
    pub tag: String,
    pub title: String,
    pub languages: Vec<String>,
    pub bullets: Vec<String>,
}

/// Every highlight: R1's in R1's order, then ours.
pub static TECH_HIGHLIGHTS: LazyLock<Vec<TechHighlight>> = LazyLock::new(|| {
    HIGHLIGHT_FILES
        .iter()
        .flat_map(|f| serde_json::from_str::<Vec<TechHighlight>>(f).expect("highlight data"))
        .collect()
});

static BY_TAG: LazyLock<HashMap<&'static str, &'static TechHighlight>> =
    LazyLock::new(|| TECH_HIGHLIGHTS.iter().map(|h| (h.tag.as_str(), h)).collect());

static SLUG_NOTES: LazyLock<HashMap<String, String>> = LazyLock::new(|| {
    SLUG_NOTE_FILES
        .iter()
        .flat_map(|f| serde_json::from_str::<HashMap<String, String>>(f).expect("slug-note data"))
        .collect()
});

/// R1's `highlightForTag`.
pub fn highlight_for_tag(tag: &str) -> Option<&'static TechHighlight> {
    BY_TAG.get(tag).copied()
}

/// R1's `noteForSlug`, over R1's notes and C7's.
pub fn note_for_slug(slug: &str) -> Option<&'static str> {
    SLUG_NOTES.get(slug).map(String::as_str)
}

/// How many slug notes there are.
pub fn slug_note_count() -> usize {
    SLUG_NOTES.len()
}
