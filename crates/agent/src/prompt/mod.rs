// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Prompt assembly: a port of R1's `prompt/assemble.ts` and of
//! `buildInvestigatePrompt` in `agents/shared.ts`. The text itself lives in
//! data files (see [`data`]). Isonomic additions after the Solidity
//! highlight: the L2 highlight, C9's notes for the configured chains, and
//! C5's protocol threat profiles ([`profiles`]).

pub mod blast_radius;
mod context;
mod data;
mod language;
mod lens;
pub mod lens_facts;
pub mod maturity;
pub mod profiles;
mod revalidate;
mod variant;

use std::collections::HashSet;

use isonomic_audit_core::types::FileRecord;

use crate::js::{js_len, js_trim};

pub use context::{
    CONTEXT_PROMPT, LensAttachments, MAX_CONTEXT_BYTES, MAX_CONTEXT_SOURCE_BYTES, SpecDoc,
    cap_context, context_prompt, cut, fenced, lens_prompt_with,
};
pub use data::{
    CORE_PROMPT, L2_HIGHLIGHT, L2Highlight, PROMPT_VERSION, REFUSAL_FOLLOWUP_PROMPT,
    TECH_HIGHLIGHTS, TechHighlight, WRAPPER_DIFFERENCES, highlight_for_tag, l2_highlight,
    note_for_slug, slug_note_count,
};
pub use language::{language_for_file, languages_for_batch};
pub use lens::{
    Lens, LensEntry, builtin_lenses, lens_prompt, load_catalogs, load_lenses, validate_lenses,
};
pub use revalidate::{
    RevalidatePrompt, build_revalidate_prompt, id_repair_prompt, revalidate_json_repair_prompt,
};
pub use variant::{MAX_VARIANT_FINDING_BYTES, VARIANT_PROMPT, variant_prompt};

/// The tech highlight the L2 notes join.
const SOLIDITY_TAG: &str = "solidity";

/// R1's `FRAMEWORK_SECTION_CHAR_BUDGET`, in UTF-16 code units as in R1.
const FRAMEWORK_SECTION_CHAR_BUDGET: usize = 6000;

/// R1's `approxTokens`: four UTF-16 units to a token, rounded up.
fn approx_tokens(s: &str) -> usize {
    js_len(s).div_ceil(4)
}

/// R1's `AssembleParams`.
#[derive(Debug, Clone, Default)]
pub struct AssembleParams<'a> {
    /// Tech tags detected in the project.
    pub detected_tags: &'a [String],
    /// Slugs flagged in this batch.
    pub batch_slugs: &'a [String],
    /// Languages of the batch's files. `None` or empty: no filtering.
    pub batch_languages: Option<&'a [String]>,
    /// INFO.md, verbatim.
    pub project_info: Option<&'a str>,
    /// The project's `promptAppend`, verbatim.
    pub prompt_append: Option<&'a str>,
    /// Ours: the chains the contracts deploy to (`[sol] chains`, or found
    /// in `foundry.toml`). An L2 among them adds the L2 highlight right
    /// after the Solidity one, when that is included.
    pub l2_chains: &'a [String],
    /// Ours: C5's protocol types (`[sol] profiles`, or detected), ranked,
    /// the first the primary. Their threat profiles follow the Solidity
    /// and L2 highlights, giving way first to the size budget.
    pub threat_profiles: &'a [String],
}

/// R1's `AssembleResult.meta`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembleMeta {
    pub core_tokens: usize,
    pub framework_tokens: usize,
    pub slug_note_tokens: usize,
    pub total_tokens: usize,
    pub included_tags: Vec<String>,
    pub dropped_to_fallback: bool,
    pub slugs_with_notes: usize,
    /// Ours: the threat profiles the prompt carries, in full or short.
    pub threat_profiles: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assembled {
    pub prompt: String,
    pub meta: AssembleMeta,
}

fn render_highlight(h: &TechHighlight) -> String {
    let bullets: Vec<String> = h.bullets.iter().map(|b| format!("- {b}")).collect();
    format!("### {}\n{}", h.title, bullets.join("\n"))
}

struct Framework {
    text: String,
    included: Vec<String>,
    fallback: bool,
    profiles: Vec<String>,
}

fn render_framework_section(
    tags: &[String],
    langs: Option<&[String]>,
    l2_chains: &[String],
    threat_profiles: &[String],
) -> Framework {
    let lang_set: Option<HashSet<&str>> =
        langs.filter(|l| !l.is_empty()).map(|l| l.iter().map(String::as_str).collect());
    let in_batch = |h: &TechHighlight| match &lang_set {
        None => true,
        Some(set) => h.languages.iter().any(|l| set.contains(l.as_str())),
    };
    let mut known: Vec<&TechHighlight> =
        tags.iter().filter_map(|t| highlight_for_tag(t)).filter(|h| in_batch(h)).collect();
    // Ours: the L2 notes follow the Solidity highlight, and come only with
    // it, so only where it passed the batch's languages.
    let l2 = l2_highlight(l2_chains);
    let sol = known.iter().position(|h| h.tag == SOLIDITY_TAG);
    let mut at = sol.map(|i| i + 1);
    if let (Some(l2), Some(i)) = (&l2, sol) {
        known.insert(i + 1, l2);
        at = Some(i + 2);
    }
    if known.is_empty() {
        return Framework {
            text: String::new(),
            included: vec![],
            fallback: false,
            profiles: vec![],
        };
    }
    // Ours: the threat profiles come only with the Solidity highlight.
    let ranked: Vec<profiles::ThreatProfile> = match at {
        Some(_) => threat_profiles.iter().filter_map(|n| profiles::threat_profile(n)).collect(),
        None => vec![],
    };
    let included: Vec<String> = known.iter().map(|h| h.tag.clone()).collect();
    let body: Vec<String> = known.iter().map(|h| render_highlight(h)).collect();
    for forms in profiles::plans(ranked.len()) {
        let mut blocks = body.clone();
        let at = at.unwrap_or(blocks.len());
        blocks.splice(at..at, profiles::render(&ranked, &forms));
        let full =
            format!("## Threat highlights for this repo's tech stack\n\n{}", blocks.join("\n\n"));
        if js_len(&full) <= FRAMEWORK_SECTION_CHAR_BUDGET {
            let kept = ranked.iter().zip(&forms).filter(|(_, f)| **f != profiles::Form::Dropped);
            let profiles = kept.map(|(p, _)| p.name.to_owned()).collect();
            return Framework { text: full, included, fallback: false, profiles };
        }
    }
    let titles: Vec<&str> = known.iter().map(|h| h.title.as_str()).collect();
    let text = format!(
        "## Tech in this repo\n\nThis repo uses {} known frameworks: {}. Apply standard auth, \
         input validation, and authorization thinking for each — pay particular attention to \
         cross-framework trust boundaries (one framework's \"internal\" call is another's public \
         endpoint).",
        known.len(),
        titles.join(", ")
    );
    Framework { text, included, fallback: true, profiles: vec![] }
}

fn render_slug_section(slugs: &[String]) -> String {
    let mut seen = HashSet::new();
    let lines: Vec<String> = slugs
        .iter()
        .filter(|s| seen.insert(s.as_str()))
        .filter_map(|s| note_for_slug(s).map(|n| format!("- `{s}`: {n}")))
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    format!("## Slug-specific reviewer notes\n\n{}", lines.join("\n"))
}

/// R1's `assemblePrompt`.
pub fn assemble_prompt(p: &AssembleParams<'_>) -> Assembled {
    let mut sections = vec![CORE_PROMPT.to_owned()];
    let fw = render_framework_section(
        p.detected_tags,
        p.batch_languages,
        p.l2_chains,
        p.threat_profiles,
    );
    if !fw.text.is_empty() {
        sections.push(fw.text.clone());
    }
    let slug = render_slug_section(p.batch_slugs);
    if !slug.is_empty() {
        sections.push(slug.clone());
    }
    for extra in [p.project_info, p.prompt_append].into_iter().flatten() {
        let t = js_trim(extra);
        if !t.is_empty() {
            sections.push(format!("---\n\n{t}"));
        }
    }
    let prompt = sections.join("\n\n");
    let meta = AssembleMeta {
        core_tokens: approx_tokens(CORE_PROMPT),
        framework_tokens: approx_tokens(&fw.text),
        slug_note_tokens: approx_tokens(&slug),
        total_tokens: approx_tokens(&prompt),
        included_tags: fw.included,
        dropped_to_fallback: fw.fallback,
        slugs_with_notes: slug.split('\n').filter(|l| l.starts_with("- ")).count(),
        threat_profiles: fw.profiles,
    };
    Assembled { prompt, meta }
}

/// The batch's distinct slugs in first-seen order, as R1 computes them.
pub fn batch_slugs(batch: &[FileRecord]) -> Vec<String> {
    let mut seen = HashSet::new();
    batch
        .iter()
        .flat_map(|r| r.candidates.iter().map(|c| c.vuln_slug.clone()))
        .filter(|s| seen.insert(s.clone()))
        .collect()
}

/// R1's `buildInvestigatePrompt`: the assembled prompt, the target files
/// with their candidates, the steps and the JSON output contract.
/// `project_info` is only for callers whose template lacks INFO.md.
pub fn build_investigate_prompt(
    template: &str,
    project_info: &str,
    batch: &[FileRecord],
) -> String {
    let files: Vec<String> = batch
        .iter()
        .map(|r| {
            if r.candidates.is_empty() {
                return format!("- **{}** (no scanner hits — full holistic review)", r.file_path);
            }
            let details: Vec<String> = r
                .candidates
                .iter()
                .map(|m| {
                    let lines: Vec<String> = m.line_numbers.iter().map(|n| n.to_string()).collect();
                    format!("    - [{}] L{}: {}", m.vuln_slug, lines.join(", "), m.matched_pattern)
                })
                .collect();
            format!("- **{}**\n{}", r.file_path, details.join("\n"))
        })
        .collect();
    let info = if project_info.is_empty() {
        String::new()
    } else {
        format!("## Project Context\n\n{project_info}\n\n")
    };
    fill(
        INVESTIGATE_TEMPLATE,
        &[("{{prompt}}", template), ("{{project_info}}", &info), ("{{files}}", &files.join("\n"))],
    )
}

pub(crate) use data::{
    FIELD_REPAIR_TEMPLATE, FINAL_ANSWER_TEMPLATE, INVESTIGATE_TEMPLATE, JSON_REPAIR_TEMPLATE,
    MALFORMED_TOOL_TEMPLATE,
};

/// Fills each marker once, in one pass, so text inside a value is never
/// read as a marker.
pub(crate) fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut out =
        String::with_capacity(template.len() + values.iter().map(|v| v.1.len()).sum::<usize>());
    let mut rest = template;
    for (marker, value) in values {
        let i = rest.find(marker).expect("template marker present");
        out.push_str(&rest[..i]);
        out.push_str(value);
        rest = &rest[i + marker.len()..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_helpers() {
        assert_eq!(approx_tokens("abcde"), 2);
        assert_eq!(fill("a{{x}}b{{y}}c", &[("{{x}}", "{{y}}"), ("{{y}}", "Y")]), "a{{y}}bYc");
    }
}
