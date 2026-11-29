// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The revalidation prompts: ports of R1's `buildRevalidatePrompt`,
//! `buildRevalidateJsonRepairPrompt` and `buildRevalidateIdRepairPrompt`
//! (`agents/shared.ts`). The text is in `prompts/revalidate/`, extracted
//! at the pin by `cargo xtask prompts`.
//!
//! Isonomic addition (spec 5.10): when the batch has findings in Solidity
//! files, C5's four judging gates and its deduplication rules
//! (`prompts/revalidate/solidity-gates.md`) go in ahead of the output
//! format, mapped onto R1's verdicts. When it has findings in Rust files,
//! C6's dedup judge and its false-positive and severity judge
//! (`prompts/revalidate/rust-judges.md`) go in the same place, after the
//! Solidity gates when there are both. Other batches get R1's prompt
//! unchanged.

use std::collections::{HashMap, HashSet};

use isonomic_audit_core::registry::RevalidateVerdict;
use isonomic_audit_core::types::{FileRecord, Finding};
use serde_json::{Map, Value};

use super::fill;
use super::language::language_for_file;
use crate::reconcile::{ExpectedFinding, expected_findings, should_revalidate};
use crate::tools::ToolBox;

const REVALIDATE: &str = include_str!("../../prompts/revalidate/revalidate.md");
const JSON_REPAIR: &str = include_str!("../../prompts/revalidate/json-repair.md");
const JSON_REPAIR_IDS: &str = include_str!("../../prompts/revalidate/json-repair-ids.md");
const ID_REPAIR: &str = include_str!("../../prompts/revalidate/id-repair.md");
const ID_REPAIR_UNKNOWN: &str = include_str!("../../prompts/revalidate/id-repair-unknown.md");
const ID_REPAIR_NEAR_MISS: &str = include_str!("../../prompts/revalidate/id-repair-near-miss.md");
const SOLIDITY_GATES: &str = include_str!("../../prompts/revalidate/solidity-gates.md");
const RUST_JUDGES: &str = include_str!("../../prompts/revalidate/rust-judges.md");

/// Where the Solidity gates and the Rust judges go in R1's template.
const OUTPUT_FORMAT: &str = "## Output Format";

#[derive(Debug, Clone, PartialEq)]
pub struct RevalidatePrompt {
    pub prompt: String,
    /// The findings asked about, with their aliases, in prompt order.
    pub expected: Vec<ExpectedFinding>,
}

fn json_str<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => String::new(),
    }
}

fn render_finding(f: &Finding, alias: &str) -> String {
    let lines: Vec<String> = f.line_numbers.iter().map(|n| n.to_string()).collect();
    format!(
        "### Finding: {}\n- **Finding ID:** {alias}\n- **Severity:** {}\n- **Slug:** {}\n- **Lines:** {}\n- **Confidence:** {}\n- **Description:** {}\n- **Recommendation:** {}",
        f.title,
        f.severity.as_str(),
        f.vuln_slug,
        lines.join(", "),
        json_str(&f.confidence),
        f.description,
        f.recommendation
    )
}

/// R1's `alias ?? findingId`.
fn label(e: &ExpectedFinding) -> &str {
    if e.alias.is_empty() { &e.finding_id } else { &e.alias }
}

fn expected_list(expected: &[ExpectedFinding]) -> String {
    expected
        .iter()
        .map(|e| format!("- {} — \"{}\"", label(e), e.title))
        .collect::<Vec<_>>()
        .join("\n")
}

/// R1's `buildRevalidatePrompt`. `tools` gives each file's recent git
/// history; `None` (no project root) leaves it out, as R1 does when git
/// fails. Finding IDs are assigned on a copy, so the caller must have
/// assigned them first for the aliases to map back (R1's processor does
/// the same).
pub fn build_revalidate_prompt(
    batch: &[FileRecord],
    tools: Option<&ToolBox>,
    project_info: &str,
    force: bool,
    only: Option<&HashSet<String>>,
) -> RevalidatePrompt {
    let mut batch = batch.to_vec();
    let expected = expected_findings(&mut batch, force, only);
    let alias: HashMap<&str, &str> =
        expected.iter().map(|e| (e.finding_id.as_str(), e.alias.as_str())).collect();
    let mut sections = Vec::new();
    let (mut solidity, mut rust) = (false, false);
    for file in &batch {
        let findings: Vec<String> = file
            .findings
            .iter()
            .filter(|f| should_revalidate(f, force, only))
            .map(|f| {
                let id = f.finding_id.as_deref().unwrap_or_default();
                render_finding(f, alias.get(id).copied().unwrap_or(id))
            })
            .collect();
        if findings.is_empty() {
            continue;
        }
        let language = language_for_file(&file.file_path);
        solidity |= language == Some("solidity");
        rust |= language == Some("rust");
        let git = tools
            .and_then(|t| t.recent_history(&file.file_path))
            .map(|log| format!("\n**Recent git history:**\n```\n{log}\n```\n"))
            .unwrap_or_default();
        sections.push(format!("## File: {}\n\n{}\n{git}", file.file_path, findings.join("\n\n")));
    }
    let info = if project_info.is_empty() {
        String::new()
    } else {
        format!("## Project Context\n\n{project_info}\n")
    };
    let mut added = String::new();
    if solidity {
        added.push_str(SOLIDITY_GATES);
    }
    if rust {
        added.push_str(RUST_JUDGES);
    }
    let template = if added.is_empty() {
        REVALIDATE.to_owned()
    } else {
        REVALIDATE.replacen(OUTPUT_FORMAT, &format!("{added}{OUTPUT_FORMAT}"), 1)
    };
    let prompt = fill(
        &template,
        &[
            ("{{project_info}}", &info),
            ("{{files}}", &sections.join("\n---\n\n")),
            ("{{expected}}", &expected_list(&expected)),
        ],
    );
    RevalidatePrompt { prompt, expected }
}

/// R1's `buildRevalidateJsonRepairPrompt`.
pub fn revalidate_json_repair_prompt(expected: &[ExpectedFinding]) -> String {
    let ids = if expected.is_empty() {
        String::new()
    } else {
        fill(JSON_REPAIR_IDS, &[("{{ids}}", &expected_list(expected))])
    };
    fill(JSON_REPAIR, &[("{{id_list}}", &ids)])
}

/// A verdict as R1 echoes it back: `JSON.stringify` drops absent fields.
fn near_miss_json(v: &RevalidateVerdict) -> Value {
    let mut m = Map::new();
    let mut put = |k: &str, val: Option<Value>| {
        if let Some(val) = val {
            m.insert(k.to_owned(), val);
        }
    };
    put("findingId", v.finding_id.clone().map(Value::String));
    put("title", v.title.clone().map(Value::String));
    put("verdict", Some(Value::String(v.verdict.as_str().to_owned())));
    put("adjustedSeverity", v.adjusted_severity.map(|s| Value::String(s.as_str().to_owned())));
    put("duplicateOf", v.duplicate_of.clone().map(Value::String));
    put("reasoning", Some(Value::String(v.reasoning.clone())));
    Value::Object(m)
}

/// R1's `buildRevalidateIdRepairPrompt`: ask only for the missing
/// findings, list the identifiers that matched nothing, and echo the
/// unmatched verdicts back.
pub fn id_repair_prompt(
    applied: usize,
    missing: &[ExpectedFinding],
    unmatched: &[RevalidateVerdict],
) -> String {
    let missing_list: Vec<String> = missing
        .iter()
        .map(|e| format!("- {} — {} — \"{}\"", label(e), e.file_path, e.title))
        .collect();
    let identifiers: Vec<String> = unmatched
        .iter()
        .filter_map(|v| v.finding_id.as_deref().or(v.title.as_deref()))
        .filter(|s| !s.is_empty())
        .map(|s| format!("- {}", serde_json::to_string(s).unwrap_or_default()))
        .collect();
    let unknown = if identifiers.is_empty() {
        String::new()
    } else {
        fill(ID_REPAIR_UNKNOWN, &[("{{identifiers}}", &identifiers.join("\n"))])
    };
    let near = if unmatched.is_empty() {
        String::new()
    } else {
        let arr = Value::Array(unmatched.iter().map(near_miss_json).collect());
        let json = serde_json::to_string_pretty(&arr).unwrap_or_default();
        fill(ID_REPAIR_NEAR_MISS, &[("{{verdicts}}", &json)])
    };
    fill(
        ID_REPAIR,
        &[
            ("{{applied}}", &applied.to_string()),
            ("{{missing}}", &missing_list.join("\n")),
            ("{{unknown_block}}", &unknown),
            ("{{near_miss_block}}", &near),
        ],
    )
}
