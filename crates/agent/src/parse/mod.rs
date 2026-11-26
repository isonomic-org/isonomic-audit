// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Reading the model's answer: a port of the parsing half of R1's
//! `agents/shared.ts`. Take the JSON block, parse it strictly, else repair
//! it ([`repair`]); keep each valid finding, set aside each invalid one for
//! a field-repair turn, and leave files the model did not report out of
//! the results so the caller marks them for another run.

pub mod refusal;
pub mod repair;

use std::collections::HashSet;
use std::sync::LazyLock;

use isonomic_audit_core::schema::finding_issues;
use isonomic_audit_core::types::{FileRecord, Finding};
use regex::Regex;
use serde_json::Value;

use crate::js::{excerpt, js_trim};
use crate::prompt::{FIELD_REPAIR_TEMPLATE, JSON_REPAIR_TEMPLATE, fill};

/// One file's findings as the model reported them.
#[derive(Debug, Clone, PartialEq)]
pub struct InvestigateResult {
    pub file_path: String,
    pub findings: Vec<Finding>,
}

/// A finding inside valid JSON whose fields failed validation.
#[derive(Debug, Clone, PartialEq)]
pub struct InvalidFinding {
    pub file_path: String,
    /// As the model emitted it.
    pub raw: Value,
    /// R1's `formatSchemaIssues` summary.
    pub issues: String,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ParsedInvestigate {
    pub results: Vec<InvestigateResult>,
    pub invalid: Vec<InvalidFinding>,
}

static FENCED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)```(?:json)?\s*(.*?)```").expect("static regex"));
static OPEN_FENCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)```(?:json)?\s*(.*)$").expect("static regex"));
static ARRAY_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[\s*(?:\{|\])").expect("static regex"));

/// R1's `extractAgentJsonPayload`.
pub fn extract_payload(text: &str) -> String {
    for re in [&*FENCED, &*OPEN_FENCE] {
        if let Some(m) = re.captures(text).and_then(|c| c.get(1)) {
            return js_trim(m.as_str()).to_owned();
        }
    }
    js_trim(text).to_owned()
}

/// R1's `extractArrayCandidateForRepair`.
fn array_candidate(payload: &str) -> String {
    let trimmed = js_trim(payload);
    if trimmed.starts_with('[') {
        return trimmed.to_owned();
    }
    let Some(m) = ARRAY_START.find(trimmed) else { return trimmed.to_owned() };
    let candidate = &trimmed[m.start()..];
    match candidate.rfind(']') {
        Some(end) => candidate[..=end].to_owned(),
        None => candidate.to_owned(),
    }
}

fn type_of(v: &Value) -> &'static str {
    match v {
        Value::Null | Value::Array(_) | Value::Object(_) => "object",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
    }
}

/// R1's `parseAgentJsonArray`: strict first, then the repair.
pub fn parse_json_array(
    text: &str,
    failure_prefix: &str,
    non_array: &dyn Fn(&Value) -> String,
) -> Result<Vec<Value>, String> {
    let payload = extract_payload(text);
    let strict = match serde_json::from_str::<Value>(&payload) {
        Ok(Value::Array(a)) => return Ok(a),
        Ok(other) => return Err(non_array(&other)),
        Err(e) => e,
    };
    let repaired = repair::json_repair(&array_candidate(&payload))
        .map_err(|e| e.to_string())
        .and_then(|r| serde_json::from_str::<Value>(&r).map_err(|e| e.to_string()));
    match repaired {
        Ok(Value::Array(a)) => Ok(a),
        Ok(other) => Err(format!(
            "{failure_prefix}: {strict}. Tolerant repair returned {}, not an array. First 400 chars: {}",
            type_of(&other),
            excerpt(text)
        )),
        Err(e) => Err(format!(
            "{failure_prefix}: {strict}. Tolerant repair failed: {e}. First 400 chars: {}",
            excerpt(text)
        )),
    }
}

/// R1's `formatSchemaIssues`: the first five, then a count of the rest.
pub fn format_issues(issues: &[String]) -> String {
    let mut s = issues.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
    if issues.len() > 5 {
        s.push_str(&format!(" (+{} more)", issues.len() - 5));
    }
    s
}

/// A finding as R1's schema parses it: unknown keys are stripped.
fn validate_finding(raw: &Value) -> Result<Finding, String> {
    let issues = finding_issues(raw);
    if !issues.is_empty() {
        return Err(format_issues(&issues));
    }
    let mut f: Finding = serde_json::from_value(raw.clone()).map_err(|e| e.to_string())?;
    f.extra = Default::default();
    Ok(f)
}

/// R1's `parseInvestigateResults`.
pub fn parse_investigate_results(
    text: &str,
    batch: &[FileRecord],
) -> Result<ParsedInvestigate, String> {
    let parsed = parse_json_array(
        text,
        "Agent produced output that wasn't a parseable JSON findings array",
        &|v| format!("Agent produced JSON but not an array of file findings. Got: {}", type_of(v)),
    )?;
    let mut out = ParsedInvestigate::default();
    let mut pending: HashSet<&str> = batch.iter().map(|r| r.file_path.as_str()).collect();
    for entry in &parsed {
        // `entry.filePath` on null throws in R1.
        if entry.is_null() {
            return Err("Cannot read properties of null (reading 'filePath')".to_owned());
        }
        let Some(path) = entry.get("filePath").and_then(Value::as_str) else { continue };
        if !pending.remove(path) {
            continue;
        }
        let mut findings = Vec::new();
        for raw in finding_values(entry.get("findings"))? {
            match validate_finding(&raw) {
                Ok(f) => findings.push(f),
                Err(issues) => {
                    out.invalid.push(InvalidFinding { file_path: path.to_owned(), raw, issues })
                }
            }
        }
        out.results.push(InvestigateResult { file_path: path.to_owned(), findings });
    }
    if !batch.is_empty() && out.results.is_empty() {
        return Err(format!(
            "Agent output did not include any of the {} target file(s). First 400 chars: {}",
            batch.len(),
            excerpt(text)
        ));
    }
    Ok(out)
}

/// `for (const raw of entry.findings || [])`, with JavaScript's iteration:
/// a falsy value is empty, a string yields its characters, a non-iterable
/// throws.
fn finding_values(v: Option<&Value>) -> Result<Vec<Value>, String> {
    match v {
        None | Some(Value::Null | Value::Bool(false)) => Ok(vec![]),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => Ok(vec![]),
        Some(Value::String(s)) => Ok(s.chars().map(|c| Value::String(c.to_string())).collect()),
        Some(Value::Array(a)) => Ok(a.clone()),
        Some(_) => Err("entry.findings is not iterable".to_owned()),
    }
}

/// R1's `buildInvestigateJsonRepairPrompt`.
pub fn json_repair_prompt(batch: &[FileRecord]) -> String {
    let files: Vec<String> = batch.iter().map(|r| format!("- {}", r.file_path)).collect();
    fill(JSON_REPAIR_TEMPLATE, &[("{{files}}", &files.join("\n"))])
}

/// R1's `buildInvestigateFieldRepairPrompt`.
pub fn field_repair_prompt(invalid: &[InvalidFinding]) -> String {
    let per: Vec<String> = invalid
        .iter()
        .enumerate()
        .map(|(i, e)| {
            format!(
                "### Invalid finding {} (filePath: {})\n\nValidation errors: {}\n\nAs you emitted it:\n```json\n{}\n```",
                i + 1,
                Value::String(e.file_path.clone()),
                e.issues,
                serde_json::to_string_pretty(&e.raw).unwrap_or_default()
            )
        })
        .collect();
    fill(
        FIELD_REPAIR_TEMPLATE,
        &[("{{count}}", &invalid.len().to_string()), ("{{findings}}", &per.join("\n\n"))],
    )
}

/// R1's `investigateFindingSignature`.
pub fn finding_signature(f: &Finding) -> String {
    format!("{}::{}", f.vuln_slug, js_trim(&f.title).to_lowercase())
}

/// Merges a field-repair answer into `results` by signature, as R1's
/// `runInvestigateFieldRepairLoop` does. Returns the still-invalid ones.
pub fn merge_repaired(
    results: &mut [InvestigateResult],
    repaired: ParsedInvestigate,
) -> Vec<InvalidFinding> {
    for entry in repaired.results {
        if entry.findings.is_empty() {
            continue;
        }
        let Some(target) = results.iter_mut().find(|r| r.file_path == entry.file_path) else {
            continue;
        };
        let mut seen: HashSet<String> = target.findings.iter().map(finding_signature).collect();
        for f in entry.findings {
            if seen.insert(finding_signature(&f)) {
                target.findings.push(f);
            }
        }
    }
    repaired.invalid
}
