// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Parsing and writing records the way R1 does (port of `schemas.ts`).
//!
//! - [`salvage_file_record`] keeps the valid findings of a record whose
//!   envelope is valid, and reports the ones it dropped.
//! - [`to_pretty_json`] writes two-space indented JSON plus a newline.
//! - [`reorder_like`] puts keys back in the order a file was read in, so a
//!   record read and written without changes is byte-for-byte the same.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

use crate::num::Num;
use crate::types::*;

/// A finding dropped during salvage, by index, with its problems.
#[derive(Clone, Debug, PartialEq)]
pub struct DroppedFinding {
    pub index: usize,
    pub issues: String,
}

/// A record that passed salvage.
#[derive(Clone, Debug)]
pub struct Salvaged {
    pub record: FileRecord,
    pub dropped_findings: Vec<DroppedFinding>,
}

/// One-line problem list, at most `limit` entries, as R1 renders it:
/// `severity: ...; lineNumbers.0: ...` with `(+N more)` past the limit.
fn format_issues(issues: &[String], limit: usize) -> String {
    let shown = issues.iter().take(limit).cloned().collect::<Vec<_>>().join("; ");
    if issues.len() > limit { format!("{shown} (+{} more)", issues.len() - limit) } else { shown }
}

fn check<T: DeserializeOwned>(obj: &Map<String, Value>, key: &str, issues: &mut Vec<String>) {
    match obj.get(key) {
        None => issues.push(format!("{key}: Required")),
        Some(v) => {
            if let Err(e) = serde_json::from_value::<T>(v.clone()) {
                issues.push(format!("{key}: {e}"));
            }
        }
    }
}

fn check_opt<T: DeserializeOwned>(obj: &Map<String, Value>, key: &str, issues: &mut Vec<String>) {
    if let Some(v) = obj.get(key)
        && let Err(e) = serde_json::from_value::<T>(v.clone())
    {
        issues.push(format!("{key}: {e}"));
    }
}

fn check_array<T: DeserializeOwned>(obj: &Map<String, Value>, key: &str, issues: &mut Vec<String>) {
    match obj.get(key) {
        None => issues.push(format!("{key}: Required")),
        Some(Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                if let Err(e) = serde_json::from_value::<T>(item.clone()) {
                    issues.push(format!("{key}.{i}: {e}"));
                }
            }
        }
        Some(_) => issues.push(format!("{key}: Expected array")),
    }
}

/// The problems with one finding, empty when it is valid.
pub fn finding_issues(raw: &Value) -> Vec<String> {
    let Value::Object(obj) = raw else {
        return vec!["(root): Expected object".to_owned()];
    };
    let mut issues = Vec::new();
    check_opt::<String>(obj, "findingId", &mut issues);
    check::<Severity>(obj, "severity", &mut issues);
    check::<String>(obj, "vulnSlug", &mut issues);
    check::<String>(obj, "title", &mut issues);
    check::<String>(obj, "description", &mut issues);
    check_array::<Num>(obj, "lineNumbers", &mut issues);
    check::<String>(obj, "recommendation", &mut issues);
    check::<Confidence>(obj, "confidence", &mut issues);
    check_opt::<Triage>(obj, "triage", &mut issues);
    check_opt::<Revalidation>(obj, "revalidation", &mut issues);
    check_opt::<String>(obj, "producedByRunId", &mut issues);
    if issues.is_empty()
        && let Err(e) = serde_json::from_value::<Finding>(raw.clone())
    {
        issues.push(format!("(root): {e}"));
    }
    issues
}

/// The problems with a record's envelope (everything but its findings).
fn envelope_issues(obj: &Map<String, Value>) -> Vec<String> {
    let mut issues = Vec::new();
    check::<String>(obj, "filePath", &mut issues);
    check::<String>(obj, "projectId", &mut issues);
    check_array::<CandidateMatch>(obj, "candidates", &mut issues);
    check::<String>(obj, "lastScannedAt", &mut issues);
    check::<String>(obj, "lastScannedRunId", &mut issues);
    check::<String>(obj, "fileHash", &mut issues);
    match obj.get("findings") {
        Some(Value::Array(_)) => {}
        Some(_) => issues.push("findings: Expected array".to_owned()),
        None => issues.push("findings: Required".to_owned()),
    }
    check_array::<AnalysisEntry>(obj, "analysisHistory", &mut issues);
    check_opt::<GitInfo>(obj, "gitInfo", &mut issues);
    check::<FileStatus>(obj, "status", &mut issues);
    check_opt::<String>(obj, "lockedByRunId", &mut issues);
    check_opt::<String>(obj, "lockedAt", &mut issues);
    issues
}

/// Port of R1's `salvageFileRecord`: validate a parsed value as a record,
/// keeping each valid finding and dropping each invalid one. `Err` means
/// the envelope itself is invalid and nothing is safe to keep.
pub fn salvage_file_record(raw: &Value) -> Result<Salvaged, String> {
    let Value::Object(obj) = raw else {
        return Err("(root): Expected object".to_owned());
    };
    let issues = envelope_issues(obj);
    if !issues.is_empty() {
        return Err(format_issues(&issues, 5));
    }
    let mut envelope = obj.clone();
    let raw_findings = match envelope.insert("findings".to_owned(), Value::Array(Vec::new())) {
        Some(Value::Array(items)) => items,
        _ => Vec::new(),
    };
    let mut record: FileRecord =
        serde_json::from_value(Value::Object(envelope)).map_err(|e| format!("(root): {e}"))?;
    let mut dropped = Vec::new();
    for (index, f) in raw_findings.iter().enumerate() {
        let problems = finding_issues(f);
        if problems.is_empty() {
            match serde_json::from_value::<Finding>(f.clone()) {
                Ok(finding) => record.findings.push(finding),
                Err(e) => dropped.push(DroppedFinding { index, issues: e.to_string() }),
            }
        } else {
            dropped.push(DroppedFinding { index, issues: format_issues(&problems, 5) });
        }
    }
    Ok(Salvaged { record, dropped_findings: dropped })
}

/// Rebuilds `value` with object keys in the order `template` has them.
/// Keys only in `value` follow, in their own order. Arrays are matched by
/// index. Values themselves always come from `value`.
pub fn reorder_like(value: Value, template: &Value) -> Value {
    match (value, template) {
        (Value::Object(map), Value::Object(tmpl)) => {
            // Keys the template has keep its order. A key it lacks goes
            // right after the key that precedes it in `value`, or first.
            let mut order: Vec<String> =
                tmpl.keys().filter(|k| map.contains_key(*k)).cloned().collect();
            let mut prev: Option<&String> = None;
            for key in map.keys() {
                if !tmpl.contains_key(key) {
                    let at = match prev {
                        Some(p) => order.iter().position(|k| k == p).map_or(order.len(), |i| i + 1),
                        None => 0,
                    };
                    order.insert(at, key.clone());
                }
                prev = Some(key);
            }
            let mut map = map;
            let mut out = Map::with_capacity(map.len());
            for key in order {
                if let Some(v) = map.shift_remove(&key) {
                    let v = match tmpl.get(&key) {
                        Some(sub) => reorder_like(v, sub),
                        None => v,
                    };
                    out.insert(key, v);
                }
            }
            Value::Object(out)
        }
        (Value::Array(items), Value::Array(tmpl)) => Value::Array(
            items
                .into_iter()
                .enumerate()
                .map(|(i, v)| match tmpl.get(i) {
                    Some(t) => reorder_like(v, t),
                    None => v,
                })
                .collect(),
        ),
        (value, _) => value,
    }
}

/// Two-space indented JSON with a trailing newline, as R1 writes files.
pub fn to_pretty_json<T: Serialize>(value: &T) -> Result<String, serde_json::Error> {
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    Ok(text)
}

/// Serialises `value`, laid out like `template` when one is given.
pub fn to_pretty_json_like<T: Serialize>(
    value: &T,
    template: Option<&Value>,
) -> Result<String, serde_json::Error> {
    let v = serde_json::to_value(value)?;
    let v = match template {
        Some(t) => reorder_like(v, t),
        None => v,
    };
    to_pretty_json(&v)
}
