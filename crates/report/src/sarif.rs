// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `export --format sarif` (Isonomic addition, spec 5.6): SARIF 2.1.0 for
//! code scanning. One rule per vulnSlug; level from severity; the
//! finding ID as the partial fingerprint; the message is the title,
//! description and recommendation. Paths are relative to `%SRCROOT%`. A
//! slug with an SC label (C7's Solidity slugs) has it as a rule tag and as
//! each result's `scLabel` property.

use isonomic_audit_core::sc_label::sc_label;
use isonomic_audit_core::types::Severity;
use serde_json::{Map, Value, json};

use crate::export::Exported;

pub const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
pub const FINGERPRINT_KEY: &str = "isonomicFindingId/v1";

/// CRITICAL and HIGH are errors, MEDIUM and HIGH_BUG warnings, the rest notes.
pub fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium | Severity::HighBug => "warning",
        Severity::Bug | Severity::Low => "note",
    }
}

/// The `security-severity` code scanning reads (0 to 10).
fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::HighBug => "5.0",
        Severity::Bug => "3.0",
        Severity::Low => "2.0",
    }
}

fn message(f: &Exported) -> String {
    let x = &f.finding;
    let mut parts = vec![x.title.clone()];
    if !x.description.is_empty() {
        parts.push(x.description.clone());
    }
    if !x.recommendation.is_empty() {
        parts.push(format!("Recommendation: {}", x.recommendation));
    }
    parts.join("\n\n")
}

/// A rule's tags: `security`, then the slug's SC label when it has one.
fn tags(slug: &str) -> Vec<&'static str> {
    std::iter::once("security").chain(sc_label(slug)).collect()
}

fn line(v: Option<&isonomic_audit_core::Num>) -> Option<u64> {
    v.and_then(|n| n.as_u64()).filter(|n| *n >= 1)
}

pub fn to_sarif(findings: &[Exported], tool_version: &str) -> Value {
    // Rules in first-seen order, most severe level the slug was seen at.
    let mut rules: Vec<(String, Severity)> = Vec::new();
    for f in findings {
        let s = f.finding.severity;
        match rules.iter_mut().find(|(id, _)| *id == f.finding.vuln_slug) {
            Some((_, have)) if crate::severity_rank(s) < crate::severity_rank(*have) => *have = s,
            Some(_) => {}
            None => rules.push((f.finding.vuln_slug.clone(), s)),
        }
    }
    let rule_json: Vec<Value> = rules
        .iter()
        .map(|(id, s)| {
            json!({
                "id": id,
                "name": id,
                "shortDescription": {"text": id},
                "defaultConfiguration": {"level": level(*s)},
                "properties": {"tags": tags(id), "security-severity": security_severity(*s)},
            })
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let x = &f.finding;
            let mut region = Map::new();
            if let Some(start) = line(x.line_numbers.first()) {
                region.insert("startLine".into(), json!(start));
                if let Some(end) = line(x.line_numbers.last()).filter(|e| *e >= start) {
                    region.insert("endLine".into(), json!(end));
                }
            }
            let mut physical = Map::new();
            physical.insert(
                "artifactLocation".into(),
                json!({"uri": f.file_path, "uriBaseId": "%SRCROOT%"}),
            );
            if !region.is_empty() {
                physical.insert("region".into(), Value::Object(region));
            }
            let rule_index = rules.iter().position(|(id, _)| *id == x.vuln_slug).unwrap_or(0);
            let mut r = Map::new();
            r.insert("ruleId".into(), json!(x.vuln_slug));
            r.insert("ruleIndex".into(), json!(rule_index));
            r.insert("level".into(), json!(level(x.severity)));
            r.insert("message".into(), json!({"text": message(f)}));
            r.insert("locations".into(), json!([{"physicalLocation": physical}]));
            if let Some(id) = &x.finding_id {
                r.insert("partialFingerprints".into(), json!({FINGERPRINT_KEY: id}));
            }
            let mut props = Map::new();
            props.insert("severity".into(), json!(x.severity));
            props.insert("projectId".into(), json!(f.project_id));
            if let Some(sc) = sc_label(&x.vuln_slug) {
                props.insert("scLabel".into(), json!(sc));
            }
            if let Some(v) = &x.revalidation {
                props.insert("revalidation".into(), json!(v.verdict));
            }
            r.insert("properties".into(), Value::Object(props));
            Value::Object(r)
        })
        .collect();
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Isonomic Audit",
                "version": tool_version,
                "rules": rule_json,
            }},
            "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The repository root"}}},
            "results": results,
        }],
    })
}
