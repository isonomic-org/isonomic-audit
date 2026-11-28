// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The JSON shapes of R1's revalidation invocation artifacts.

use isonomic_audit_agent::reconcile::{ExpectedFinding, ReconcileMatch};
use isonomic_audit_core::registry::{RawResponseKind, RevalidateRawResponse, RevalidateVerdict};
use serde_json::{Value, json};

pub(super) fn verdict_json(v: &RevalidateVerdict) -> Value {
    let mut m = serde_json::Map::new();
    let mut put = |k: &str, val: Option<String>| {
        if let Some(val) = val {
            m.insert(k.to_owned(), Value::String(val));
        }
    };
    put("findingId", v.finding_id.clone());
    put("filePath", v.file_path.clone());
    put("title", v.title.clone());
    put("verdict", Some(v.verdict.as_str().to_owned()));
    put("reasoning", Some(v.reasoning.clone()));
    put("adjustedSeverity", v.adjusted_severity.map(|s| s.as_str().to_owned()));
    put("duplicateOf", v.duplicate_of.clone());
    Value::Object(m)
}

pub(super) fn expected_json(e: &ExpectedFinding) -> Value {
    json!({"findingId": e.finding_id, "filePath": e.file_path, "title": e.title, "alias": e.alias})
}

pub(super) fn raw_json(r: &RevalidateRawResponse) -> Value {
    let kind = match r.kind {
        RawResponseKind::Initial => "initial",
        RawResponseKind::JsonRepair => "json-repair",
        RawResponseKind::IdRepair => "id-repair",
    };
    let mut v = json!({"kind": kind, "rawText": r.raw_text});
    if let Some(p) = &r.prompt {
        v["prompt"] = json!(p);
    }
    if let Some(n) = r.parsed_count {
        v["parsedCount"] = json!(n);
    }
    v
}

pub(super) fn match_json(m: &ReconcileMatch) -> Value {
    let mut v =
        json!({"matchedBy": m.matched_by.as_str(), "resolvedFindingId": m.expected.finding_id});
    for (k, val) in [
        ("returnedFindingId", &m.verdict.finding_id),
        ("returnedTitle", &m.verdict.title),
        ("returnedFilePath", &m.verdict.file_path),
    ] {
        if let Some(val) = val {
            v[k] = json!(val);
        }
    }
    v
}
