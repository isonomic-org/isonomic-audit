// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! R1's `parseRefusalReport`.

use std::sync::LazyLock;

use isonomic_audit_core::types::{RefusalReport, SkippedFile};
use regex::Regex;
use serde_json::Value;

use crate::js::{js_prefix, js_trim};

static JSON_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)```json\s*(.*?)```").expect("static regex"));
static LOOKS_REFUSED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(i (can't|cannot|won't|will not|am unable)|refus|decline|not comfortable)\b")
        .expect("static regex")
});

/// JavaScript truthiness.
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0 && !f.is_nan()),
        Value::String(s) => !s.is_empty(),
        Value::Array(_) | Value::Object(_) => true,
    }
}

/// The model's answer to the refusal follow-up. `None` for an empty one.
pub fn parse_refusal_report(raw: &str) -> Option<RefusalReport> {
    if raw.is_empty() {
        return None;
    }
    let json = match JSON_BLOCK.captures(raw).and_then(|c| c.get(1)) {
        Some(m) => js_trim(m.as_str()),
        None => js_trim(raw),
    };
    let kept = js_prefix(raw, 2000).to_owned();
    match serde_json::from_str::<Value>(json) {
        // `parsed.refused` on null throws: the heuristic path.
        Ok(parsed) if !parsed.is_null() => {
            let field = |k: &str| parsed.get(k).cloned().unwrap_or(Value::Null);
            let skipped = match field("skipped") {
                Value::Array(items) => items
                    .iter()
                    .filter(|s| s.get("reason").is_some_and(truthy))
                    .map(|s| SkippedFile {
                        file_path: s.get("filePath").and_then(Value::as_str).map(str::to_owned),
                        reason: as_text(&s["reason"]),
                        extra: Default::default(),
                    })
                    .collect(),
                _ => vec![],
            };
            Some(RefusalReport {
                refused: truthy(&field("refused")),
                reason: match field("reason") {
                    Value::Null => None,
                    v => Some(as_text(&v)),
                },
                skipped: Some(skipped),
                raw: Some(kept),
                extra: Default::default(),
            })
        }
        _ => {
            let looks = LOOKS_REFUSED.is_match(&raw.to_lowercase());
            Some(RefusalReport {
                refused: looks,
                reason: looks.then(|| "heuristic match on follow-up text".to_owned()),
                skipped: None,
                raw: Some(kept),
                extra: Default::default(),
            })
        }
    }
}

fn as_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}
