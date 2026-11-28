// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! R1's `parseRevalidateVerdicts`: a strict or repaired JSON array, or an
//! error. R1 casts the array as is; ours is typed, so an entry that is not
//! an object or whose `verdict` is not one of the five the model may give
//! is dropped (it then counts as missing and the id-repair turn asks for
//! it again). An unknown `adjustedSeverity` is ignored rather than written
//! into the finding.

use isonomic_audit_core::registry::RevalidateVerdict;
use isonomic_audit_core::types::{Severity, Verdict};
use serde_json::Value;

use super::parse_json_array;

fn type_name(v: &Value) -> &'static str {
    match v {
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        _ => "object",
    }
}

fn text(o: &serde_json::Map<String, Value>, k: &str) -> Option<String> {
    o.get(k).and_then(Value::as_str).map(str::to_owned)
}

fn verdict_of(raw: &Value) -> Option<RevalidateVerdict> {
    let o = raw.as_object()?;
    let verdict: Verdict = serde_json::from_value(o.get("verdict")?.clone()).ok()?;
    if verdict == Verdict::AcceptedRisk {
        return None;
    }
    Some(RevalidateVerdict {
        finding_id: text(o, "findingId"),
        file_path: text(o, "filePath"),
        title: text(o, "title"),
        verdict,
        reasoning: text(o, "reasoning").unwrap_or_default(),
        adjusted_severity: o
            .get("adjustedSeverity")
            .and_then(|s| serde_json::from_value::<Severity>(s.clone()).ok()),
        duplicate_of: text(o, "duplicateOf"),
    })
}

pub fn parse_revalidate_verdicts(text: &str) -> Result<Vec<RevalidateVerdict>, String> {
    let arr = parse_json_array(
        text,
        "Agent produced revalidation output that wasn't parseable JSON",
        &|v| format!("Agent produced revalidation JSON but not an array. Got: {}", type_name(v)),
    )?;
    Ok(arr.iter().filter_map(verdict_of).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_valid_drops_rest() {
        let v = parse_revalidate_verdicts(
            r#"```json
[{"findingId":"F1","verdict":"true-positive","reasoning":"r","adjustedSeverity":"LOW"},
 {"findingId":"F2","verdict":"maybe"},
 {"findingId":"F3","verdict":"accepted-risk"},
 3,
 {"title":"t","verdict":"duplicate","duplicateOf":"F1","adjustedSeverity":"SEVERE"}]
```"#,
        )
        .unwrap();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].adjusted_severity, Some(Severity::Low));
        assert_eq!(v[1].duplicate_of.as_deref(), Some("F1"));
        assert_eq!(v[1].adjusted_severity, None);
        assert!(parse_revalidate_verdicts("{\"a\":1}").unwrap_err().contains("Got: object"));
        assert!(parse_revalidate_verdicts("no json here").is_err());
    }
}
