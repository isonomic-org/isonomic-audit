// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of the parser half of R1's `shared.test.ts`.

use isonomic_audit_agent::parse::refusal::parse_refusal_report;
use isonomic_audit_agent::parse::{
    InvalidFinding, field_repair_prompt, json_repair_prompt, merge_repaired,
    parse_investigate_results,
};
use isonomic_audit_core::types::{FileRecord, SkippedFile};
use serde_json::{Value, json};

fn batch() -> Vec<FileRecord> {
    vec![FileRecord::new("p", "a.ts"), FileRecord::new("p", "b.ts")]
}

fn valid(overrides: Value) -> Value {
    let mut f = json!({
        "severity": "HIGH",
        "vulnSlug": "sql-injection",
        "title": "SQL injection in user lookup",
        "description": "Interpolates req.query.id into a raw query",
        "lineNumbers": [10, 15],
        "recommendation": "Use parameterized queries",
        "confidence": "high",
    });
    for (k, v) in overrides.as_object().unwrap() {
        f[k] = v.clone();
    }
    f
}

#[test]
fn refusal_reports() {
    let r = parse_refusal_report(
        "```json\n{\"refused\": true, \"reason\": \"policy\", \"skipped\": [{\"filePath\":\"a.ts\",\"reason\":\"x\"}]}\n```",
    )
    .unwrap();
    assert!(r.refused);
    assert_eq!(r.reason.as_deref(), Some("policy"));
    assert_eq!(
        r.skipped.unwrap(),
        [SkippedFile {
            file_path: Some("a.ts".into()),
            reason: "x".into(),
            extra: Default::default()
        }]
    );
    let r = parse_refusal_report(r#"{"refused": false, "skipped": []}"#).unwrap();
    assert!(!r.refused && r.skipped.unwrap().is_empty());
    let r = parse_refusal_report("I can't analyze this content.").unwrap();
    assert!(r.refused && r.reason.unwrap().contains("heuristic"));
    assert!(parse_refusal_report("").is_none());
    // R1's pattern needs a word boundary after "refus".
    assert!(!parse_refusal_report("I refuse.").unwrap().refused);
    assert!(parse_refusal_report("null").is_some_and(|r| !r.refused), "null takes the heuristic");
    let long = "x".repeat(3000);
    assert_eq!(parse_refusal_report(&long).unwrap().raw.unwrap().len(), 2000);
}

#[test]
fn json_repair_prompt_lists_the_batch() {
    let p = json_repair_prompt(&[
        FileRecord::new("p", "apps/web/a.ts"),
        FileRecord::new("p", "lib/b.ts"),
    ]);
    for want in [
        "previous response was not valid JSON",
        "Do not redo the investigation",
        "ONLY one valid JSON array",
        "- apps/web/a.ts\n- lib/b.ts\n",
        "\"findings\"",
    ] {
        assert!(p.contains(want), "{want}");
    }
}

#[test]
fn missing_files_are_left_out() {
    let text =
        format!("```json\n[{{\"filePath\":\"a.ts\",\"findings\":[{}]}}]\n```", valid(json!({})));
    let out = parse_investigate_results(&text, &batch()).unwrap();
    assert_eq!(out.results.len(), 1);
    assert_eq!(out.results[0].file_path, "a.ts");
    assert_eq!(out.results[0].findings.len(), 1);
    assert!(out.invalid.is_empty());
}

#[test]
fn empty_findings_are_kept() {
    let text = "```json\n[{\"filePath\":\"a.ts\",\"findings\":[]},{\"filePath\":\"b.ts\",\"findings\":[]}]\n```";
    let out = parse_investigate_results(text, &batch()).unwrap();
    let paths: Vec<_> = out.results.iter().map(|r| r.file_path.as_str()).collect();
    assert_eq!(paths, ["a.ts", "b.ts"]);
}

#[test]
fn naming_no_target_file_fails() {
    for text in [
        "```json\n[]\n```",
        "The SSO callback falls back to an empty allowlist when `allowedDomains` is [] — checking the caller next.",
        "```json\n[{\"filePath\":\"other.ts\",\"findings\":[]}]\n```",
    ] {
        let e = parse_investigate_results(text, &batch()).unwrap_err();
        assert!(e.contains("did not include any of the 2 target file"), "{text}: {e}");
    }
}

#[test]
fn repairs_common_malformed_json() {
    let finding = valid(json!({"description": "placeholder"})).to_string().replace(
        "\"description\":\"placeholder\"",
        "\"description\":\"Uses \"signature !== expectedHash\" comparison\"",
    );
    let text = format!("Confirmed:\n```json\n[{{\"filePath\":\"a.ts\",\"findings\":[{finding}]}}");
    let out = parse_investigate_results(&text, &batch()).unwrap();
    assert_eq!(
        out.results[0].findings[0].description,
        "Uses \"signature !== expectedHash\" comparison"
    );
    assert_eq!(out.results.len(), 1);
}

#[test]
fn fails_loud() {
    let e = parse_investigate_results("not JSON at all", &batch()).unwrap_err();
    assert!(e.contains("wasn't a parseable JSON findings array"), "{e}");
    let e = parse_investigate_results("```json\n{\"oops\":\"object\"}\n```", &batch()).unwrap_err();
    assert!(e.contains("not an array"), "{e}");
}

#[test]
fn salvages_valid_and_reports_invalid() {
    let findings = json!([
        valid(json!({})),
        valid(json!({"title": "Bad severity", "severity": "INFORMATIONAL"})),
        valid(json!({"title": "Bad lineNumbers", "lineNumbers": ["12"]})),
    ]);
    let text = format!("```json\n{}\n```", json!([{"filePath": "a.ts", "findings": findings}]));
    let out = parse_investigate_results(&text, &batch()).unwrap();
    let titles: Vec<_> = out.results[0].findings.iter().map(|f| f.title.as_str()).collect();
    assert_eq!(titles, ["SQL injection in user lookup"]);
    assert_eq!(out.invalid.len(), 2);
    assert_eq!(out.invalid[0].file_path, "a.ts");
    assert!(out.invalid[0].issues.contains("severity"), "{}", out.invalid[0].issues);
    assert!(out.invalid[1].issues.contains("lineNumbers"), "{}", out.invalid[1].issues);
}

#[test]
fn non_object_findings_are_invalid_and_unknown_keys_stripped() {
    let text = "```json\n[{\"filePath\":\"a.ts\",\"findings\":[\"oops\"]}]\n```";
    let out = parse_investigate_results(text, &batch()).unwrap();
    assert!(out.results[0].findings.is_empty());
    assert_eq!(out.invalid.len(), 1);
    let text = format!(
        "```json\n{}\n```",
        json!([{"filePath": "a.ts", "findings": [valid(json!({"extra": 1, "severity": "LOW"}))]}])
    );
    let out = parse_investigate_results(&text, &batch()).unwrap();
    assert!(out.results[0].findings[0].extra.is_empty());
    assert!(parse_investigate_results("[null]", &batch()).is_err(), "R1 throws on a null entry");
}

#[test]
fn field_repair_prompt_and_merge() {
    let inv = InvalidFinding {
        file_path: "a.ts".into(),
        raw: json!({"severity": "INFORMATIONAL"}),
        issues: "severity: Invalid enum value".into(),
    };
    let p = field_repair_prompt(std::slice::from_ref(&inv));
    assert!(p.contains("but 1 finding(s) had invalid"));
    assert!(p.contains("### Invalid finding 1 (filePath: \"a.ts\")"));
    assert!(p.contains("Validation errors: severity: Invalid enum value"));
    assert!(p.contains("\"severity\": \"INFORMATIONAL\""));

    let first =
        format!("```json\n{}\n```", json!([{"filePath": "a.ts", "findings": [valid(json!({}))]}]));
    let mut results = parse_investigate_results(&first, &batch()).unwrap().results;
    let repair = json!([{"filePath": "a.ts", "findings": [
        valid(json!({"title": "  SQL injection in USER lookup "})),
        valid(json!({"title": "Second"})),
        valid(json!({"title": "Still bad", "confidence": "HIGH"})),
    ]}]);
    let repaired = parse_investigate_results(&repair.to_string(), &batch()).unwrap();
    let left = merge_repaired(&mut results, repaired);
    let titles: Vec<_> = results[0].findings.iter().map(|f| f.title.as_str()).collect();
    assert_eq!(titles, ["SQL injection in user lookup", "Second"], "deduplicated by signature");
    assert_eq!(left.len(), 1);
}

mod fuzz {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// No model output makes the parser panic; an `Ok` always names
        /// only batch files.
        #[test]
        fn parser_never_panics(s in r#"[\[\]{}",:'` a-z0-9\\\n.\-+/*`]{0,200}"#) {
            if let Ok(out) = parse_investigate_results(&s, &batch()) {
                prop_assert!(out.results.iter().all(|r| r.file_path == "a.ts" || r.file_path == "b.ts"));
            }
            let _ = parse_refusal_report(&s);
        }

        #[test]
        fn parser_never_panics_on_any_text(s in any::<String>()) {
            let _ = parse_investigate_results(&s, &batch());
            let _ = parse_refusal_report(&s);
        }
    }
}

/// Inputs on which R1-D1 recurses without bound: they fail as a repair
/// error, as they do in R1, and never exhaust the stack.
#[test]
fn unbounded_recursion_is_a_repair_error() {
    use isonomic_audit_agent::parse::repair::json_repair;
    let quotes = "\n'78e\n\n}. \\,'d1]\n\"+h]\n\"''\\\nuph4\\}}\\'6b  ']'jb\n'b{.+'\\\"] v8::\"\\' }{`:\\[\n-5+'/\n]/2[\n\"\nije\\'\"'.l}\"c*q,3c}y}\"a\n w'\"\\ \"[\n\"\n 'jw }u\"'''\n";
    for s in [quotes.to_owned(), "[".repeat(100_000), "{\"a\":".repeat(100_000)] {
        let e = json_repair(&s).unwrap_err();
        assert_eq!(e.message, "Maximum call stack size exceeded");
        assert!(parse_investigate_results(&s, &batch()).is_err());
    }
}
