// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Matcher parity and the examples test.
//!
//! `vectors/matchers.json` holds, per matcher, a hash of R1's output at
//! the pin over a corpus built from every matcher's examples
//! (`xtask/r1/matcher-vectors.mts`). This test builds the same corpus and
//! must reproduce every hash. On a mismatch our output is written to
//! `target/parity-ours/<slug>.json` for diffing against the R1 side.

use isonomic_audit_core::Num;
use isonomic_audit_core::registry::Matcher;
use isonomic_audit_scanner::matchers;
use serde_json::Value;
use sha2::{Digest, Sha256};

const ALT: &[&str] = &[
    "SAMPLE",
    "src/a.test.ts",
    "node_modules/x/index.js",
    "vendor/a.go",
    "src/app/api/foo/route.ts",
    "pkg/x_test.go",
    "tests/test_a.py",
    "src/main.rs",
];

/// Port of R1's `sampleFilePath` (matcher-examples.test.ts).
fn sample_path(m: &dyn Matcher) -> String {
    let overrides = [
        ("framework-untrusted-fetch", "packages/next/src/server/example.ts"),
        ("framework-image-optimizer", "packages/next/src/server/image-optimizer.ts"),
        ("framework-edge-sandbox", "packages/next/src/server/web/sandbox/example.ts"),
        ("framework-server-action", "packages/next/src/server/app-render/action-handler.ts"),
        ("cron-secret-check", "src/app/api/cron/route.ts"),
    ];
    if let Some((_, p)) = overrides.iter().find(|(s, _)| *s == m.slug()) {
        return (*p).to_owned();
    }
    for p in m.file_patterns() {
        let r = |s: &str| Some(s.to_owned());
        let found = if p.contains("+page.server") {
            r("src/routes/foo/+page.server.ts")
        } else if p.contains("+server") {
            r("src/routes/api/+server.ts")
        } else if p.contains("+layout.server") {
            r("src/routes/+layout.server.ts")
        } else if p.ends_with("AndroidManifest.xml") {
            r("app/src/main/AndroidManifest.xml")
        } else if p.ends_with("Info.plist") {
            r("ios/Info.plist")
        } else if p.ends_with("function.json") {
            r("fn/function.json")
        } else if p.ends_with("config/routes.rb") {
            r("config/routes.rb")
        } else if p.contains("[[...") || p.contains("[...") {
            r("src/app/api/[[...rest]]/route.ts")
        } else if p.contains("(payload)") {
            r("src/app/(payload)/api/route.ts")
        } else if p.contains("graphql/route") {
            r("src/app/api/graphql/route.ts")
        } else if p.contains("(protected)") {
            r("src/app/(protected)/api/foo/route.ts")
        } else if p.contains("(dashboard)") {
            r("src/app/(dashboard)/api/foo/route.ts")
        } else if p.contains("(auth)") {
            r("src/app/(auth)/api/foo/route.ts")
        } else if p.contains("app/api/") && p.contains("route.") {
            r("src/app/api/foo/route.ts")
        } else if p.contains("middleware.") {
            r("src/middleware.ts")
        } else if p.contains("route.") {
            r("src/app/api/foo/route.ts")
        } else if p.contains("app/") && p.contains("page.") {
            r("src/app/foo/page.tsx")
        } else if p.contains("actions.") {
            r("src/app/actions.ts")
        } else {
            None
        };
        if found.is_some() {
            return found.unwrap_or_default();
        }
    }
    for p in m.file_patterns() {
        if let Some(i) = p.find(".{")
            && let Some(j) = p[i..].find('}')
        {
            let first = p[i + 2..i + j].split(',').next().unwrap_or("").trim();
            return format!("src/example.{first}");
        }
        if let Some(i) = p.rfind("*.") {
            let ext = &p[i + 2..];
            if !ext.is_empty() && ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return format!("src/example.{ext}");
            }
        }
    }
    "src/example".to_owned()
}

fn run(m: &dyn Matcher, doc: &str, path: &str) -> Value {
    let hits: Vec<Value> = m
        .matches(doc, path)
        .into_iter()
        .map(|c| {
            let lines: Vec<Num> = c.line_numbers;
            serde_json::json!([c.vuln_slug, lines, c.snippet, c.matched_pattern])
        })
        .collect();
    Value::Array(hits)
}

#[test]
fn every_example_fires() {
    let mut failures = Vec::new();
    for m in matchers::r1::all() {
        let path = sample_path(m.as_ref());
        for (i, ex) in m.examples().iter().enumerate() {
            if m.matches(ex, &path).is_empty() {
                failures.push(format!("{} #{i} at {path}: {ex:?}", m.slug()));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} examples did not fire:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn matchers_match_r1_vectors() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/matchers.json"
    ))
    .unwrap();
    let want: serde_json::Map<String, Value> = serde_json::from_str(&raw).unwrap();
    let all = matchers::r1::all();
    assert_eq!(all.len(), 198);
    assert_eq!(want.len(), 198);
    let joined: Vec<String> = all.iter().map(|m| m.examples().join("\n")).collect();
    let mixed = joined.join("\n");
    let out_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target/parity-ours");
    let mut failures = Vec::new();
    for m in &all {
        let sample = sample_path(m.as_ref());
        let mut runs = Vec::new();
        for doc in &joined {
            runs.push(run(m.as_ref(), doc, &sample));
        }
        for ex in m.examples() {
            runs.push(run(m.as_ref(), ex, &sample));
        }
        for alt in ALT {
            let p = if *alt == "SAMPLE" { sample.as_str() } else { alt };
            runs.push(run(m.as_ref(), &mixed, p));
        }
        let text = serde_json::to_string(&Value::Array(runs)).unwrap();
        let hash = hex(&Sha256::digest(text.as_bytes()))[..32].to_owned();
        match want.get(m.slug()).and_then(Value::as_str) {
            Some(h) if h == hash => {}
            other => {
                let _ = std::fs::create_dir_all(out_dir);
                let _ = std::fs::write(format!("{out_dir}/{}.json", m.slug()), &text);
                failures.push(format!("{}: want {other:?}, got {hash}", m.slug()));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} matchers differ from R1:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
