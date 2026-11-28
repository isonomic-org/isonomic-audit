// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `declarative-matcher.test.ts`, plus project-local TOML.

use std::collections::HashSet;
use std::fs;

use isonomic_audit_core::Num;
use isonomic_audit_core::registry::Matcher;
use isonomic_audit_scanner::declarative::{
    DeclarativeError, DeclarativeSpec, SpecGate, SpecPattern, compile_spec, compile_specs,
    load_project_matchers, parse_toml, validate,
};

fn valid() -> DeclarativeSpec {
    DeclarativeSpec {
        version: 1,
        slug: "generated-queue-consumer".into(),
        description: "Queue consumers that form an untrusted job boundary".into(),
        noise_tier: "noisy".into(),
        file_patterns: vec!["**/*.{ts,js}".into()],
        requires: Some(SpecGate {
            tech: Some(vec!["bullmq".into()]),
            sentinel_files: Some(vec!["package.json".into()]),
        }),
        patterns: vec![
            SpecPattern {
                source: r"new\s+Worker\s*\(".into(),
                flags: None,
                label: "BullMQ worker registration".into(),
            },
            SpecPattern {
                source: r"job\.data".into(),
                flags: Some("i".into()),
                label: "Queue job payload".into(),
            },
        ],
        exclude_file_patterns: Some(vec!["**/*.test.{ts,js}".into()]),
        examples: vec!["new Worker(".into(), "JOB.data".into()],
        closes_surface_ids: vec!["queue-consumers".into()],
    }
}

fn none() -> HashSet<String> {
    HashSet::new()
}

#[test]
fn accepts_the_bounded_format() {
    assert_eq!(validate(valid()).unwrap(), valid());
}

#[test]
fn rejects_unsupported_flags() {
    for flags in ["g", "s", "u", "gi", "mi"] {
        let mut s = valid();
        s.patterns = vec![SpecPattern {
            source: "worker".into(),
            flags: Some(flags.into()),
            label: "worker".into(),
        }];
        s.examples = vec!["worker".into()];
        assert!(validate(s).is_err(), "{flags}");
    }
}

#[test]
fn rejects_unsafe_regexes() {
    let long = "a".repeat(501);
    for source in [long.as_str(), "(a+)+", "(a|aa)+", r"(a+)\1", "a*", "(?<=a)b", ".*x.*"] {
        let mut s = valid();
        s.patterns =
            vec![SpecPattern { source: source.into(), flags: None, label: "unsafe".into() }];
        s.examples = vec!["aaaa".into()];
        assert!(validate(s).is_err(), "{source}");
    }
}

#[test]
fn rejects_unsafe_or_unconstrained_globs() {
    for g in [
        "../src/**",
        "/etc/**",
        "C:/repo/**",
        "!src/**",
        "**/*",
        "**/*.*",
        "{**,**/*}",
        "**/{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q,r}.ts",
        "src\\**",
    ] {
        let mut s = valid();
        s.file_patterns = vec![g.into()];
        assert!(validate(s).is_err(), "{g}");
    }
}

#[test]
fn every_example_must_fire() {
    let mut s = valid();
    s.examples = vec!["new Worker(".into(), "does not match".into()];
    let e = validate(s).unwrap_err();
    assert!(e.issues().iter().any(|i| i.path == "examples.1"), "{e}");
}

#[test]
fn rejects_unknown_fields() {
    let mut text = toml::to_string(&valid()).unwrap();
    assert!(parse_toml(&text).is_ok());
    text = format!("match = \"() => process.exit(1)\"\n{text}");
    assert!(parse_toml(&text).is_err());
}

#[test]
fn rejects_duplicate_slugs_in_a_set() {
    let e = compile_specs(vec![valid(), valid()], &none()).unwrap_err();
    assert!(e.issues().iter().any(|i| i.path == "1.slug"), "{e}");
    assert!(e.to_string().contains("duplicate matcher slug: generated-queue-consumer"));
}

#[test]
fn compiles_patterns_flags_and_exclusions() {
    let m = compile_spec(valid(), &none()).unwrap();
    let out = m.matches("const x = new Worker(\nJOB.data", "src/worker.ts");
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].vuln_slug, "generated-queue-consumer");
    assert_eq!(out[0].matched_pattern, "BullMQ worker registration");
    assert_eq!(out[0].line_numbers, vec![Num::from(1u32)]);
    assert_eq!(out[1].matched_pattern, "Queue job payload");
    assert_eq!(out[1].line_numbers, vec![Num::from(2u32)]);
    assert!(m.matches("new Worker(", "src/worker.test.ts").is_empty());
    assert!(m.matches("new Worker(", "src\\worker.test.ts").is_empty(), "backslashes normalised");
    assert_eq!(m.closes_surface_ids, ["queue-consumers"]);
    let g = m.requires().unwrap();
    assert_eq!(g.tech, ["bullmq"]);
    assert_eq!(g.sentinel_files, ["package.json"]);
    for ex in m.examples() {
        assert!(!m.matches(ex, "src/a.ts").is_empty(), "{ex}");
    }
}

#[test]
fn does_not_retain_input() {
    let mut input = valid();
    let m = compile_spec(input.clone(), &none()).unwrap();
    input.patterns[0].label = "changed".into();
    input.closes_surface_ids.push("another-surface".into());
    assert_eq!(
        m.matches("new Worker(", "src/worker.ts")[0].matched_pattern,
        "BullMQ worker registration"
    );
    assert_eq!(m.closes_surface_ids, ["queue-consumers"]);
    assert_eq!(m.spec.patterns[0].label, "BullMQ worker registration");
}

#[test]
fn rejects_a_taken_slug() {
    let taken: HashSet<String> = ["generated-queue-consumer".to_owned()].into();
    let e = compile_spec(valid(), &taken).unwrap_err();
    assert!(matches!(e, DeclarativeError::Duplicate(_)));
    assert_eq!(e.to_string(), "Duplicate matcher slug: generated-queue-consumer");
}

#[test]
fn rejects_other_versions() {
    let mut s = valid();
    s.version = 2;
    assert!(matches!(compile_spec(s, &none()), Err(DeclarativeError::Invalid(_))));
}

#[test]
fn trims_like_the_reference() {
    let mut s = valid();
    s.slug = "  generated-queue-consumer ".into();
    s.file_patterns = vec![" **/*.ts ".into()];
    let v = validate(s).unwrap();
    assert_eq!(v.slug, "generated-queue-consumer");
    assert_eq!(v.file_patterns, ["**/*.ts"]);
}

#[test]
fn loads_project_toml_in_name_order() {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join(".isonomic-audit/matchers");
    assert!(load_project_matchers(d.path(), &none()).unwrap().is_empty(), "no directory");
    fs::create_dir_all(&dir).unwrap();
    let mut b = valid();
    b.slug = "b-matcher".into();
    let mut a = valid();
    a.slug = "a-matcher".into();
    fs::write(dir.join("2.toml"), toml::to_string(&b).unwrap()).unwrap();
    fs::write(dir.join("1.toml"), toml::to_string(&a).unwrap()).unwrap();
    fs::write(dir.join("notes.txt"), "ignored").unwrap();
    let got: Vec<_> = load_project_matchers(d.path(), &none())
        .unwrap()
        .iter()
        .map(|m| m.slug().to_owned())
        .collect();
    assert_eq!(got, ["a-matcher", "b-matcher"]);

    let builtin: HashSet<String> = ["a-matcher".to_owned()].into();
    let e = load_project_matchers(d.path(), &builtin).err().unwrap().to_string();
    assert!(e.contains("1.toml") && e.contains("Duplicate matcher slug: a-matcher"), "{e}");

    fs::write(dir.join("3.toml"), "version = 1\nslug = \"x\"\n").unwrap();
    let e = load_project_matchers(d.path(), &none()).err().unwrap().to_string();
    assert!(e.contains("3.toml"), "{e}");
}
