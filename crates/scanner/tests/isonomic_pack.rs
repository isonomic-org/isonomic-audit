// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Isonomic pack: every example fires, slugs are unique across the
//! built-in set, and the exclusions hold.

use std::collections::HashSet;

use isonomic_audit_scanner::matchers;

fn find(slug: &str) -> std::sync::Arc<dyn isonomic_audit_core::registry::Matcher> {
    matchers::isonomic::all().into_iter().find(|m| m.slug() == slug).unwrap()
}

#[test]
fn every_example_fires() {
    for m in matchers::isonomic::all() {
        assert!(!m.examples().is_empty(), "{} has examples", m.slug());
        let path =
            if m.slug() == "rs-panic-on-auth-path" { "src/auth/session.rs" } else { "src/lib.rs" };
        for ex in m.examples() {
            assert!(!m.matches(ex, path).is_empty(), "{}: {ex}", m.slug());
        }
    }
}

#[test]
fn slugs_are_unique_across_the_builtins() {
    let all = matchers::builtin();
    let slugs: HashSet<_> = all.iter().map(|m| m.slug().to_owned()).collect();
    assert_eq!(slugs.len(), all.len());
    assert_eq!(all.len(), 198 + matchers::isonomic::all().len());
}

#[test]
fn exclusions() {
    let cmp = find("rs-secret-compare");
    assert!(cmp.matches("if token.ct_eq(&expected).into() {", "src/a.rs").is_empty());
    assert!(cmp.matches("if a == b {", "src/a.rs").is_empty());
    let panic = find("rs-panic-on-auth-path");
    assert!(panic.matches("x.unwrap();", "src/render/view.rs").is_empty(), "only auth paths");
    assert!(!panic.matches("x.unwrap();", "src/auth.rs").is_empty());
    let ffi = find("rs-unsafe-ffi");
    assert!(ffi.matches("unsafe { x() }", "tests/it.rs").is_empty(), "integration tests skipped");
    let cmd = find("rs-command-from-input");
    assert!(
        cmd.matches("Command::new(\"git\").arg(\"status\")", "src/a.rs").is_empty(),
        "literal program and args"
    );
}
