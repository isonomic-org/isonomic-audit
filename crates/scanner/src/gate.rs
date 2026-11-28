// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Matcher gates: port of R1's `evaluateGate`.

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use isonomic_audit_core::registry::MatcherGate;

use crate::glob::Glob;
use crate::tech::DetectedTech;
use crate::walk::{IgnoreSet, walk_files};

/// Whether a matcher with `gate` runs on the repository at `root`.
///
/// No gate always runs. Otherwise any listed tech tag passes, or any
/// sentinel file that exists (a glob when it contains `*`) and, when a
/// content check is given, passes it. The two halves are a union.
pub fn evaluate_gate(gate: Option<&MatcherGate>, detected: &DetectedTech, root: &Path) -> bool {
    let Some(gate) = gate else { return true };
    if gate.tech.iter().any(|t| detected.has(t)) {
        return true;
    }
    for pattern in gate.sentinel_files {
        let candidates: Vec<String> = if pattern.contains('*') {
            let Ok(g) = Glob::new(pattern, false) else { continue };
            sentinel_walk(root).into_iter().filter(|f| g.is_match(f)).collect()
        } else if root.join(pattern).exists() {
            vec![(*pattern).to_owned()]
        } else {
            vec![]
        };
        for rel in candidates {
            let Some(check) = gate.sentinel_contains else { return true };
            if let Ok(bytes) = fs::read(root.join(&rel))
                && check(&rel, &String::from_utf8_lossy(&bytes))
            {
                return true;
            }
        }
    }
    false
}

fn sentinel_walk(root: &Path) -> Vec<String> {
    static IGNORE: OnceLock<IgnoreSet> = OnceLock::new();
    let ignore = IGNORE.get_or_init(|| {
        IgnoreSet::new(&["**/node_modules/**", "**/dist/**", "**/.git/**"])
            .expect("static patterns")
    });
    walk_files(root, ignore)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tech(tags: &[&str]) -> DetectedTech {
        DetectedTech { tags: tags.iter().map(|s| (*s).to_owned()).collect(), ..Default::default() }
    }

    fn has_laravel(_: &str, c: &str) -> bool {
        c.contains("laravel/framework")
    }

    #[test]
    fn gate_table() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("composer.json"), r#"{"require":{"laravel/framework":"^10"}}"#)
            .unwrap();
        let t = tech(&["express"]);
        assert!(evaluate_gate(None, &t, d.path()));
        let g = MatcherGate { tech: &["express"], ..Default::default() };
        assert!(evaluate_gate(Some(&g), &t, d.path()));
        let g = MatcherGate { tech: &["laravel"], ..Default::default() };
        assert!(!evaluate_gate(Some(&g), &t, d.path()));
        let g = MatcherGate {
            sentinel_files: &["composer.json"],
            sentinel_contains: Some(has_laravel),
            ..Default::default()
        };
        assert!(evaluate_gate(Some(&g), &t, d.path()));
        fs::write(d.path().join("composer.json"), r#"{"require":{}}"#).unwrap();
        assert!(!evaluate_gate(Some(&g), &t, d.path()));
        // Union: the tech half passes although the sentinel half fails.
        let g = MatcherGate {
            tech: &["express"],
            sentinel_files: &["composer.json"],
            sentinel_contains: Some(has_laravel),
        };
        assert!(evaluate_gate(Some(&g), &t, d.path()));
        // Globbed sentinels skip node_modules.
        fs::create_dir_all(d.path().join("node_modules/x")).unwrap();
        fs::write(d.path().join("node_modules/x/a.tf"), "").unwrap();
        let g = MatcherGate { sentinel_files: &["**/*.tf"], ..Default::default() };
        assert!(!evaluate_gate(Some(&g), &t, d.path()));
        fs::write(d.path().join("main.tf"), "").unwrap();
        assert!(evaluate_gate(Some(&g), &t, d.path()));
    }
}
