// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Property tests: merges are additive and idempotent, a record is never
//! held by two live runs, and no accepted path escapes the root.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use isonomic_audit_core::clock::FixedClock;
use isonomic_audit_core::merge::{append_new_findings, merge_candidates};
use isonomic_audit_core::paths::{DataRoot, jail};
use isonomic_audit_core::run::{NewRun, create_run_meta};
use isonomic_audit_core::*;
use proptest::prelude::*;

fn hit_strategy() -> impl Strategy<Value = CandidateMatch> {
    ("[a-c]", prop::collection::vec(1u32..6, 1..3), "[xy]")
        .prop_map(|(slug, lines, pat)| CandidateMatch::new(&slug, &lines, "s".into(), &pat))
}

fn finding_strategy() -> impl Strategy<Value = Finding> {
    ("[a-c]", "[A-C ]{1,3}").prop_map(|(slug, title)| {
        serde_json::from_value(serde_json::json!({
            "severity": "LOW", "vulnSlug": slug, "title": title, "description": "d",
            "lineNumbers": [1], "recommendation": "r", "confidence": "low"
        }))
        .unwrap()
    })
}

proptest! {
    #[test]
    fn candidate_merge_is_additive_and_idempotent(
        first in prop::collection::vec(hit_strategy(), 0..8),
        second in prop::collection::vec(hit_strategy(), 0..8),
    ) {
        let mut r = FileRecord::new("p", "a.ts");
        merge_candidates(&mut r, &first);
        let before = r.candidates.clone();
        merge_candidates(&mut r, &second);
        prop_assert_eq!(&r.candidates[..before.len()], &before[..]);
        for m in &second {
            prop_assert!(r.candidates.contains(m));
        }
        let after = r.candidates.clone();
        prop_assert_eq!(merge_candidates(&mut r, &second), 0);
        prop_assert_eq!(r.candidates, after);
    }

    #[test]
    fn finding_merge_never_loses_and_settles(
        first in prop::collection::vec(finding_strategy(), 0..6),
        second in prop::collection::vec(finding_strategy(), 0..6),
    ) {
        let mut r = FileRecord::new("p", "a.ts");
        append_new_findings(&mut r, first, "run-1");
        let before = r.findings.clone();
        append_new_findings(&mut r, second.clone(), "run-2");
        prop_assert_eq!(&r.findings[..before.len()], &before[..]);
        let after = r.findings.clone();
        prop_assert_eq!(append_new_findings(&mut r, second, "run-3"), 0);
        prop_assert_eq!(&r.findings, &after);
        let ids: HashSet<_> = r.findings.iter().map(|f| f.finding_id.clone()).collect();
        prop_assert_eq!(ids.len(), r.findings.len());
    }

    #[test]
    fn jail_never_accepts_an_escape(parts in prop::collection::vec(prop::sample::select(vec!["a", "b", "..", ".", "out", "link", "", "/"]), 0..6)) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        std::fs::create_dir_all(dir.path().join("out")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.path().join("out"), root.join("link")).unwrap();
        let rel = parts.join("/");
        if let Ok(p) = jail(&root, &rel) {
            let real_root = root.canonicalize().unwrap();
            prop_assert!(p.starts_with(&real_root), "{rel} -> {}", p.display());
        }
        // Anything that lexically lands on the symlink to `out` is refused.
        if let Ok(norm) = isonomic_audit_core::paths::normalise_relative(&rel)
            && (norm == "link" || norm.starts_with("link/")) {
                prop_assert!(jail(&root, &rel).is_err(), "{rel} followed the symlink out");
            }
    }
}

#[derive(Clone, Debug)]
enum Op {
    Claim { run: usize, take: usize },
    Release { run: usize },
    Tick { ms: i64 },
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0usize..2, 1usize..5).prop_map(|(run, take)| Op::Claim { run, take }),
        (0usize..2).prop_map(|run| Op::Release { run }),
        (0i64..600_000).prop_map(|ms| Op::Tick { ms }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]
    #[test]
    fn no_record_is_held_by_two_live_runs(ops in prop::collection::vec(op_strategy(), 1..20)) {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(FixedClock::new(1_790_000_000_000));
        let store = Store::with_clock(DataRoot::new(dir.path().join("data")), clock.clone());
        for i in 0..6 {
            store.write_file_record(&FileRecord::new("p", &format!("f{i}.ts"))).unwrap();
        }
        // Both runs are live: this host, this pid, phase running.
        let runs: Vec<String> = (0..2)
            .map(|_| {
                let m = create_run_meta(clock.as_ref(), NewRun {
                    project_id: "p", root_path: Path::new("."), kind: RunType::Process,
                    scanner_config: None, processor_config: None, run_id: None,
                }).unwrap();
                store.write_run_meta(&m).unwrap();
                m.run_id
            })
            .collect();
        let mut held: [HashSet<String>; 2] = [HashSet::new(), HashSet::new()];
        let mut elapsed = 0i64;
        for op in ops {
            match op {
                Op::Claim { run, take } => {
                    let all = store.load_all_file_records("p").unwrap();
                    let pick: Vec<_> = all.into_iter().filter(|r| store.is_claimable(r, &runs[run])).take(take).collect();
                    for r in store.claim("p", &runs[run], &pick, false).unwrap() {
                        held[run].insert(r.file_path);
                    }
                    // Renew, as a long run does, so its claims stay fresh.
                    let paths: Vec<String> = held[run].iter().cloned().collect();
                    for lost in store.renew_claims("p", &runs[run], &paths).unwrap() {
                        held[run].remove(&lost);
                    }
                }
                Op::Release { run } => {
                    for p in held[run].drain() {
                        let mut r = store.read_file_record("p", &p).unwrap().unwrap();
                        store.release_claim(&mut r, FileStatus::Analyzed).unwrap();
                    }
                }
                Op::Tick { ms } => {
                    clock.advance(ms);
                    elapsed += ms;
                }
            }
            // While no claim can have gone stale, the two sets stay disjoint.
            if elapsed < isonomic_audit_core::lock::STALE_LOCK_MS {
                prop_assert!(held[0].is_disjoint(&held[1]), "{:?} vs {:?}", held[0], held[1]);
            }
        }
    }
}
