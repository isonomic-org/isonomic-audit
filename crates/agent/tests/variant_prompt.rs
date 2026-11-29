// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Snapshot of the variant pass's prompt (spec 5.10, from C6): the
//! variant-analysis section with a confirmed finding in it, after the
//! investigation prompt. Committed under `tests/fixtures/variant-prompts/`;
//! set `ISONOMIC_UPDATE_SNAPSHOTS=1` to rewrite it after a deliberate
//! change.

use std::fs;
use std::path::{Path, PathBuf};

use isonomic_audit_agent::prompt::variant_prompt;
use isonomic_audit_core::types::Finding;
use serde_json::json;

fn check(name: &str, got: &str) {
    let path: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/variant-prompts").join(name);
    if std::env::var_os("ISONOMIC_UPDATE_SNAPSHOTS").is_some() {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, got).unwrap();
        return;
    }
    let want = fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!("{}: no snapshot (set ISONOMIC_UPDATE_SNAPSHOTS=1)", path.display())
    });
    assert_eq!(got, want, "{name} changed");
}

#[test]
fn the_variant_prompt_matches_its_snapshot() {
    let f: Finding = serde_json::from_value(json!({
        "severity": "HIGH", "vulnSlug": "auth-bypass",
        "title": "Owner check passes when both IDs are null",
        "description": "`canEdit` compares `doc.ownerId == user.id`; a guest has no id and an \
                        imported document has no owner, so the check passes.",
        "lineNumbers": [14, 15], "recommendation": "Reject a missing id.", "confidence": "high",
        "revalidation": {"verdict": "true-positive", "reasoning": "Reachable from PUT /docs/:id.",
            "revalidatedAt": "2026-11-29T00:00:00.000Z", "runId": "r", "model": "m"}
    }))
    .unwrap();
    check("variant.md", &variant_prompt("<investigation prompt>", "src/docs/acl.ts", &f));
}
