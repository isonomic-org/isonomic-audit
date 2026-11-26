// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Stable finding identity (port of R1's `finding-id.ts`).
//!
//! The ID depends only on the project, the normalised file path and the
//! finding's original title, never on severity, lines or verdicts, so a
//! finding keeps its ID across scans, revalidations and machines.

use std::collections::HashSet;

use sha2::{Digest, Sha256};

use crate::types::FileRecord;

/// Backslashes become slashes and one leading `./` is dropped.
fn normalise_path(file_path: &str) -> String {
    let p = file_path.replace('\\', "/");
    match p.strip_prefix("./") {
        Some(rest) => rest.to_owned(),
        None => p,
    }
}

/// `finding_` plus the first 16 hex characters of
/// SHA-256(projectId NUL normalisedPath NUL title).
pub fn compute_finding_id(project_id: &str, file_path: &str, title: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(project_id.as_bytes());
    hasher.update([0u8]);
    hasher.update(normalise_path(file_path).as_bytes());
    hasher.update([0u8]);
    hasher.update(title.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        hex.push_str(&format!("{byte:02x}"));
    }
    format!("finding_{hex}")
}

/// Gives every finding without an ID one, in place. Two findings with the
/// same title in one file are told apart by a stable ordinal salt
/// (`title NUL 2`, `title NUL 3`, ...) following array order. Returns
/// whether anything was assigned.
pub fn ensure_finding_ids(record: &mut FileRecord) -> bool {
    let mut used: HashSet<String> =
        record.findings.iter().filter_map(|f| f.finding_id.clone()).collect();
    let mut changed = false;
    for i in 0..record.findings.len() {
        if record.findings[i].finding_id.is_some() {
            continue;
        }
        let title = record.findings[i].title.clone();
        let mut id = compute_finding_id(&record.project_id, &record.file_path, &title);
        let mut n = 2u64;
        while used.contains(&id) {
            id =
                compute_finding_id(&record.project_id, &record.file_path, &format!("{title}\0{n}"));
            n += 1;
        }
        used.insert(id.clone());
        record.findings[i].finding_id = Some(id);
        changed = true;
    }
    changed
}
