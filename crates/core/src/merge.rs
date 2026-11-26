// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Additive merges into a record (ports of the merge steps in R1's
//! scanner and processor). Nothing here removes data.

use crate::finding_id::ensure_finding_ids;
use crate::types::{CandidateMatch, FileRecord, Finding};

/// Adds the hits a record does not already have. Two hits are the same
/// when slug, pattern label and line list are equal. Returns how many were
/// added.
pub fn merge_candidates(record: &mut FileRecord, matches: &[CandidateMatch]) -> usize {
    let mut added = 0;
    for m in matches {
        let exists = record.candidates.iter().any(|c| {
            c.vuln_slug == m.vuln_slug
                && c.matched_pattern == m.matched_pattern
                && c.line_numbers == m.line_numbers
        });
        if !exists {
            record.candidates.push(m.clone());
            added += 1;
        }
    }
    added
}

/// The signature re-investigation dedups on: slug plus the title trimmed
/// and lower-cased.
pub fn finding_signature(slug: &str, title: &str) -> String {
    format!("{slug}::{}", title.trim().to_lowercase())
}

/// Appends the findings whose signature the record does not have yet,
/// stamped with `run_id`, then assigns IDs. Returns the number appended.
pub fn append_new_findings(record: &mut FileRecord, findings: Vec<Finding>, run_id: &str) -> usize {
    let seen: std::collections::HashSet<String> =
        record.findings.iter().map(|f| finding_signature(&f.vuln_slug, &f.title)).collect();
    let mut added = 0;
    for mut f in findings {
        // R1 checks against the findings present before this batch only;
        // two equal findings in one reply are both kept, as there.
        if seen.contains(&finding_signature(&f.vuln_slug, &f.title)) {
            continue;
        }
        f.produced_by_run_id = Some(run_id.to_owned());
        record.findings.push(f);
        added += 1;
    }
    ensure_finding_ids(record);
    added
}
