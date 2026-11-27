// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Work selection for `process` (port of the selection half of R1's
//! `processor/src/index.ts` `process()`): which records, in which order.

use std::collections::HashSet;

use isonomic_audit_core::registry::NoiseTier;
use isonomic_audit_core::types::{AnalysisPhase, FileRecord};

/// R1's `reinvestigate` option.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Reinvestigate {
    /// Only pending, error and reclaimable records.
    #[default]
    No,
    /// Every record, whatever its history.
    All,
    /// A wave marker: records without a productive process analysis by
    /// this agent tagged with this marker. Re-running the same marker is
    /// idempotent; bump it for another pass.
    Marker(u64),
}

impl Reinvestigate {
    pub fn is_set(self) -> bool {
        self != Reinvestigate::No
    }
}

/// What to choose from and how.
pub struct Selection<'a> {
    pub run_id: &'a str,
    pub agent_type: &'a str,
    pub reinvestigate: Reinvestigate,
    /// Direct mode: exactly these files, whatever their status.
    pub file_paths: Option<&'a [String]>,
    /// Exact file list from a manifest.
    pub manifest: Option<&'a HashSet<String>>,
    pub only_slugs: &'a [String],
    pub skip_slugs: &'a [String],
    pub priority_paths: &'a [String],
    pub noise_tier: &'a (dyn Fn(&str) -> NoiseTier + Send + Sync),
    /// R1's default-mode filter: pending, error, or `processing` held by
    /// another run whose claim is free to take.
    pub claimable: &'a dyn Fn(&FileRecord, &str) -> bool,
}

/// R1's `noiseScore`: the file's most precise matcher, lower first; a
/// file with no candidates sorts last.
pub fn noise_score(slugs: &[&str], tier: &dyn Fn(&str) -> NoiseTier) -> u8 {
    slugs
        .iter()
        .map(|s| match tier(s) {
            NoiseTier::Precise => 0,
            NoiseTier::Normal => 1,
            NoiseTier::Noisy => 2,
        })
        .min()
        .unwrap_or(3)
}

/// Picks and orders the work. Returns the records and the direct-mode
/// paths that had no record.
pub fn select_work(all: Vec<FileRecord>, s: &Selection<'_>) -> (Vec<FileRecord>, Vec<String>) {
    let mut missing = Vec::new();
    let mut out: Vec<FileRecord> = if let Some(paths) = s.file_paths {
        // Direct mode: the list is the work; set order, first occurrence.
        let mut seen = HashSet::new();
        let mut by_path: std::collections::HashMap<String, FileRecord> =
            all.into_iter().map(|r| (r.file_path.clone(), r)).collect();
        let mut picked = Vec::new();
        for p in paths {
            let p = p.replace('\\', "/");
            if !seen.insert(p.clone()) {
                continue;
            }
            match by_path.remove(&p) {
                Some(r) => picked.push(r),
                None => missing.push(p),
            }
        }
        picked
    } else {
        match s.reinvestigate {
            Reinvestigate::Marker(n) => all
                .into_iter()
                .filter(|r| {
                    !r.analysis_history.iter().any(|h| {
                        h.usage.as_ref().is_some_and(|u| u.output_tokens.get() > 0.0)
                            && h.agent_type == s.agent_type
                            && h.phase != Some(AnalysisPhase::Revalidate)
                            && h.reinvestigate_marker.is_some_and(|m| m.get() == n as f64)
                    })
                })
                .collect(),
            Reinvestigate::All => all,
            Reinvestigate::No => all.into_iter().filter(|r| (s.claimable)(r, s.run_id)).collect(),
        }
    };

    if let Some(m) = s.manifest {
        out.retain(|r| m.contains(&r.file_path));
    }

    if !s.only_slugs.is_empty() || !s.skip_slugs.is_empty() {
        out.retain(|r| {
            let slugs: Vec<&str> = r.candidates.iter().map(|c| c.vuln_slug.as_str()).collect();
            if !s.only_slugs.is_empty()
                && !slugs.iter().any(|x| s.only_slugs.iter().any(|o| o == x))
            {
                return false;
            }
            // Dropped only when every slug is skipped.
            !(!s.skip_slugs.is_empty()
                && !slugs.is_empty()
                && slugs.iter().all(|x| s.skip_slugs.iter().any(|k| k == x)))
        });
    }

    // Noise tier, then priority paths, then more candidates first.
    let pri = |r: &FileRecord| {
        s.priority_paths
            .iter()
            .position(|p| r.file_path.starts_with(p.as_str()))
            .unwrap_or(s.priority_paths.len())
    };
    let mut keyed: Vec<(u8, usize, usize, FileRecord)> = out
        .into_iter()
        .map(|r| {
            let slugs: Vec<&str> = r.candidates.iter().map(|c| c.vuln_slug.as_str()).collect();
            let noise = noise_score(&slugs, s.noise_tier);
            (noise, pri(&r), r.candidates.len(), r)
        })
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(b.2.cmp(&a.2)));
    (keyed.into_iter().map(|k| k.3).collect(), missing)
}

/// R1's path-prefix filter and limit, applied after the sort.
pub fn narrow(
    mut records: Vec<FileRecord>,
    filter: Option<&str>,
    limit: Option<usize>,
) -> Vec<FileRecord> {
    if let Some(f) = filter {
        records.retain(|r| r.file_path.starts_with(f));
    }
    if let Some(n) = limit.filter(|n| *n > 0) {
        records.truncate(n);
    }
    records
}
