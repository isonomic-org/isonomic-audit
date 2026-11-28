// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `batch.ts`.

use isonomic_audit_core::types::FileRecord;

/// R1's default is five files per batch; ours starts at one for
/// open-weight models (spec 5.4), tuned at Milestone 5.
pub const DEFAULT_BATCH_SIZE: usize = 1;

/// `path.dirname` for a root-relative, forward-slash path.
fn dirname(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) => "/",
        Some(i) => &p[..i],
        None => ".",
    }
}

/// Groups records by directory (first-seen order), splits groups of at
/// least `max_size` into slices, and packs smaller groups together while
/// they fit. Files in one directory are likely related and share context.
pub fn batch_candidates(records: Vec<FileRecord>, max_size: usize) -> Vec<Vec<FileRecord>> {
    let max_size = max_size.max(1);
    let mut groups: Vec<(String, Vec<FileRecord>)> = Vec::new();
    for r in records {
        let dir = dirname(&r.file_path).to_owned();
        match groups.iter_mut().find(|(d, _)| *d == dir) {
            Some((_, g)) => g.push(r),
            None => groups.push((dir, vec![r])),
        }
    }
    let mut batches = Vec::new();
    let mut current: Vec<FileRecord> = Vec::new();
    for (_, group) in groups {
        if group.len() >= max_size {
            let mut it = group.into_iter().peekable();
            while it.peek().is_some() {
                batches.push(it.by_ref().take(max_size).collect());
            }
        } else if current.len() + group.len() > max_size {
            if !current.is_empty() {
                batches.push(std::mem::take(&mut current));
            }
            current = group;
        } else {
            current.extend(group);
        }
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

#[cfg(test)]
mod tests {
    use super::dirname;

    #[test]
    fn dirname_matches_node() {
        assert_eq!(dirname("a.ts"), ".");
        assert_eq!(dirname("src/api/a.ts"), "src/api");
        assert_eq!(dirname("/a"), "/");
    }
}
