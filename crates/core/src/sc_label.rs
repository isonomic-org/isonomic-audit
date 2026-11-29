// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! SC labels (Isonomic addition, spec 5.10): each of C7's Solidity slugs
//! carries the identifier, `SC01` to `SC10`, of the smart contract top-ten
//! entry it falls under, which reports and SARIF show. Identifiers only;
//! no text of that list is used (THIRD_PARTY_NOTICES.md, C7). The data,
//! `data/sc-labels.json`, is written by `xtask/c7/slugs.py`;
//! `docs/slugs.md` justifies each label.

use std::collections::BTreeMap;
use std::sync::LazyLock;

static LABELS: LazyLock<BTreeMap<String, String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../data/sc-labels.json")).expect("SC label data")
});

/// The SC label of a slug, when it has one.
pub fn sc_label(slug: &str) -> Option<&'static str> {
    LABELS.get(slug).map(String::as_str)
}

/// Every labelled slug with its label, by slug.
pub fn sc_labels() -> impl Iterator<Item = (&'static str, &'static str)> {
    LABELS.iter().map(|(s, l)| (s.as_str(), l.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_sc01_to_sc10() {
        assert_eq!(sc_labels().count(), 38);
        for (slug, label) in sc_labels() {
            assert!(slug.starts_with("sol-"), "{slug}");
            let n: u8 = label.strip_prefix("SC").and_then(|n| n.parse().ok()).unwrap_or(0);
            assert!(label.len() == 4 && (1..=10).contains(&n), "{slug}: {label}");
        }
        assert_eq!(sc_label("sol-reentrancy"), Some("SC05"));
        assert_eq!(sc_label("xss"), None);
    }
}
