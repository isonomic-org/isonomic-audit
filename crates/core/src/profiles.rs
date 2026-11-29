// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! C5's protocol types, for its threat profiles (spec 5.10, "Threat
//! profiles"): the names `[sol] profiles` accepts and the signals that
//! detect each type from the names a project's Solidity declares. The
//! table lives in `data/threat-profiles.json`, in C5's order; the
//! profile text in `crates/agent/prompts/profiles/`, written with the
//! table checked by `xtask/c5/lenses.py`.
//!
//! A signal is a sequence of lower-case words. It matches a declared
//! name (split into words as config keys are, [`crate::chains`]) that
//! holds those words in a row; a function signal matches only function
//! names. A signal with `from` ports a name in C5's detection table; one
//! without it is ours, from the rest of C5's row. A type is detected when
//! at least [`MIN_SIGNALS`] of its signals match and one of them is
//! strong: a name that type rarely shares with others.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use serde::Deserialize;

/// The fewest distinct signals that detect a type.
pub const MIN_SIGNALS: usize = 2;

/// One detection signal.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signal {
    /// Space-separated lower-case words.
    pub words: String,
    /// Matches function names only.
    #[serde(default)]
    pub function: bool,
    /// Rarely found outside this type.
    #[serde(default)]
    pub strong: bool,
    /// The name in C5's detection table this ports; `None` for ours.
    #[serde(default)]
    pub from: Option<String>,
}

/// One protocol type and its profile.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    /// C5's heading for the profile.
    pub title: String,
    pub signals: Vec<Signal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    profiles: Vec<Profile>,
}

static PROFILES: LazyLock<Vec<Profile>> = LazyLock::new(|| {
    serde_json::from_str::<Table>(include_str!("../data/threat-profiles.json"))
        .expect("profile data")
        .profiles
});

/// Every profile, in C5's order.
pub fn known_profiles() -> &'static [Profile] {
    &PROFILES
}

/// The profile of that exact name.
pub fn profile(name: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.name == name)
}

/// The names a project's Solidity declares, split into words: function
/// names, and every declared name (functions included).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Declared {
    functions: BTreeSet<Vec<String>>,
    names: BTreeSet<Vec<String>>,
}

impl Declared {
    /// Adds a function name.
    pub fn function(&mut self, name: &str) {
        let w = crate::chains::words(name);
        self.functions.insert(w.clone());
        self.names.insert(w);
    }

    /// Adds any other declared name.
    pub fn name(&mut self, name: &str) {
        self.names.insert(crate::chains::words(name));
    }

    fn has(&self, s: &Signal) -> bool {
        let want: Vec<&str> = s.words.split(' ').collect();
        let set = if s.function { &self.functions } else { &self.names };
        set.iter().any(|w| {
            w.windows(want.len()).any(|w| w.iter().map(String::as_str).eq(want.iter().copied()))
        })
    }
}

/// How one profile scored: distinct signals matched, and how many of them
/// are strong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Score {
    pub name: &'static str,
    pub matched: usize,
    pub strong: usize,
}

/// Every profile's score, in C5's order.
pub fn scores(d: &Declared) -> Vec<Score> {
    PROFILES
        .iter()
        .map(|p| {
            let hits: Vec<&Signal> = p.signals.iter().filter(|s| d.has(s)).collect();
            Score {
                name: p.name.as_str(),
                matched: hits.len(),
                strong: hits.iter().filter(|s| s.strong).count(),
            }
        })
        .collect()
}

/// The detected types, ranked as C5 ranks a hybrid: most signals first
/// (the primary type), then most strong ones, then C5's order.
pub fn detect(d: &Declared) -> Vec<String> {
    let mut hit: Vec<(usize, Score)> = scores(d)
        .into_iter()
        .enumerate()
        .filter(|(_, s)| s.matched >= MIN_SIGNALS && s.strong >= 1)
        .collect();
    hit.sort_by(|(i, a), (j, b)| {
        b.matched.cmp(&a.matched).then(b.strong.cmp(&a.strong)).then(i.cmp(j))
    });
    hit.into_iter().map(|(_, s)| s.name.to_owned()).collect()
}

/// `[sol] profiles` as written: known names, each once. Their order is
/// the ranking, the first the primary type.
pub fn check_profiles(names: &[String]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for n in names {
        if profile(n).is_none() {
            let known: Vec<&str> = PROFILES.iter().map(|p| p.name.as_str()).collect();
            return Err(format!(
                "[sol] profiles: unknown profile {n:?}; known: {}",
                known.join(", ")
            ));
        }
        if !seen.insert(n) {
            return Err(format!("[sol] profiles: {n:?} is listed twice"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_consistent() {
        let mut names = BTreeSet::new();
        for p in known_profiles() {
            assert!(names.insert(p.name.as_str()), "{}", p.name);
            assert!(p.signals.iter().any(|s| s.strong), "{}: a strong signal", p.name);
            let mut words = BTreeSet::new();
            for s in &p.signals {
                assert!(words.insert(s.words.as_str()), "{}: {}", p.name, s.words);
                let split = crate::chains::words(&s.words);
                assert_eq!(split.join(" "), s.words, "{}: lower-case words", p.name);
            }
        }
        assert_eq!(names.len(), 8, "C5's eight protocol types");
    }

    #[test]
    fn signals_match_words_in_a_row() {
        let mut d = Declared::default();
        d.name("_HEALTH_FACTOR_MIN");
        d.function("flashBorrow");
        let lending = profile("lending").unwrap();
        let by = |w: &str| lending.signals.iter().find(|s| s.words == w).unwrap();
        assert!(d.has(by("health factor")) && d.has(by("borrow")));
        assert!(!d.has(by("repay")));
        let mut v = Declared::default();
        v.name("borrow");
        assert!(!v.has(by("borrow")), "a function signal needs a function");
        v.name("factorHealth");
        assert!(!v.has(by("health factor")), "in order");
    }

    #[test]
    fn ties_go_to_more_strong_signals_then_c5_order() {
        // Two signals each: lending's one strong, the DEX's two.
        let mut d = Declared::default();
        d.function("borrow");
        d.name("interestRate");
        d.function("swap");
        d.function("addLiquidity");
        assert_eq!(detect(&d), ["dex", "lending"]);
        // Equal on both: C5's order.
        let mut e = Declared::default();
        e.function("borrow");
        e.function("repay");
        e.function("swap");
        e.function("addLiquidity");
        assert_eq!(detect(&e), ["lending", "dex"]);
    }

    #[test]
    fn config_names_are_checked() {
        let all: Vec<String> = known_profiles().iter().map(|p| p.name.clone()).collect();
        assert!(check_profiles(&all).is_ok() && check_profiles(&[]).is_ok());
        let e = check_profiles(&["nft".into()]).unwrap_err();
        assert!(e.contains("unknown profile \"nft\"") && e.contains("lending"), "{e}");
        let e = check_profiles(&["dex".into(), "dex".into()]).unwrap_err();
        assert!(e.contains("twice"), "{e}");
    }
}
