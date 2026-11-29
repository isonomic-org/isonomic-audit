// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The chains `[sol] chains` accepts and how a `foundry.toml` names them
//! (Isonomic addition, spec 5.10, "L2 highlights"). The names are a config
//! interface and live only in `data/l2-chains.json`: each chain is an L2
//! or not, may belong to a family whose notes apply on top of the common
//! L2 notes (`crates/agent/prompts/highlights/c9.json`), and has the
//! aliases and chain IDs a toolchain config uses for it. `l2` stands for
//! an L2 the table does not list: the common notes only.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use serde::Deserialize;

/// The most names `[sol] chains` may list.
pub const MAX_CHAINS: usize = 16;

/// One accepted chain name.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Chain {
    pub name: String,
    pub l2: bool,
    /// The family whose notes apply besides the common ones.
    pub family: Option<String>,
    /// Lower-case words a config key is made of when it names the chain.
    pub aliases: Vec<String>,
    /// Its networks' chain IDs, test networks included.
    pub chain_ids: Vec<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    chains: Vec<Chain>,
}

static CHAINS: LazyLock<Vec<Chain>> = LazyLock::new(|| {
    serde_json::from_str::<Table>(include_str!("../data/l2-chains.json"))
        .expect("chain data")
        .chains
});

/// Every accepted chain, in table order.
pub fn known_chains() -> &'static [Chain] {
    &CHAINS
}

/// The chain of that exact name.
pub fn chain(name: &str) -> Option<&'static Chain> {
    CHAINS.iter().find(|c| c.name == name)
}

/// The chains a config key names: the key is split into lower-case words
/// at every character that is not a letter or digit, and a chain matches
/// when one word is one of its aliases (`<alias>_testnet`, `<alias>-one`),
/// in table order. When an L2 matches, an L1 whose alias also matched
/// (a test network's name) is dropped.
pub fn chains_for_key(key: &str) -> Vec<&'static str> {
    let lower = key.to_ascii_lowercase();
    let words: BTreeSet<&str> =
        lower.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    let hits: Vec<&Chain> =
        CHAINS.iter().filter(|c| c.aliases.iter().any(|a| words.contains(a.as_str()))).collect();
    // `<l2>_mainnet` and `<l2>_testnet` are the L2's own networks.
    let l2 = hits.iter().any(|c| c.l2);
    hits.into_iter().filter(|c| c.l2 || !l2).map(|c| c.name.as_str()).collect()
}

/// The chain one of whose networks has this chain ID.
pub fn chain_for_id(id: u64) -> Option<&'static str> {
    CHAINS.iter().find(|c| c.chain_ids.contains(&id)).map(|c| c.name.as_str())
}

/// The L2 notes these chains select: `None` when none of them is an L2
/// (only an L1, or nothing), else the families, sorted, with no
/// duplicates (empty for the common notes alone). Unknown names are
/// ignored; config parsing refuses them first.
pub fn l2_families<S: AsRef<str>>(names: &[S]) -> Option<Vec<String>> {
    let l2: Vec<&Chain> = names.iter().filter_map(|n| chain(n.as_ref())).filter(|c| c.l2).collect();
    if l2.is_empty() {
        return None;
    }
    let families: BTreeSet<&str> = l2.iter().filter_map(|c| c.family.as_deref()).collect();
    Some(families.into_iter().map(str::to_owned).collect())
}

/// Every family the table names, sorted.
pub fn families() -> Vec<String> {
    let set: BTreeSet<&str> = CHAINS.iter().filter_map(|c| c.family.as_deref()).collect();
    set.into_iter().map(str::to_owned).collect()
}

/// `[sol] chains` as written: at most [`MAX_CHAINS`] names, each in the
/// table. An unknown name is an error, so a typo does not silently drop
/// the notes; `l2` covers an L2 the table does not list.
pub fn check_chains(names: &[String]) -> Result<(), String> {
    if names.len() > MAX_CHAINS {
        return Err(format!("[sol] chains lists {} names; at most {MAX_CHAINS}", names.len()));
    }
    for n in names {
        if chain(n).is_none() {
            let known: Vec<&str> = CHAINS.iter().map(|c| c.name.as_str()).collect();
            return Err(format!(
                "[sol] chains: unknown chain {n:?}; known: {} (`l2` for any other L2)",
                known.join(", ")
            ));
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
        let mut ids = BTreeSet::new();
        let mut aliases = BTreeSet::new();
        for c in known_chains() {
            assert!(names.insert(c.name.as_str()), "{} listed twice", c.name);
            assert!(
                c.l2 || c.family.is_none(),
                "{}: a family on a chain that is not an L2",
                c.name
            );
            for id in &c.chain_ids {
                assert!(ids.insert(*id), "chain ID {id} listed twice");
                assert_eq!(chain_for_id(*id), Some(c.name.as_str()));
            }
            for a in &c.aliases {
                assert!(aliases.insert(a.as_str()), "alias {a} listed twice");
                assert!(a.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()), "{a}");
                assert_eq!(chains_for_key(&format!("{}_testnet", a.to_uppercase())), [&c.name]);
            }
        }
        assert!(known_chains().iter().any(|c| !c.l2), "an L1 to name");
        assert!(chain("l2").is_some_and(|c| c.l2 && c.family.is_none()));
    }

    #[test]
    fn families_follow_the_names() {
        let l1: Vec<&str> =
            known_chains().iter().filter(|c| !c.l2).map(|c| c.name.as_str()).collect();
        assert_eq!(l2_families(&l1), None, "an L1 alone selects nothing");
        assert_eq!(l2_families::<&str>(&[]), None);
        assert_eq!(l2_families(&["l2"]), Some(vec![]));
        let all: Vec<&str> = known_chains().iter().map(|c| c.name.as_str()).collect();
        assert_eq!(l2_families(&all), Some(families()));
        for c in known_chains().iter().filter(|c| c.family.is_some()) {
            let mut with_l1 = l1.clone();
            with_l1.push(&c.name);
            assert_eq!(l2_families(&with_l1), Some(vec![c.family.clone().unwrap()]));
        }
        assert_eq!(chains_for_key("x-y_z"), Vec::<&str>::new());
        let (l1, l2) = (
            known_chains().iter().find(|c| !c.l2 && c.aliases.len() > 1).unwrap(),
            known_chains().iter().find(|c| c.l2 && !c.aliases.is_empty()).unwrap(),
        );
        let key = format!("{}_{}", l2.aliases[0], l1.aliases[1]);
        assert_eq!(chains_for_key(&key), [&l2.name], "an L2's test network is the L2");
        assert_eq!(chains_for_key(&l1.aliases[1]), [&l1.name]);
        assert_eq!(chain_for_id(u64::MAX), None);
    }

    #[test]
    fn names_are_checked() {
        let all: Vec<String> = known_chains().iter().map(|c| c.name.clone()).collect();
        assert!(check_chains(&all).is_ok());
        assert!(check_chains(&[]).is_ok());
        let e = check_chains(&["not-a-chain".to_owned()]).unwrap_err();
        assert!(e.contains("unknown chain \"not-a-chain\"") && e.contains("l2"), "{e}");
        let e = check_chains(&[all[0].to_uppercase()]).unwrap_err();
        assert!(e.contains("unknown chain"), "names are exact: {e}");
        let many = vec![all[0].clone(); MAX_CHAINS + 1];
        assert!(check_chains(&many).unwrap_err().contains("at most"));
    }
}
