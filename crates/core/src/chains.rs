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
    /// Config keys as toolchain configs write them, each of which must
    /// name this chain alone (checked by the tests).
    #[serde(default)]
    pub key_examples: Vec<String>,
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

/// The chains a config key names. The key is split into lower-case words
/// at every character that is not a letter or digit, where a lower-case
/// letter or digit meets an upper-case one (`<alias>Testnet`), and before
/// the last capital of an upper-case run (`ABCDef` is `abc`, `def`). A
/// chain matches when its alias's words (`-`-joined in the table) appear in a
/// row (`<alias>_testnet`, `<alias>-one`); in table order. Any word that is
/// an alias counts, whatever else the key says. When an L2 matches, an L1
/// whose alias also matched (a test network's name) is dropped.
pub fn chains_for_key(key: &str) -> Vec<&'static str> {
    let words = words(key);
    let has = |alias: &str| {
        let want: Vec<&str> = alias.split('-').collect();
        words.windows(want.len()).any(|w| w == want.as_slice())
    };
    let hits: Vec<&Chain> = CHAINS.iter().filter(|c| c.aliases.iter().any(|a| has(a))).collect();
    // `<l2>_mainnet` and `<l2>_testnet` are the L2's own networks.
    let l2 = hits.iter().any(|c| c.l2);
    hits.into_iter().filter(|c| c.l2 || !l2).map(|c| c.name.as_str()).collect()
}

/// A key's lower-case words, split as [`chains_for_key`] says.
pub(crate) fn words(key: &str) -> Vec<String> {
    let chars: Vec<char> = key.chars().collect();
    let mut out = vec![String::new()];
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            out.push(String::new());
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let next = chars.get(i + 1).copied();
        let after_lower = prev.is_some_and(|p| p.is_ascii_lowercase() || p.is_ascii_digit());
        // The last capital of an upper-case run starts the next word
        // (`ABCDef` is `abc`, `def`).
        let run_ends = prev.is_some_and(|p| p.is_ascii_uppercase())
            && next.is_some_and(|n| n.is_ascii_lowercase());
        if c.is_ascii_uppercase() && (after_lower || run_ends) {
            out.push(String::new());
        }
        out.last_mut().expect("one word").push(c.to_ascii_lowercase());
    }
    out.retain(|w| !w.is_empty());
    out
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
                let ok = |w: &str| {
                    !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                };
                assert!(a.split('-').all(ok), "{a}");
                let shout = a.replace('-', "_").to_uppercase();
                assert_eq!(chains_for_key(&format!("{shout}_testnet")), [&c.name]);
            }
        }
        assert!(known_chains().iter().any(|c| !c.l2), "an L1 to name");
        assert!(chain("l2").is_some_and(|c| c.l2 && c.family.is_none()));
    }

    #[test]
    fn single_word_aliases_are_not_short() {
        // A short word such as a two-letter abbreviation turns up in keys
        // for other reasons; such a chain's short form needs a second word.
        for c in known_chains() {
            for a in c.aliases.iter().filter(|a| !a.contains('-')) {
                assert!(a.len() >= 3, "{}: single-word alias {a:?} is under three letters", c.name);
            }
        }
    }

    #[test]
    fn key_examples_name_their_chain() {
        let mut n = 0;
        for c in known_chains() {
            for k in &c.key_examples {
                assert_eq!(chains_for_key(k), [&c.name], "{k}");
                n += 1;
            }
        }
        assert!(n >= known_chains().len(), "examples for the chains");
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
        // camelCase splits into words.
        let camel = format!("{}{}", l2.aliases[0], capital(&l1.aliases[1]));
        assert_eq!(chains_for_key(&camel), [&l2.name], "{camel}");
        assert_eq!(words("aB_c-dEf9G"), ["a", "b", "c", "d", "ef9", "g"]);
        assert_eq!(words("ABC"), ["abc"]);
        assert_eq!(words("ABCDef"), ["abc", "def"]);
        assert_eq!(words("XYTestnet"), ["xy", "testnet"]);
        assert_eq!(words("xABCDef1"), ["x", "abc", "def1"]);
        // Every two-word alias is found in camelCase, alone and before a
        // test network's name (`<a><B>`, `<a><B><Testnet>`).
        for c in known_chains() {
            for a in c.aliases.iter().filter(|a| a.contains('-')) {
                let camel: String = a
                    .split('-')
                    .enumerate()
                    .map(|(i, w)| if i == 0 { w.to_owned() } else { capital(w) })
                    .collect();
                assert_eq!(chains_for_key(&camel), [&c.name], "{camel}");
                for l1_word in &l1.aliases[1..] {
                    let net = format!("{camel}{}", capital(l1_word));
                    assert_eq!(chains_for_key(&net), [&c.name], "{net}");
                }
                let upper = format!(
                    "{}{}",
                    a.split('-').next().unwrap().to_uppercase(),
                    a.split('-').skip(1).map(capital).collect::<String>()
                );
                assert_eq!(chains_for_key(&upper), [&c.name], "{upper}");
            }
        }
        // A word inside a longer one does not count.
        assert!(chains_for_key(&format!("{}x", l2.aliases[0])).is_empty());
        // A two-word alias needs both words, in a row.
        let two = known_chains()
            .iter()
            .flat_map(|c| c.aliases.iter().map(move |a| (c, a)))
            .find(|(_, a)| a.contains('-'))
            .expect("a two-word alias");
        let (first, second) = two.1.split_once('-').unwrap();
        assert_eq!(chains_for_key(&format!("{first}_{second}")), [&two.0.name]);
        assert!(chains_for_key(&format!("{second}_{first}")).iter().all(|n| *n != two.0.name));
        assert!(chains_for_key(first).iter().all(|n| *n != two.0.name), "not the first alone");
        assert_eq!(chain_for_id(u64::MAX), None);
    }

    fn capital(w: &str) -> String {
        let mut c = w.chars();
        c.next().map(|f| f.to_ascii_uppercase().to_string() + c.as_str()).unwrap_or_default()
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
