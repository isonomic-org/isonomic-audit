// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The two blockchain tech tags (spec 5.10, Isonomic addition): `solidity`
//! for a `foundry.toml` or any `.sol` file, `rust-chain` for a `Cargo.toml`
//! that depends on chain or key-handling crates. Unlike R1's detectors
//! these look below the root, because contracts and workspace members
//! live in subdirectories.

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use crate::walk::{IgnoreSet, walk_files};

/// Exact crate names.
const CHAIN_CRATES: &[&str] =
    &["alloy", "revm", "reth", "k256", "p256", "secp256k1", "ed25519-dalek"];
/// Crate families: the name before the first `-`.
const CHAIN_FAMILIES: &[&str] = &["alloy", "revm", "reth", "op"];

fn is_chain_crate(name: &str) -> bool {
    let name = name.to_lowercase().replace('_', "-");
    CHAIN_CRATES.contains(&name.as_str())
        || name.split_once('-').is_some_and(|(family, _)| CHAIN_FAMILIES.contains(&family))
}

/// Whether any dependency of a manifest passes `pred`: its own dependency
/// tables, its workspace's and the per-target ones, by name or by the
/// `package` a renamed dependency points at.
fn any_dependency(manifest: &toml::Table, pred: &dyn Fn(&str) -> bool) -> bool {
    const TABLES: &[&str] = &["dependencies", "dev-dependencies", "build-dependencies"];
    let direct = |t: &toml::Table| {
        TABLES.iter().filter_map(|k| t.get(*k)?.as_table()).any(|deps| {
            deps.iter().any(|(name, spec)| {
                pred(name) || spec.get("package").and_then(toml::Value::as_str).is_some_and(pred)
            })
        })
    };
    let nested = |key: &str| manifest.get(key).and_then(toml::Value::as_table);
    direct(manifest)
        || nested("workspace").is_some_and(direct)
        || nested("target")
            .is_some_and(|targets| targets.values().filter_map(toml::Value::as_table).any(direct))
}

/// The `rust-chain` test on one manifest.
pub(crate) fn depends_on_chain(manifest: &toml::Table) -> bool {
    any_dependency(manifest, &is_chain_crate)
}

/// Whether a manifest depends on the crate `name` (`-` and `_` alike).
pub(crate) fn depends_on(manifest: &toml::Table, name: &str) -> bool {
    let norm = |n: &str| n.to_lowercase().replace('_', "-");
    let want = norm(name);
    any_dependency(manifest, &|n| norm(n) == want)
}

pub(crate) fn tags(root: &Path) -> Vec<&'static str> {
    static IGNORE: OnceLock<IgnoreSet> = OnceLock::new();
    let ignore = IGNORE.get_or_init(|| {
        IgnoreSet::new(&["**/node_modules/**", "**/.git/**", "**/target/**", "**/dist/**"])
            .expect("static patterns")
    });
    let files = walk_files(root, ignore);
    let named = |f: &str, name: &str| f == name || f.ends_with(&format!("/{name}"));
    let mut tags = Vec::new();
    if files.iter().any(|f| f.ends_with(".sol") || named(f, "foundry.toml")) {
        tags.push("solidity");
    }
    let chain = files.iter().filter(|f| named(f, "Cargo.toml")).any(|f| {
        fs::read_to_string(root.join(f))
            .ok()
            .and_then(|text| text.parse::<toml::Table>().ok())
            .is_some_and(|manifest| depends_on_chain(&manifest))
    });
    if chain {
        tags.push("rust-chain");
    }
    tags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn solidity_by_config_or_by_any_contract() {
        let d = tempfile::tempdir().unwrap();
        assert!(tags(d.path()).is_empty());
        write(d.path(), "node_modules/x/A.sol", "");
        assert!(tags(d.path()).is_empty(), "installed packages do not count");
        write(d.path(), "contracts/foundry.toml", "");
        assert_eq!(tags(d.path()), ["solidity"]);
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "deep/down/Token.sol", "");
        assert_eq!(tags(d.path()), ["solidity"]);
    }

    #[test]
    fn rust_chain_by_dependency() {
        for (manifest, expected) in [
            ("[dependencies]\nserde = \"1\"\n", false),
            ("[dependencies]\nalloy = \"1\"\n", true),
            ("[dependencies]\nalloy-primitives = \"1\"\n", true),
            ("[dependencies]\nalloyed = \"1\"\n", false),
            ("[dev-dependencies]\nk256 = { version = \"0.13\" }\n", true),
            ("[workspace.dependencies]\nop-alloy = \"0.1\"\n", true),
            ("[dependencies]\nopener = \"0.7\"\n", false),
            ("[target.'cfg(unix)'.dependencies]\ned25519_dalek = \"2\"\n", true),
            ("[dependencies]\nkeys = { package = \"secp256k1\", version = \"0.29\" }\n", true),
            ("# revm\n[package]\nname = \"reth-notes\"\n", false),
            ("not toml [", false),
        ] {
            let d = tempfile::tempdir().unwrap();
            write(d.path(), "crates/member/Cargo.toml", manifest);
            assert_eq!(tags(d.path()).contains(&"rust-chain"), expected, "{manifest}");
        }
    }
}
