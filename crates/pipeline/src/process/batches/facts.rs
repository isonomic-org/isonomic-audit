// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a file has for the lenses that require something of it (spec
//! 5.10; the names are in the agent's `lens_facts`). A Rust file's facts
//! come from its crate: whether the crate is tagged `rust-chain`, and C6's
//! capability flags over all of the crate's `.rs` files, worked out once
//! per crate and run. A Solidity file's come from its own text. Files that
//! cannot be read have none, so a lens that requires something skips them.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Mutex;

use isonomic_audit_agent::prompt::lens_facts::{
    EXTERNAL_ERC20_CALL, HAS_ASYNC, RUST_CHAIN_CRATE, calls_external_erc20, rust_capabilities,
};
use isonomic_audit_core::paths::{assert_safe_file_path, jail};
use isonomic_audit_scanner::rust_crate::{
    MAX_CRATE_BYTES, MAX_CRATE_FILES, RustCrate, crate_of_dir, crate_sources, file_dir,
};

use super::lock;

/// The most bytes read from one file.
const MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

pub(super) type Facts = BTreeSet<&'static str>;

/// Per-run cache: the crate of each directory, and each crate's facts by
/// its directory.
#[derive(Default)]
pub(super) struct FactCache {
    dirs: Mutex<HashMap<String, Option<RustCrate>>>,
    crates: Mutex<HashMap<String, Facts>>,
    notes: Mutex<Vec<String>>,
}

pub(super) fn read_capped(root: &Path, rel: &str) -> Option<String> {
    assert_safe_file_path(rel).ok()?;
    let path = jail(root, rel).ok()?;
    if !fs::symlink_metadata(&path).ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    fs::File::open(path).ok()?.take(MAX_FILE_BYTES).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

impl FactCache {
    /// The facts of `file` (root-relative).
    pub(super) fn of(&self, root: &Path, file: &str) -> Facts {
        if file.ends_with(".rs") {
            return self.of_rust(root, file);
        }
        let mut facts = Facts::new();
        if file.ends_with(".sol")
            && read_capped(root, file).is_some_and(|t| calls_external_erc20(&t))
        {
            facts.insert(EXTERNAL_ERC20_CALL);
        }
        facts
    }

    /// Warnings for the run: crates whose sources were not all read.
    pub(super) fn notes(&self) -> Vec<String> {
        lock(&self.notes).clone()
    }

    fn of_rust(&self, root: &Path, file: &str) -> Facts {
        if assert_safe_file_path(file).is_err() {
            return Facts::new();
        }
        let Some(dir) = file_dir(file) else { return Facts::new() };
        let cached = lock(&self.dirs).get(&dir).cloned();
        let krate = match cached {
            Some(k) => k,
            None => {
                let k = crate_of_dir(root, &dir);
                lock(&self.dirs).insert(dir, k.clone());
                k
            }
        };
        let Some(krate) = krate else { return Facts::new() };
        if let Some(f) = lock(&self.crates).get(&krate.dir) {
            return f.clone();
        }
        let mut facts = Facts::new();
        if krate.rust_chain {
            facts.insert(RUST_CHAIN_CRATE);
        }
        if krate.async_runtime {
            facts.insert(HAS_ASYNC);
        }
        // Only a rust-chain crate gets Rust lenses, so only its sources are read.
        let mut note = None;
        if krate.rust_chain {
            let sources = crate_sources(root, &krate);
            if sources.capped {
                let name = if krate.dir.is_empty() { "." } else { krate.dir.as_str() };
                note = Some(format!(
                    "[isonomic-audit] lenses: crate {name} has more than {MAX_CRATE_FILES} \
                     source files or {} MiB of them; its capability flags come from the first {}",
                    MAX_CRATE_BYTES / (1024 * 1024),
                    sources.files.len()
                ));
            }
            for src in sources.files {
                if let Some(text) = read_capped(root, &src) {
                    facts.extend(rust_capabilities(&text));
                }
            }
        }
        // Two workers may get here for one crate; it is noted once.
        if lock(&self.crates).insert(krate.dir.clone(), facts.clone()).is_none()
            && let Some(n) = note
        {
            lock(&self.notes).push(n);
        }
        facts
    }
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
    fn rust_facts_come_from_the_crate() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "keys/Cargo.toml", "[package]\nname = \"keys\"\n[dependencies]\nk256 = \"0\"\n");
        write(r, "keys/src/lib.rs", "pub fn f() {}\n");
        write(r, "keys/src/raw.rs", "pub fn g(p: *const u8) -> u8 { unsafe { *p } }\n");
        write(r, "web/Cargo.toml", "[package]\nname = \"web\"\n[dependencies]\ntokio = \"1\"\n");
        write(r, "web/src/main.rs", "fn main() { unsafe {} }\n");
        let cache = FactCache::default();
        let keys: Vec<&str> = cache.of(r, "keys/src/lib.rs").into_iter().collect();
        assert_eq!(keys, ["has-unsafe", "rust-chain-crate"]);
        let web: Vec<&str> = cache.of(r, "web/src/main.rs").into_iter().collect();
        assert_eq!(web, ["has-async"], "not a rust-chain crate: its sources are not read");
        assert!(cache.of(r, "../keys/src/lib.rs").is_empty());
        assert!(cache.of(r, "loose.rs").is_empty());
        // Cached per crate for the run.
        write(r, "keys/src/net.rs", "async fn h() {}\n");
        assert!(!cache.of(r, "keys/src/net.rs").contains("has-async"));
    }

    #[test]
    fn solidity_facts_come_from_the_file() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(
            r,
            "src/Sale.sol",
            "contract Sale { function buy() external { payToken.transferFrom(msg.sender, address(this), 1); } }\n",
        );
        write(
            r,
            "src/Token.sol",
            "contract Token { function transfer(address to, uint v) public returns (bool) {} }\n",
        );
        let cache = FactCache::default();
        assert_eq!(
            cache.of(r, "src/Sale.sol").into_iter().collect::<Vec<_>>(),
            ["external-erc20-call"]
        );
        assert!(cache.of(r, "src/Token.sol").is_empty());
        assert!(cache.of(r, "src/Missing.sol").is_empty());
    }
}
