// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The crate a Rust file belongs to, for lens scoping (spec 5.10, Isonomic
//! addition): Rust lenses run only on files of crates tagged `rust-chain`,
//! and C6's review clusters are gated on what the crate's code contains.
//!
//! A file's crate is the nearest directory at or above it, up to the
//! project root, whose `Cargo.toml` has a `[package]` table. A workspace
//! manifest without one is not a crate; a file outside every package has
//! none.

use std::fs;
use std::path::{Component, Path};
use std::sync::OnceLock;

use crate::chain_tech::{depends_on, depends_on_chain};
use crate::walk::{IgnoreSet, walk_files};

/// The largest manifest read.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Dependencies that mean a crate runs async code even where its own
/// source shows none yet (C6's note: library crates often re-export).
const ASYNC_RUNTIMES: &[&str] = &["tokio", "async-std", "futures", "smol"];

/// One crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustCrate {
    /// Its directory relative to the project root, with `/`; empty for the
    /// root itself.
    pub dir: String,
    /// It depends on chain or key-handling crates (the `rust-chain` test).
    pub rust_chain: bool,
    /// It depends on an async runtime.
    pub async_runtime: bool,
}

fn manifest(path: &Path) -> Option<toml::Table> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()?.parse::<toml::Table>().ok()
}

/// The crate `file` (root-relative, with `/`) belongs to, if any. A path
/// that is absolute or climbs out of the root has none.
pub fn rust_crate(root: &Path, file: &str) -> Option<RustCrate> {
    let rel = Path::new(file);
    if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    let mut dir = rel.parent();
    while let Some(d) = dir {
        if let Some(m) = manifest(&root.join(d).join("Cargo.toml"))
            && m.get("package").is_some_and(toml::Value::is_table)
        {
            let dir = d.to_string_lossy().replace('\\', "/");
            let async_runtime = ASYNC_RUNTIMES.iter().any(|r| depends_on(&m, r));
            return Some(RustCrate { dir, rust_chain: depends_on_chain(&m), async_runtime });
        }
        dir = d.parent();
    }
    None
}

/// Every `.rs` file of a crate, relative to the project root, skipping
/// build output and installed packages.
pub fn crate_sources(root: &Path, krate: &RustCrate) -> Vec<String> {
    static IGNORE: OnceLock<IgnoreSet> = OnceLock::new();
    let ignore = IGNORE.get_or_init(|| {
        IgnoreSet::new(&["**/node_modules/**", "**/.git/**", "**/target/**"])
            .expect("static patterns")
    });
    let base = if krate.dir.is_empty() { root.to_owned() } else { root.join(&krate.dir) };
    walk_files(&base, ignore)
        .into_iter()
        .filter(|f| f.ends_with(".rs"))
        .map(|f| if krate.dir.is_empty() { f } else { format!("{}/{f}", krate.dir) })
        .collect()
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
    fn nearest_package_manifest() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        write(
            r,
            "crates/keys/Cargo.toml",
            "[package]\nname = \"keys\"\n[dependencies]\nk256 = \"0.13\"\n",
        );
        write(r, "crates/keys/src/lib.rs", "");
        write(r, "crates/keys/src/sign/mod.rs", "");
        write(
            r,
            "crates/web/Cargo.toml",
            "[package]\nname = \"web\"\n[dependencies]\ntokio = \"1\"\n",
        );
        write(r, "crates/web/src/main.rs", "");
        write(r, "tools/loose.rs", "");
        let keys = rust_crate(r, "crates/keys/src/sign/mod.rs").unwrap();
        assert_eq!(
            keys,
            RustCrate { dir: "crates/keys".into(), rust_chain: true, async_runtime: false }
        );
        let web = rust_crate(r, "crates/web/src/main.rs").unwrap();
        assert_eq!(
            web,
            RustCrate { dir: "crates/web".into(), rust_chain: false, async_runtime: true }
        );
        assert_eq!(rust_crate(r, "tools/loose.rs"), None, "a workspace manifest is not a crate");
        assert_eq!(rust_crate(r, "../crates/keys/src/lib.rs"), None);
        assert_eq!(rust_crate(r, "/etc/passwd"), None);
        assert_eq!(
            crate_sources(r, &keys),
            ["crates/keys/src/lib.rs", "crates/keys/src/sign/mod.rs"]
        );
    }

    #[test]
    fn single_crate_at_the_root() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "Cargo.toml", "[package]\nname = \"one\"\n[dependencies]\nalloy = \"1\"\n");
        write(r, "src/main.rs", "");
        write(r, "target/debug/build/out.rs", "");
        let one = rust_crate(r, "src/main.rs").unwrap();
        assert_eq!(one.dir, "");
        assert!(one.rust_chain);
        assert_eq!(crate_sources(r, &one), ["src/main.rs"]);
        write(r, "Cargo.toml", "not toml [");
        assert_eq!(rust_crate(r, "src/main.rs"), None);
    }
}
