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

use isonomic_audit_core::paths::jail;

use crate::chain_tech::{depends_on, depends_on_chain};

/// The largest manifest read.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// The most source files, and source bytes, of one crate listed.
pub const MAX_CRATE_FILES: usize = 5000;
pub const MAX_CRATE_BYTES: u64 = 64 * 1024 * 1024;

/// Directories never walked for a crate's sources: build output, vendored
/// and installed packages, version control.
const SKIP_DIRS: &[&str] = &["target", "vendor", "node_modules", ".git"];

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

/// A crate's `.rs` files, root-relative.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrateSources {
    pub files: Vec<String>,
    /// The listing stopped at `MAX_CRATE_FILES` or `MAX_CRATE_BYTES`.
    pub capped: bool,
}

/// The `Cargo.toml` of the root-relative directory `dir`: `None` when
/// there is none, `Some(None)` when it cannot be read or parsed (or is too
/// large), which ends the search for a crate.
fn manifest(root: &Path, dir: &str) -> Option<Option<toml::Table>> {
    let rel = if dir.is_empty() { "Cargo.toml".to_owned() } else { format!("{dir}/Cargo.toml") };
    let Ok(path) = jail(root, &rel) else { return Some(None) };
    let meta = fs::symlink_metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_MANIFEST_BYTES {
        return Some(None);
    }
    Some(fs::read_to_string(&path).ok().and_then(|t| t.parse::<toml::Table>().ok()))
}

fn is_package(m: &toml::Table) -> bool {
    m.get("package").is_some_and(toml::Value::is_table)
}

/// The crate whose files lie directly in `dir` (root-relative, with `/`),
/// if any: the nearest directory at or above it with a package manifest.
/// A manifest on the way that cannot be parsed means no crate, not the
/// parent's.
pub fn crate_of_dir(root: &Path, dir: &str) -> Option<RustCrate> {
    let mut d = Some(dir);
    while let Some(cur) = d {
        match manifest(root, cur) {
            Some(None) => return None,
            Some(Some(m)) if is_package(&m) => {
                let async_runtime = ASYNC_RUNTIMES.iter().any(|r| depends_on(&m, r));
                return Some(RustCrate {
                    dir: cur.to_owned(),
                    rust_chain: depends_on_chain(&m),
                    async_runtime,
                });
            }
            _ => {}
        }
        d = (!cur.is_empty()).then(|| cur.rfind('/').map_or("", |i| &cur[..i]));
    }
    None
}

/// The directory part of a root-relative file path, or `None` for a path
/// that is absolute or climbs out of the root.
pub fn file_dir(file: &str) -> Option<String> {
    let rel = Path::new(file);
    if file.is_empty() || !rel.components().all(|c| matches!(c, Component::Normal(_))) {
        return None;
    }
    Some(rel.parent().map_or(String::new(), |p| p.to_string_lossy().replace('\\', "/")))
}

/// The crate `file` (root-relative, with `/`) belongs to, if any. A path
/// that is absolute or climbs out of the root has none.
pub fn rust_crate(root: &Path, file: &str) -> Option<RustCrate> {
    crate_of_dir(root, &file_dir(file)?)
}

/// Every `.rs` file of a crate, relative to the project root, each
/// directory's files before its subdirectories, in name order, up to
/// `MAX_CRATE_FILES` files and `MAX_CRATE_BYTES` bytes. Symbolic links, `SKIP_DIRS` and nested directories with a
/// manifest of their own (another package, or one that does not parse)
/// are not entered.
pub fn crate_sources(root: &Path, krate: &RustCrate) -> CrateSources {
    sources_capped(root, krate, MAX_CRATE_FILES, MAX_CRATE_BYTES)
}

fn sources_capped(
    root: &Path,
    krate: &RustCrate,
    max_files: usize,
    max_bytes: u64,
) -> CrateSources {
    let mut out = CrateSources::default();
    let mut bytes = 0u64;
    let mut stack = vec![krate.dir.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(abs) = jail(root, &dir) else { continue };
        let Ok(entries) = fs::read_dir(abs) else { continue };
        let mut entries: Vec<(String, fs::FileType, u64)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let meta = e.metadata().ok()?;
                Some((name, e.file_type().ok()?, meta.len()))
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let join = |n: &str| if dir.is_empty() { n.to_owned() } else { format!("{dir}/{n}") };
        let mut subdirs = Vec::new();
        for (name, ft, len) in entries {
            if ft.is_dir() {
                let sub = join(&name);
                let own = manifest(root, &sub).is_some_and(|m| m.is_none_or(|m| is_package(&m)));
                if !SKIP_DIRS.contains(&name.as_str()) && !own {
                    subdirs.push(sub);
                }
            } else if ft.is_file() && name.ends_with(".rs") {
                if out.files.len() >= max_files || bytes + len > max_bytes {
                    out.capped = true;
                    return out;
                }
                bytes += len;
                out.files.push(join(&name));
            }
        }
        stack.extend(subdirs.into_iter().rev());
    }
    out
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
            crate_sources(r, &keys).files,
            ["crates/keys/src/lib.rs", "crates/keys/src/sign/mod.rs"]
        );
    }

    #[test]
    fn sources_stop_at_nested_packages() {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
        write(r, "Cargo.toml", "[package]\nname = \"top\"\n[workspace]\n");
        write(r, "src/lib.rs", "");
        write(r, "src/a/b.rs", "");
        write(r, "member/Cargo.toml", "[package]\nname = \"member\"\n");
        write(r, "member/src/lib.rs", "");
        write(r, "broken/Cargo.toml", "not toml [");
        write(r, "broken/src/lib.rs", "");
        write(r, "plain/Cargo.toml", "[workspace]\n");
        write(r, "plain/x.rs", "");
        write(r, "vendor/dep/src/lib.rs", "");
        write(r, "target/out.rs", "");
        let top = rust_crate(r, "src/lib.rs").unwrap();
        let all = crate_sources(r, &top);
        assert_eq!(all.files, ["plain/x.rs", "src/lib.rs", "src/a/b.rs"]);
        assert!(!all.capped);
        assert_eq!(rust_crate(r, "member/src/lib.rs").unwrap().dir, "member");
        assert_eq!(rust_crate(r, "broken/src/lib.rs"), None, "not the parent's crate");
        assert_eq!(rust_crate(r, "plain/x.rs").unwrap().dir, "");
        let capped = sources_capped(r, &top, 2, u64::MAX);
        assert_eq!((capped.files.len(), capped.capped), (2, true));
        write(r, "src/lib.rs", "0123456789");
        let capped = sources_capped(r, &top, 10, 5);
        assert_eq!((capped.files, capped.capped), (vec!["plain/x.rs".to_owned()], true));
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
        assert_eq!(crate_sources(r, &one).files, ["src/main.rs"]);
        write(r, "Cargo.toml", "not toml [");
        assert_eq!(rust_crate(r, "src/main.rs"), None);
    }
}
