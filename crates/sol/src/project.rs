// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Where a Solidity project keeps its sources and how its imports resolve
//! (spec 5.10): read from `foundry.toml` and `remappings.txt`, with no
//! compiler and no network. Isonomic addition: C2 takes this from its own
//! toolchain's config and compiler crates, which are not part of the copy.

use std::fs;
use std::path::{Path, PathBuf};

use solar::interface::config::ImportRemapping;

/// One project: a directory with a `foundry.toml`, or the scan root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Project {
    /// Absolute.
    pub root: PathBuf,
    /// Relative to the root, as written.
    pub src: String,
    pub test: String,
    pub script: String,
    pub libs: Vec<String>,
    /// `[context:]prefix=path` entries, in the order they apply.
    pub remappings: Vec<String>,
}

impl Project {
    /// Reads the project at `root`. A missing or unreadable `foundry.toml`
    /// gives the toolchain's defaults.
    pub fn read(root: &Path) -> Project {
        let table = read_config(root, &root.join("foundry.toml"))
            .and_then(|text| text.parse::<toml::Table>().ok());
        let profile = table
            .as_ref()
            .and_then(|t| t.get("profile"))
            .and_then(|p| p.get("default"))
            .and_then(toml::Value::as_table);
        let text = |key: &str, default: &str| {
            profile
                .and_then(|p| p.get(key))
                .and_then(toml::Value::as_str)
                .filter(|s| safe_relative(s))
                .unwrap_or(default)
                .to_owned()
        };
        let list = |key: &str| -> Option<Vec<String>> {
            let values = profile?.get(key)?.as_array()?;
            Some(values.iter().filter_map(|v| v.as_str()).map(str::to_owned).collect())
        };
        let (src, test, script) =
            (text("src", "src"), text("test", "test"), text("script", "script"));
        let libs: Vec<String> = list("libs")
            .unwrap_or_else(|| vec!["lib".to_owned()])
            .into_iter()
            .filter(|l| safe_relative(l))
            // A library directory that holds the project's own sources is
            // not one: the sources win, so a config cannot hide them.
            .filter(|l| ![&src, &test, &script].iter().any(|own| Path::new(own).starts_with(l)))
            .filter(|l| inside(root, &root.join(l)))
            .collect();

        // Later entries win in C1, so the detected ones go first and the
        // ones the project wrote down go last.
        let mut remappings = Vec::new();
        for lib in &libs {
            detect(root, lib, 2, &mut remappings);
        }
        let mut written = list("remappings").unwrap_or_default();
        written.extend(read_remappings(root, &root.join("remappings.txt")));
        let written: Vec<String> = written.into_iter().filter(|r| safe_remapping(r)).collect();
        remappings.retain(|auto: &String| {
            let prefix = auto.split_once('=').map_or("", |(p, _)| p);
            !written.iter().any(|w| w.split_once('=').is_some_and(|(p, _)| p == prefix))
        });
        remappings.extend(written);

        Project { root: root.to_owned(), src, test, script, libs, remappings }
    }

    pub fn import_remappings(&self) -> Vec<ImportRemapping> {
        self.remappings.iter().filter_map(|r| r.parse().ok()).collect()
    }

    /// Directories an import is looked up in after the root: the library
    /// directories and `node_modules`, when they exist.
    pub fn include_paths(&self) -> Vec<PathBuf> {
        self.libs
            .iter()
            .map(String::as_str)
            .chain(["node_modules"])
            .map(|d| self.root.join(d))
            .filter(|d| d.is_dir() && inside(&self.root, d))
            .collect()
    }

    /// Whether a root-relative file is a dependency, not project source.
    pub fn is_library(&self, rel: &Path) -> bool {
        self.libs.iter().any(|lib| rel.starts_with(lib)) || rel.starts_with("node_modules")
    }
}

/// A path that stays inside the project: relative, with no `..`.
fn safe_relative(path: &str) -> bool {
    let p = Path::new(path);
    !path.is_empty()
        && p.is_relative()
        && p.components().all(|c| matches!(c, std::path::Component::Normal(_)))
}

/// The largest configuration file read.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// A configuration file's text: a regular file that, with its symbolic
/// links followed, is under `root` and no larger than the limit.
pub(crate) fn read_config(root: &Path, path: &Path) -> Option<String> {
    let (root, path) = (root.canonicalize().ok()?, path.canonicalize().ok()?);
    if !path.starts_with(root) {
        return None;
    }
    String::from_utf8(crate::run::read_capped(&path, MAX_CONFIG_BYTES).ok()?).ok()
}

/// Whether `path`, with its symbolic links followed, is still under `root`.
/// A path that does not exist is inside: nothing is read through it.
fn inside(root: &Path, path: &Path) -> bool {
    match (root.canonicalize(), path.canonicalize()) {
        (Ok(root), Ok(path)) => path.starts_with(root),
        _ => true,
    }
}

/// A remapping whose target stays inside the project.
fn safe_remapping(entry: &str) -> bool {
    entry.split_once('=').is_some_and(|(_, target)| safe_relative(target.trim_end_matches('/')))
}

/// The entries of a `remappings.txt`: one per line.
fn read_remappings(root: &Path, path: &Path) -> Vec<String> {
    read_config(root, path)
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains('='))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// The remappings a library directory implies: each library `name` maps
/// `name/` to its `src/` when it has one and to its top otherwise, a
/// library's own `remappings.txt` applies under it, and the libraries a
/// library vendors are read the same way, `depth` levels down.
fn detect(root: &Path, libs: &str, depth: u8, out: &mut Vec<String>) {
    if !inside(root, &root.join(libs)) {
        return;
    }
    let Ok(entries) = fs::read_dir(root.join(libs)) else { return };
    let mut names: Vec<String> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    for name in names {
        let dir = format!("{libs}/{name}");
        if depth > 1 {
            detect(root, &format!("{dir}/lib"), depth - 1, out);
        }
        let target = if root.join(&dir).join("src").is_dir() { "src/" } else { "" };
        push_new(out, format!("{name}/={dir}/{target}"));
        for entry in read_remappings(root, &root.join(&dir).join("remappings.txt")) {
            if let Some((prefix, path)) = entry.split_once('=')
                && safe_relative(path.trim_end_matches('/'))
            {
                let slash = if path.ends_with('/') { "/" } else { "" };
                push_new(out, format!("{prefix}={dir}/{}{slash}", path.trim_end_matches('/')));
            }
        }
    }
}

/// Adds a detected entry unless its prefix is taken; the first one found,
/// which is the one nearest the project, stays.
fn push_new(out: &mut Vec<String>, entry: String) {
    let prefix = entry.split_once('=').map_or("", |(p, _)| p).to_owned();
    if !out.iter().any(|e| e.split_once('=').is_some_and(|(p, _)| p == prefix)) {
        out.push(entry);
    }
}

/// The project a root-relative file belongs to: the nearest directory at or
/// above it, inside `root`, that holds a `foundry.toml`; else `root`.
/// `None` for a dependency: a file under the library directories of any
/// project around it, however that library is laid out inside.
pub fn project_root(root: &Path, rel: &Path) -> Option<PathBuf> {
    let mut nearest = None;
    let mut dir = rel.parent();
    while let Some(d) = dir {
        let at_root = d.as_os_str().is_empty();
        if at_root || root.join(d).join("foundry.toml").is_file() {
            let project = root.join(d);
            if Project::read(&project).is_library(rel.strip_prefix(d).unwrap_or(rel)) {
                return None;
            }
            nearest.get_or_insert(project);
        }
        dir = d.parent();
    }
    Some(nearest.unwrap_or_else(|| root.to_owned()))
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
    fn defaults_without_a_config() {
        let d = tempfile::tempdir().unwrap();
        let p = Project::read(d.path());
        assert_eq!((p.src.as_str(), p.test.as_str(), p.script.as_str()), ("src", "test", "script"));
        assert_eq!(p.libs, ["lib"]);
        assert!(p.remappings.is_empty());
        assert!(p.include_paths().is_empty());
    }

    #[test]
    fn config_paths_and_remappings() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "foundry.toml",
            "[profile.default]\nsrc = \"contracts\"\ntest = \"t\"\nlibs = [\"deps\"]\n\
             remappings = [\"@a/=deps/a/contracts/\"]\n",
        );
        write(d.path(), "remappings.txt", "# comment\n\nb/=deps/b-lib/src/\n");
        write(d.path(), "deps/a/src/A.sol", "");
        write(d.path(), "deps/b/B.sol", "");
        let p = Project::read(d.path());
        assert_eq!(
            (p.src.as_str(), p.test.as_str(), p.script.as_str()),
            ("contracts", "t", "script")
        );
        // Detected first, the written ones last; a written prefix replaces
        // the detected entry for it.
        assert_eq!(p.remappings, ["a/=deps/a/src/", "@a/=deps/a/contracts/", "b/=deps/b-lib/src/"]);
        assert_eq!(p.include_paths(), [d.path().join("deps")]);
        assert!(p.is_library(Path::new("deps/a/src/A.sol")));
        assert!(!p.is_library(Path::new("contracts/A.sol")));
    }

    #[test]
    fn a_library_brings_its_own_remappings_and_libraries() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "lib/outer/remappings.txt", "@inner/=lib/inner/contracts/\n../x/=y/\n");
        write(d.path(), "lib/outer/lib/inner/contracts/I.sol", "");
        write(d.path(), "lib/outer/src/O.sol", "");
        let p = Project::read(d.path());
        assert_eq!(
            p.remappings,
            [
                "inner/=lib/outer/lib/inner/",
                "outer/=lib/outer/src/",
                "@inner/=lib/outer/lib/inner/contracts/",
                "../x/=lib/outer/y/"
            ]
        );
    }

    #[test]
    fn paths_that_leave_the_project_are_dropped() {
        let d = tempfile::tempdir().unwrap();
        write(
            d.path(),
            "foundry.toml",
            "[profile.default]\nsrc = \"../other\"\nlibs = [\"/etc\", \"lib\"]\n\
             remappings = [\"a/=../../secrets/\", \"b/=/etc/\", \"c/=lib/c/\"]\n",
        );
        let p = Project::read(d.path());
        assert_eq!(p.src, "src");
        assert_eq!(p.libs, ["lib"]);
        assert_eq!(p.remappings, ["c/=lib/c/"]);
    }

    #[test]
    fn nearest_config_owns_a_file() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "contracts/foundry.toml", "");
        assert_eq!(
            project_root(d.path(), Path::new("contracts/src/A.sol")),
            Some(d.path().join("contracts"))
        );
        assert_eq!(project_root(d.path(), Path::new("other/A.sol")), Some(d.path().to_owned()));
        assert_eq!(project_root(d.path(), Path::new("A.sol")), Some(d.path().to_owned()));
    }

    #[test]
    fn a_library_with_its_own_config_is_still_a_dependency() {
        let d = tempfile::tempdir().unwrap();
        write(d.path(), "contracts/foundry.toml", "[profile.default]\nlibs = [\"deps\"]\n");
        write(d.path(), "contracts/deps/std/foundry.toml", "");
        for file in [
            "contracts/deps/std/src/Std.sol",
            "contracts/deps/std/lib/inner/src/Inner.sol",
            "lib/top/Top.sol",
            "node_modules/pkg/P.sol",
        ] {
            assert_eq!(project_root(d.path(), Path::new(file)), None, "{file}");
        }
        // `lib` is not a library directory of this project.
        assert_eq!(
            project_root(d.path(), Path::new("contracts/lib/Mine.sol")),
            Some(d.path().join("contracts"))
        );
    }
}
