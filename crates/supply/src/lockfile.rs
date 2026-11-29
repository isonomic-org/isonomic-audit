// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The packages a lockfile pins: `Cargo.lock` and npm's
//! `package-lock.json` (lockfile versions 1 to 3). Each comes with the
//! line that names it, for the candidate.

use serde_json::Value;

use crate::advisory::Ecosystem;

/// One locked package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locked {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    /// 1-based.
    pub line: u32,
    /// npm records that the package runs a script when it is installed.
    pub install_script: bool,
    /// npm records that only development installs take it.
    pub dev: bool,
}

/// Why a lockfile gave nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockError {
    /// Not valid TOML or JSON, or nested past what the parser takes.
    Parse,
}

/// The packages of a `Cargo.lock` that come from the public registry.
/// Path and git packages are the project's own or pinned by commit, and
/// no advisory names them.
pub fn cargo_lock(text: &str) -> Result<Vec<Locked>, LockError> {
    let table = text.parse::<toml::Table>().map_err(|_| LockError::Parse)?;
    // The line of each `name = ".."` that a `version = ".."` follows.
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let line_of = |name: &str, version: &str| {
        let (n, v) = (format!("name = \"{name}\""), format!("version = \"{version}\""));
        lines.windows(2).position(|w| w[0] == n && w[1] == v).map_or(1, |i| i as u32 + 1)
    };
    let mut out = Vec::new();
    let packages = table.get("package").and_then(toml::Value::as_array);
    for package in packages.into_iter().flatten() {
        let text_of = |key: &str| package.get(key).and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (text_of("name"), text_of("version")) else { continue };
        let registry = text_of("source").is_some_and(|s| {
            s.starts_with("registry+") && s.contains("crates.io-index")
                || s.starts_with("sparse+https://index.crates.io/")
        });
        if registry {
            out.push(Locked {
                ecosystem: Ecosystem::Crates,
                name: name.to_owned(),
                version: version.to_owned(),
                line: line_of(name, version),
                install_script: false,
                dev: false,
            });
        }
    }
    Ok(out)
}

/// What a `package-lock.json` holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NpmLock {
    pub packages: Vec<Locked>,
    /// The lockfile version; 1 records no install scripts.
    pub version: u64,
}

/// Finds, in order, the line that opens each entry: a key whose value is
/// an object. Entries are looked for in the order the document lists
/// them, so a name that appears twice is found at the right place.
struct Lines<'a> {
    lines: Vec<&'a str>,
    at: usize,
}

impl Lines<'_> {
    fn next(&mut self, key: &str) -> u32 {
        let Ok(quoted) = serde_json::to_string(key) else { return 1 };
        let opening = format!("{quoted}: {{");
        match self.lines[self.at..].iter().position(|l| l.trim_start().starts_with(&opening)) {
            Some(i) => {
                self.at += i + 1;
                self.at as u32
            }
            None => 1,
        }
    }
}

/// The packages installed from a registry: entries under `node_modules`,
/// not the project's own workspace packages or links to them.
pub fn package_lock(text: &str) -> Result<NpmLock, LockError> {
    let doc: Value = serde_json::from_str(text).map_err(|_| LockError::Parse)?;
    let version = doc.get("lockfileVersion").and_then(Value::as_u64).unwrap_or(1);
    let mut lines = Lines { lines: text.lines().collect(), at: 0 };
    let mut out = Vec::new();
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        for (key, entry) in packages {
            let Some((_, name)) = key.rsplit_once("node_modules/") else { continue };
            let line = lines.next(key);
            if entry.get("link").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            // An alias installs another package under this name.
            let name = entry.get("name").and_then(Value::as_str).unwrap_or(name);
            if let Some(locked) = npm_entry(name, entry, line) {
                out.push(locked);
            }
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        v1(deps, &mut lines, &mut out);
    }
    Ok(NpmLock { packages: out, version })
}

fn npm_entry(name: &str, entry: &Value, line: u32) -> Option<Locked> {
    let version = entry.get("version").and_then(Value::as_str)?;
    let flag = |key: &str| entry.get(key).and_then(Value::as_bool) == Some(true);
    Some(Locked {
        ecosystem: Ecosystem::Npm,
        name: name.to_owned(),
        version: version.to_owned(),
        line,
        install_script: flag("hasInstallScript"),
        dev: flag("dev"),
    })
}

/// Lockfile version 1: packages nested under `dependencies`, in document
/// order. A version that is a path or URL is not from the registry.
fn v1(deps: &serde_json::Map<String, Value>, lines: &mut Lines<'_>, out: &mut Vec<Locked>) {
    for (name, entry) in deps {
        let line = lines.next(name);
        let from_registry = entry
            .get("version")
            .and_then(Value::as_str)
            .is_some_and(|v| v.chars().next().is_some_and(|c| c.is_ascii_digit()));
        if from_registry && let Some(locked) = npm_entry(name, entry, line) {
            out.push(locked);
        }
        if let Some(nested) = entry.get("dependencies").and_then(Value::as_object) {
            v1(nested, lines, out);
        }
    }
}
