// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The packages a lockfile pins: `Cargo.lock` and npm's
//! `package-lock.json` (lockfile versions 1 to 3). Each comes with the
//! line that names it, for the candidate. Lines are found from one index
//! per file, built in a single pass, so the work grows with the file.

use std::collections::{HashMap, VecDeque};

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

/// A string value as `key = "value"` writes it.
fn quoted<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
    rest.strip_prefix('"')?.strip_suffix('"')
}

/// The line of each `[[package]]`'s `name`, by name, version and source.
fn cargo_lines(text: &str) -> HashMap<(String, String, String), u32> {
    let mut index = HashMap::new();
    let mut block: (Option<(String, u32)>, Option<String>, String) = (None, None, String::new());
    let mut finish = |block: &mut (Option<(String, u32)>, Option<String>, String)| {
        if let (Some((name, line)), Some(version)) = (block.0.take(), block.1.take()) {
            index.entry((name, version, std::mem::take(&mut block.2))).or_insert(line);
        }
        block.2.clear();
    };
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.starts_with('[') {
            finish(&mut block);
        } else if let Some(name) = quoted(line, "name") {
            block.0 = Some((name.to_owned(), i as u32 + 1));
        } else if let Some(version) = quoted(line, "version") {
            block.1 = Some(version.to_owned());
        } else if let Some(source) = quoted(line, "source") {
            block.2 = source.to_owned();
        }
    }
    finish(&mut block);
    index
}

/// The packages of a `Cargo.lock` that come from the public registry.
/// Path and git packages are the project's own or pinned by commit, and
/// no advisory names them.
pub fn cargo_lock(text: &str) -> Result<Vec<Locked>, LockError> {
    let table = text.parse::<toml::Table>().map_err(|_| LockError::Parse)?;
    let lines = cargo_lines(text);
    let mut out = Vec::new();
    let packages = table.get("package").and_then(toml::Value::as_array);
    for package in packages.into_iter().flatten() {
        let text_of = |key: &str| package.get(key).and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (text_of("name"), text_of("version")) else { continue };
        let source = text_of("source").unwrap_or_default();
        let registry = source.starts_with("registry+") && source.contains("crates.io-index")
            || source.starts_with("sparse+https://index.crates.io/");
        if registry {
            let key = (name.to_owned(), version.to_owned(), source.to_owned());
            out.push(Locked {
                ecosystem: Ecosystem::Crates,
                name: name.to_owned(),
                version: version.to_owned(),
                line: lines.get(&key).copied().unwrap_or(1),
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

/// The lines where each key opens an object (`"key": {`, with or without
/// spaces), in document order, read in one pass over the text with its
/// strings lexed, so a key inside a string is not taken for one.
pub struct KeyLines {
    lines: HashMap<String, VecDeque<u32>>,
}

impl KeyLines {
    pub fn new(text: &str) -> KeyLines {
        let mut lines: HashMap<String, VecDeque<u32>> = HashMap::new();
        let bytes = text.as_bytes();
        let (mut i, mut line) = (0, 1u32);
        while i < bytes.len() {
            match bytes[i] {
                b'\n' => line += 1,
                b'"' => {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        i += if bytes[i] == b'\\' { 2 } else { 1 };
                    }
                    let end = (i + 1).min(bytes.len());
                    let at = line;
                    // What follows: spaces, a colon, spaces, a brace.
                    let mut j = end;
                    let skip = |j: &mut usize, line: &mut u32| {
                        while *j < bytes.len() && bytes[*j].is_ascii_whitespace() {
                            *line += u32::from(bytes[*j] == b'\n');
                            *j += 1;
                        }
                    };
                    let mut after = line;
                    skip(&mut j, &mut after);
                    if j < bytes.len() && bytes[j] == b':' {
                        j += 1;
                        skip(&mut j, &mut after);
                        if j < bytes.len()
                            && bytes[j] == b'{'
                            && let Some(key) = text
                                .get(start..end)
                                .and_then(|raw| serde_json::from_str::<String>(raw).ok())
                        {
                            lines.entry(key).or_default().push_back(at);
                        }
                    }
                    i = end;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        KeyLines { lines }
    }

    /// The line of the next object `key` opens, in document order; 1 when
    /// there is none left.
    pub fn next(&mut self, key: &str) -> u32 {
        self.lines.get_mut(key).and_then(VecDeque::pop_front).unwrap_or(1)
    }
}

/// The packages installed from a registry: entries under `node_modules`,
/// not the project's own workspace packages, links, or packages resolved
/// from git, a path or any address other than an https one.
pub fn package_lock(text: &str) -> Result<NpmLock, LockError> {
    let doc: Value = serde_json::from_str(text).map_err(|_| LockError::Parse)?;
    let version = doc.get("lockfileVersion").and_then(Value::as_u64).unwrap_or(1);
    let mut lines = KeyLines::new(text);
    let mut out = Vec::new();
    if let Some(packages) = doc.get("packages").and_then(Value::as_object) {
        for (key, entry) in packages {
            let Some((_, name)) = key.rsplit_once("node_modules/") else { continue };
            let line = lines.next(key);
            if entry.get("link").and_then(Value::as_bool) == Some(true) || !from_registry(entry) {
                continue;
            }
            // An alias installs another package under this name.
            let name = entry.get("name").and_then(Value::as_str).unwrap_or(name);
            let Some(version) = entry.get("version").and_then(Value::as_str) else { continue };
            out.push(npm_entry(name, version, entry, line));
        }
    } else if let Some(deps) = doc.get("dependencies").and_then(Value::as_object) {
        v1(deps, &mut lines, &mut out);
    }
    Ok(NpmLock { packages: out, version })
}

/// A registry entry has no `resolved`, or an https one.
fn from_registry(entry: &Value) -> bool {
    match entry.get("resolved") {
        None | Some(Value::Null) => true,
        Some(resolved) => resolved.as_str().is_some_and(|r| r.starts_with("https://")),
    }
}

fn npm_entry(name: &str, version: &str, entry: &Value, line: u32) -> Locked {
    let flag = |key: &str| entry.get(key).and_then(Value::as_bool) == Some(true);
    Locked {
        ecosystem: Ecosystem::Npm,
        name: name.to_owned(),
        version: version.to_owned(),
        line,
        install_script: flag("hasInstallScript"),
        dev: flag("dev"),
    }
}

/// A version-1 `version`: a registry version, or an alias to one
/// (`npm:real-name@1.0.0`), as the real name and version. Paths, URLs
/// and git references give `None`.
pub fn v1_version<'a>(name: &'a str, version: &'a str) -> Option<(&'a str, &'a str)> {
    let starts_digit = |v: &str| v.chars().next().is_some_and(|c| c.is_ascii_digit());
    if let Some(alias) = version.strip_prefix("npm:") {
        let (real, version) = alias.rsplit_once('@')?;
        return (!real.is_empty() && starts_digit(version)).then_some((real, version));
    }
    starts_digit(version).then_some((name, version))
}

/// Lockfile version 1: packages nested under `dependencies`, in document
/// order.
fn v1(deps: &serde_json::Map<String, Value>, lines: &mut KeyLines, out: &mut Vec<Locked>) {
    for (name, entry) in deps {
        let line = lines.next(name);
        let version = entry.get("version").and_then(Value::as_str).unwrap_or_default();
        if let Some((real, version)) = v1_version(name, version)
            && from_registry(entry)
        {
            out.push(npm_entry(real, version, entry, line));
        }
        if let Some(nested) = entry.get("dependencies").and_then(Value::as_object) {
            v1(nested, lines, out);
        }
    }
}
