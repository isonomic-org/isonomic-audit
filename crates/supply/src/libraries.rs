// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Contract libraries pinned as git submodules (`.gitmodules`, with the
//! commits a `foundry.lock` beside it records), and the package each
//! one's checkout says it is.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::lockfile::LockError;

/// One submodule of a `.gitmodules` file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submodule {
    pub name: String,
    /// As written: relative to the directory of the `.gitmodules` file.
    pub path: String,
    pub url: Option<String>,
    /// The line of its `path = ..`, 1-based.
    pub line: u32,
}

/// A section being read: its name, its path with the line, its URL.
type Section = (String, Option<(String, u32)>, Option<String>);

/// The submodules of a `.gitmodules` file, in the order it lists them.
/// One without a path is left out: git cannot check it out.
pub fn gitmodules(text: &str) -> Vec<Submodule> {
    let mut out = Vec::new();
    let mut current: Option<Section> = None;
    let mut finish = |current: Option<Section>| {
        if let Some((name, Some((path, line)), url)) = current {
            out.push(Submodule { name, path, url, line });
        }
    };
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(header) = line.strip_prefix('[') {
            finish(current.take());
            let header = header.trim_end_matches(']').trim();
            current = header
                .strip_prefix("submodule")
                .map(|rest| (rest.trim().trim_matches('"').to_owned(), None, None));
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let Some(entry) = current.as_mut() else { continue };
        let value = value.trim().trim_matches('"').to_owned();
        match key.trim().to_ascii_lowercase().as_str() {
            "path" => entry.1 = Some((value, i as u32 + 1)),
            "url" => entry.2 = Some(value),
            _ => {}
        }
    }
    finish(current);
    out
}

/// What a `foundry.lock` records for one library.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pin {
    pub rev: Option<String>,
    /// The tag the library was installed at, if it was one.
    pub tag: Option<String>,
}

/// The pins of a `foundry.lock`, by library path; `Err` for a file that
/// is not a JSON object.
pub fn foundry_lock(text: &str) -> Result<BTreeMap<String, Pin>, LockError> {
    let mut out = BTreeMap::new();
    let Ok(Value::Object(doc)) = serde_json::from_str::<Value>(text) else {
        return Err(LockError::Parse);
    };
    for (path, entry) in doc {
        let text_at = |v: &Value, key: &str| v.get(key).and_then(Value::as_str).map(str::to_owned);
        let tag = entry.get("tag");
        let rev = text_at(&entry, "rev")
            .or_else(|| tag.and_then(|t| text_at(t, "rev")))
            .or_else(|| entry.get("branch").and_then(|b| text_at(b, "rev")));
        out.insert(path, Pin { rev, tag: tag.and_then(|t| text_at(t, "name")) });
    }
    Ok(out)
}

/// The name and version a `package.json` gives, when it gives both;
/// `Err` for a file that is not JSON.
pub fn package_json(text: &str) -> Result<Option<(String, String)>, LockError> {
    let doc: Value = serde_json::from_str(text).map_err(|_| LockError::Parse)?;
    let text_of = |key: &str| doc.get(key).and_then(Value::as_str).map(str::to_owned);
    Ok(text_of("name").zip(text_of("version")))
}

/// `base` joined with a path as `.gitmodules` writes it, with `.` parts
/// dropped; `None` when the path climbs out with `..` or is absolute.
pub fn join(base: &str, path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = base.split('/').filter(|p| !p.is_empty()).collect();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            p => parts.push(p),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}
