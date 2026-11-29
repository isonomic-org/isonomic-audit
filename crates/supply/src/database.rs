// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Advisory data from disk, in two forms: a checkout of the crate advisory
//! database the organization's dependency job uses (one Markdown file per
//! advisory, opening with a fenced TOML block), and the open interchange
//! form (one JSON document per advisory, or an array of them), which is
//! also the form of the data shipped in this crate. Nothing is fetched.

use std::path::Path;

use isonomic_audit_core::isolate::read_capped;
use semver::Version;
use serde_json::Value;

use crate::advisory::{Advisory, Affected, Database, Ecosystem, Event, Kind};

/// The largest advisory file read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// How deep a directory of advisories is walked.
const MAX_DEPTH: usize = 8;

/// The advisory data shipped with the release, in the open form.
pub const SHIPPED: &str = include_str!("../advisories.json");

/// The shipped advisories.
pub fn shipped() -> Database {
    let mut db = Database::default();
    if let Ok(value) = serde_json::from_str::<Value>(SHIPPED) {
        add_open(&mut db, &value);
    }
    db
}

fn text(path: &Path) -> Option<String> {
    read_capped(path, MAX_FILE_BYTES).ok().and_then(|b| String::from_utf8(b).ok())
}

/// The advisories under a checkout of the crate advisory database
/// (`crates/<name>/<id>.md`). Withdrawn advisories are left out, and so
/// are informational ones other than a notice that a crate is
/// unmaintained.
pub fn crate_db(database: &Path) -> Database {
    let mut db = Database::default();
    let Ok(crates) = std::fs::read_dir(database.join("crates")) else { return db };
    let mut dirs: Vec<_> = crates.flatten().map(|e| e.path()).collect();
    dirs.sort();
    for dir in dirs {
        let Ok(files) = std::fs::read_dir(&dir) else { continue };
        for file in files.flatten() {
            if let Some(text) = text(&file.path()) {
                add_crate_advisory(&mut db, &text);
            }
        }
    }
    db
}

/// One file of the crate database.
pub fn add_crate_advisory(db: &mut Database, text: &str) {
    let Some(front) = text.split("```").nth(1) else { return };
    let front = front.strip_prefix("toml").unwrap_or(front);
    let Ok(table) = front.parse::<toml::Table>() else { return };
    let Some(advisory) = table.get("advisory") else { return };
    let text_of = |key: &str| advisory.get(key).and_then(toml::Value::as_str);
    let (Some(id), Some(package)) = (text_of("id"), text_of("package")) else { return };
    if advisory.get("withdrawn").is_some() {
        return;
    }
    let kind = match text_of("informational") {
        None => Kind::Vulnerability,
        Some("unmaintained") => Kind::Unmaintained,
        Some(_) => return,
    };
    let reqs = |key: &str| -> Vec<semver::VersionReq> {
        table
            .get("versions")
            .and_then(|v| v.get(key))
            .and_then(toml::Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|r| r.as_str()?.parse().ok())
            .collect()
    };
    let mut safe = reqs("patched");
    safe.extend(reqs("unaffected"));
    let advisory = Advisory {
        id: id.to_owned(),
        title: text_of("title").unwrap_or_default().to_owned(),
        url: text_of("url").map(str::to_owned),
        kind,
        affected: Affected::AllBut(safe),
    };
    db.add(Ecosystem::Crates, package, advisory);
}

/// The advisories in the open form under a directory: every `.json` file,
/// walked to [`MAX_DEPTH`].
pub fn open_db(dir: &Path) -> Database {
    let mut db = Database::default();
    walk(dir, 0, &mut db);
    db
}

fn walk(dir: &Path, depth: usize, db: &mut Database) {
    if depth > MAX_DEPTH {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if meta.is_dir() {
            walk(&path, depth + 1, db);
        } else if path.extension().is_some_and(|e| e == "json")
            && let Some(value) = text(&path).and_then(|t| serde_json::from_str(&t).ok())
        {
            add_open(db, &value);
        }
    }
}

/// One document of the open form, or an array of them.
pub fn add_open(db: &mut Database, value: &Value) {
    if let Some(list) = value.as_array() {
        for item in list {
            add_one_open(db, item);
        }
    } else {
        add_one_open(db, value);
    }
}

/// A version as advisory data writes it; `0` stands for the first.
fn version(text: &str) -> Option<Version> {
    if text == "0" {
        return Some(Version::new(0, 0, 0));
    }
    Version::parse(text.strip_prefix('v').unwrap_or(text)).ok()
}

fn events(range: &Value) -> Option<Vec<Event>> {
    let kind = range.get("type").and_then(Value::as_str)?;
    // Commit ranges need the upstream's history, which is not here.
    if kind != "SEMVER" && kind != "ECOSYSTEM" {
        return None;
    }
    let mut out = Vec::new();
    for event in range.get("events")?.as_array()? {
        let at = |key: &str| event.get(key).and_then(Value::as_str).and_then(version);
        if let Some(v) = at("introduced") {
            out.push(Event::Introduced(v));
        } else if let Some(v) = at("fixed") {
            out.push(Event::Fixed(v));
        } else if let Some(v) = at("last_affected") {
            out.push(Event::LastAffected(v));
        }
    }
    Some(out)
}

fn informational(value: &Value) -> Option<&str> {
    value.get("database_specific")?.get("informational")?.as_str()
}

fn add_one_open(db: &mut Database, doc: &Value) {
    let text_of = |key: &str| doc.get(key).and_then(Value::as_str);
    let Some(id) = text_of("id") else { return };
    if doc.get("withdrawn").is_some_and(|w| !w.is_null()) {
        return;
    }
    let title = text_of("summary").unwrap_or_default();
    let url = doc
        .get("references")
        .and_then(Value::as_array)
        .and_then(|refs| refs.iter().find_map(|r| r.get("url")?.as_str()))
        .map(str::to_owned);
    for affected in doc.get("affected").and_then(Value::as_array).into_iter().flatten() {
        let package = affected.get("package");
        let name = package.and_then(|p| p.get("name")).and_then(Value::as_str);
        let ecosystem = package
            .and_then(|p| p.get("ecosystem"))
            .and_then(Value::as_str)
            .and_then(Ecosystem::from_name);
        let (Some(name), Some(ecosystem)) = (name, ecosystem) else { continue };
        let kind = match informational(affected).or_else(|| informational(doc)) {
            None => Kind::Vulnerability,
            Some("unmaintained") => Kind::Unmaintained,
            Some(_) => continue,
        };
        let ranges: Vec<Vec<Event>> = affected
            .get("ranges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(events)
            .collect();
        let versions: Vec<String> = affected
            .get("versions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let advisory = Advisory {
            id: id.to_owned(),
            title: title.to_owned(),
            url: url.clone(),
            kind,
            affected: Affected::Ranges { ranges, versions },
        };
        db.add(ecosystem, name, advisory);
    }
}
