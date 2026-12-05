// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The two detectors that read Cargo's files, not source: overflow checks
//! in the release profile, and dependencies with known vulnerabilities.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use isonomic_audit_core::isolate::read_capped;

use crate::detectors::{Hit, KNOWN_VULNERABILITIES, OVERFLOW_CHECK};

/// Whether a manifest is one Cargo reads profiles from: a workspace root,
/// or a package (whether it belongs to a workspace above it is the
/// caller's to say).
pub fn kind(text: &str) -> (bool, bool) {
    let table = text.parse::<toml::Table>().unwrap_or_default();
    (table.contains_key("workspace"), table.contains_key("package"))
}

/// Whether the package in this manifest builds nothing from its `dir`
/// (`tests`, `benches` or `examples`) in a plain build: it is a package,
/// and neither its library nor a binary is placed there or at the top of
/// the package.
pub fn leaves_out(text: &str, dir: &str) -> bool {
    let Ok(table) = text.parse::<toml::Table>() else { return false };
    // A library or binary placed in `dir`, or at the top of the package,
    // where a directory beside it is one of its modules.
    let placed = |target: &toml::Value| {
        target.get("path").and_then(toml::Value::as_str).is_some_and(|path| {
            let mut parts = Path::new(path).components().filter(|c| c.as_os_str() != ".");
            match (parts.next(), parts.next()) {
                (Some(first), Some(_)) => first.as_os_str() == dir,
                _ => true,
            }
        })
    };
    let mut bins = table.get("bin").and_then(toml::Value::as_array).into_iter().flatten();
    table.contains_key("package") && !table.get("lib").is_some_and(placed) && !bins.any(placed)
}

/// The advisories of a database, by crate name.
pub type Advisories = BTreeMap<String, Vec<Advisory>>;

/// C8's rule: `[profile.release] overflow-checks` must be `true`. The hit
/// is on the release profile when there is one, else on the first line.
pub fn overflow_check(text: &str) -> Option<Hit> {
    let table = text.parse::<toml::Table>().ok()?;
    let on = table
        .get("profile")
        .and_then(|p| p.get("release"))
        .and_then(|r| r.get("overflow-checks"))
        .and_then(toml::Value::as_bool);
    if on == Some(true) {
        return None;
    }
    let line = text
        .lines()
        .position(|l| l.trim().replace(' ', "") == "[profile.release]")
        .map_or(1, |i| i + 1) as u32;
    Some(Hit::new(OVERFLOW_CHECK, line, line))
}

/// One advisory, as the advisory database's files state it.
#[derive(Clone, Debug)]
pub struct Advisory {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    /// Version requirements that are not affected: patched and unaffected.
    safe: Vec<semver::VersionReq>,
}

/// The advisories under a checkout of the advisory database the org's
/// dependency job uses, by crate name. Withdrawn and informational ones
/// are left out. The database is the operator's, not the scanned
/// repository's.
pub fn advisories(database: &Path) -> Advisories {
    let mut texts = Vec::new();
    let Ok(crates) = std::fs::read_dir(database.join("crates")) else { return Advisories::new() };
    for dir in crates.flatten() {
        let Ok(files) = std::fs::read_dir(dir.path()) else { continue };
        for file in files.flatten() {
            if let Some(text) =
                read_capped(&file.path(), 1024 * 1024).ok().and_then(|b| String::from_utf8(b).ok())
            {
                texts.push(text);
            }
        }
    }
    advisories_from(&texts)
}

/// The advisories in these files of the database, each the text of one
/// advisory file, under the same rules as [`advisories`]: for a copy of
/// the database that was read and checked already.
pub fn advisories_from(texts: &[String]) -> Advisories {
    let mut out = Advisories::new();
    for text in texts {
        add_advisory(&mut out, text);
    }
    for list in out.values_mut() {
        list.sort_by(|a, b| a.id.cmp(&b.id));
    }
    out
}

fn add_advisory(out: &mut Advisories, text: &str) {
    // The file opens with a fenced TOML block.
    let Some(front) = text.split("```").nth(1) else { return };
    let front = front.strip_prefix("toml").unwrap_or(front);
    let Ok(table) = front.parse::<toml::Table>() else { return };
    let Some(advisory) = table.get("advisory") else { return };
    let text_of = |key: &str| advisory.get(key).and_then(toml::Value::as_str);
    let (Some(id), Some(package)) = (text_of("id"), text_of("package")) else { return };
    // C8 reports vulnerabilities; a notice that a crate is unmaintained or
    // unsound is not one.
    if advisory.get("withdrawn").is_some() || advisory.get("informational").is_some() {
        return;
    }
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
    out.entry(package.to_owned()).or_default().push(Advisory {
        id: id.to_owned(),
        title: text_of("title").unwrap_or_default().to_owned(),
        url: text_of("url").map(str::to_owned),
        safe,
    });
}

/// A hit for each advisory that covers a locked package from the public
/// registry, on the line that names the package, up to
/// [`crate::source::MAX_HITS`]; and whether there were more.
pub fn known_vulnerabilities(lock: &str, advisories: &Advisories) -> (Vec<Hit>, bool) {
    let Ok(table) = lock.parse::<toml::Table>() else { return (Vec::new(), false) };
    let packages = table.get("package").and_then(toml::Value::as_array);
    // The line of each `name = ".."` entry that a version follows.
    let mut lines: HashMap<(&str, &str), u32> = HashMap::new();
    let mut before = "";
    for (i, line) in lock.lines().map(str::trim).enumerate() {
        lines.entry((before, line)).or_insert(i as u32);
        before = line;
    }
    let mut hits = Vec::new();
    for package in packages.into_iter().flatten() {
        let text_of = |key: &str| package.get(key).and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (text_of("name"), text_of("version")) else { continue };
        let registry = text_of("source").is_some_and(|s| s.contains("crates.io-index"));
        let Ok(parsed) = version.parse::<semver::Version>() else { continue };
        if !registry {
            continue;
        }
        for advisory in advisories.get(name).into_iter().flatten() {
            if advisory.safe.iter().any(|req| req.matches(&parsed)) {
                continue;
            }
            if hits.len() == crate::source::MAX_HITS {
                return (hits, true);
            }
            let entry = (format!("name = \"{name}\""), format!("version = \"{version}\""));
            let line = lines.get(&(entry.0.as_str(), entry.1.as_str())).copied().unwrap_or(1);
            let mut hit = Hit::new(KNOWN_VULNERABILITIES, line, line);
            hit.message = format!(
                "Known vulnerability in {name} version {version}. Advisory: {}. {}. {}",
                advisory.id,
                advisory.title,
                advisory.url.as_deref().unwrap_or("N/A")
            );
            hits.push(hit);
        }
    }
    (hits, false)
}
