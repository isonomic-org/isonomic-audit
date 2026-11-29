// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Advisories and the versions they cover.

use std::collections::BTreeMap;

use semver::{Version, VersionReq};

/// The package registries the analyzer knows, by the names advisory data
/// gives them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    /// Cargo's public registry (`crates.io`).
    Crates,
    /// The npm registry (`npm`).
    Npm,
}

impl Ecosystem {
    /// The name advisory data uses.
    pub fn as_str(self) -> &'static str {
        match self {
            Ecosystem::Crates => "crates.io",
            Ecosystem::Npm => "npm",
        }
    }

    pub fn from_name(name: &str) -> Option<Ecosystem> {
        match name {
            "crates.io" => Some(Ecosystem::Crates),
            "npm" => Some(Ecosystem::Npm),
            _ => None,
        }
    }
}

/// What an advisory says about a package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A vulnerability in the covered versions.
    Vulnerability,
    /// The upstream is abandoned: no one fixes what is found in it.
    Unmaintained,
}

/// One event of a range, in the order advisory data lists them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Introduced(Version),
    Fixed(Version),
    LastAffected(Version),
}

impl Event {
    fn version(&self) -> &Version {
        match self {
            Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) => v,
        }
    }
}

/// Which versions of the package an advisory covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Affected {
    /// Every version except those that meet one of these requirements:
    /// the patched and unaffected ones (the crate database's form).
    AllBut(Vec<VersionReq>),
    /// Versions in one of these ranges, or listed by name (the open
    /// interchange form).
    Ranges { ranges: Vec<Vec<Event>>, versions: Vec<String> },
}

impl Affected {
    pub fn covers(&self, version: &str) -> bool {
        match self {
            Affected::AllBut(safe) => {
                let Ok(v) = Version::parse(version) else { return false };
                !safe.iter().any(|req| req.matches(&v))
            }
            Affected::Ranges { ranges, versions } => {
                if versions.iter().any(|listed| listed == version) {
                    return true;
                }
                let Ok(v) = Version::parse(version) else { return false };
                ranges.iter().any(|events| in_range(&v, events))
            }
        }
    }
}

/// Whether `v` is affected under one range: its events are taken in
/// version order, an introduction opens the range, a fix closes it at the
/// fixed version, and a last affected version closes it just after.
fn in_range(v: &Version, events: &[Event]) -> bool {
    let mut sorted: Vec<&Event> = events.iter().collect();
    // At one version an introduction comes before what closes it.
    sorted.sort_by(|a, b| {
        a.version().cmp(b.version()).then_with(|| {
            let rank = |e: &Event| usize::from(!matches!(e, Event::Introduced(_)));
            rank(a).cmp(&rank(b))
        })
    });
    let mut affected = false;
    for event in sorted {
        match event {
            Event::Introduced(at) if v >= at => affected = true,
            Event::Fixed(at) if v >= at => affected = false,
            Event::LastAffected(at) if v > at => affected = false,
            _ => break,
        }
    }
    affected
}

/// One advisory about one package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advisory {
    pub id: String,
    pub title: String,
    pub url: Option<String>,
    pub kind: Kind,
    pub affected: Affected,
}

/// Advisories by registry and package name.
#[derive(Clone, Debug, Default)]
pub struct Database {
    /// Ranges left out because a version in them could not be read.
    pub unread_ranges: usize,
    by_package: BTreeMap<(Ecosystem, String), Vec<Advisory>>,
}

impl Database {
    pub fn add(&mut self, ecosystem: Ecosystem, package: &str, advisory: Advisory) {
        let list = self.by_package.entry((ecosystem, package.to_owned())).or_default();
        // The same advisory from two sources is kept once.
        if !list.contains(&advisory) {
            list.push(advisory);
            list.sort_by(|a, b| a.id.cmp(&b.id));
        }
    }

    pub fn extend(&mut self, other: Database) {
        self.unread_ranges += other.unread_ranges;
        for ((ecosystem, package), list) in other.by_package {
            for advisory in list {
                self.add(ecosystem, &package, advisory);
            }
        }
    }

    /// The advisories that cover this version of the package.
    pub fn matching(&self, ecosystem: Ecosystem, package: &str, version: &str) -> Vec<&Advisory> {
        let key = (ecosystem, package.to_owned());
        let list = self.by_package.get(&key).map(Vec::as_slice).unwrap_or_default();
        let mut out: Vec<&Advisory> = Vec::new();
        // An advisory that states two ranges for one package is one hit.
        for advisory in list.iter().filter(|a| a.affected.covers(version)) {
            if !out.iter().any(|a| a.id == advisory.id && a.kind == advisory.kind) {
                out.push(advisory);
            }
        }
        out
    }

    /// How many advisories it holds for a registry.
    pub fn count(&self, ecosystem: Ecosystem) -> usize {
        self.by_package.iter().filter(|((e, _), _)| *e == ecosystem).map(|(_, l)| l.len()).sum()
    }
}
