// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The supply-chain project analyzer (spec 5.10): every lockfile and
//! pinned contract library of a project, checked against advisory data on
//! disk. Never fails a scan: a file that cannot be read or parsed is left
//! out and named in the notes.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::registry::{MatcherGate, NoiseTier, ProjectAnalyzer};

use crate::advisory::Database;
use crate::collect::{Run, candidates};
use crate::database::{crate_db, open_db, shipped};
use crate::snapshot::Snapshot;

/// The prefix of every slug the analyzer produces.
pub const PREFIX: &str = "supply-";
pub const KNOWN_VULNERABILITY: &str = "supply-known-vulnerability";
pub const UNMAINTAINED: &str = "supply-unmaintained";
pub const INSTALL_SCRIPT: &str = "supply-install-script";

/// Names a checkout of the crate advisory database: the operator's, never
/// the scanned repository's. The same variable the Rust analyzer reads.
pub const CRATE_DB_ENV: &str = "ISONOMIC_AUDIT_ADVISORY_DB";
/// Names a directory of advisories in the open form, read on top of the
/// shipped ones. The operator's, never the scanned repository's.
pub const OPEN_DB_ENV: &str = "ISONOMIC_AUDIT_SUPPLY_DB";

/// The largest lockfile read.
pub const MAX_LOCK_BYTES: u64 = 32 * 1024 * 1024;
/// The most hits reported for one file.
pub const MAX_HITS: usize = 200;
/// The most candidates handed to the scan for one project.
pub const MAX_CANDIDATES: usize = 20_000;
/// The most submodules read from one `.gitmodules` file.
pub const MAX_SUBMODULES: usize = 1_000;

static GATE: MatcherGate = MatcherGate {
    tech: &[],
    sentinel_files: &[
        "Cargo.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        ".gitmodules",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "bun.lockb",
        "**/Cargo.lock",
        "**/package-lock.json",
        "**/npm-shrinkwrap.json",
        "**/.gitmodules",
        "**/yarn.lock",
        "**/pnpm-lock.yaml",
        "**/bun.lock",
        "**/bun.lockb",
    ],
    sentinel_contains: None,
};

/// Lockfiles of forms this analyzer does not read yet.
pub(crate) const UNREAD_LOCKS: &[&str] = &["yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];

/// Where an advisory database is to come from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Source {
    #[default]
    Unset,
    /// The variable names something that is not a directory.
    Missing,
    Dir(PathBuf),
}

impl Source {
    fn from_env(var: &str) -> Source {
        match std::env::var_os(var).map(PathBuf::from) {
            None => Source::Unset,
            Some(p) if p.is_dir() => Source::Dir(p),
            Some(_) => Source::Missing,
        }
    }

    fn dir(&self) -> Option<&Path> {
        match self {
            Source::Dir(p) => Some(p),
            _ => None,
        }
    }

    /// Why only the shipped data was used, for the notes; `None` when the
    /// database was read.
    fn why_not(&self, var: &str) -> Option<String> {
        match self {
            Source::Unset => Some(format!("{var} is not set")),
            Source::Missing => Some(format!("{var} is set, but not to a directory")),
            Source::Dir(_) => None,
        }
    }
}

pub struct SupplyAnalyzer {
    crate_db: Source,
    open_db: Source,
    shipped: Database,
    /// The release's advisory snapshot, read in place of the operator's
    /// directories, and the line that names it in the notes.
    snapshot: Option<(Database, String)>,
    notes: Mutex<Vec<String>>,
}

impl Default for SupplyAnalyzer {
    /// The shipped advisories only.
    fn default() -> SupplyAnalyzer {
        SupplyAnalyzer {
            crate_db: Source::Unset,
            open_db: Source::Unset,
            shipped: shipped(),
            snapshot: None,
            notes: Mutex::new(Vec::new()),
        }
    }
}

impl SupplyAnalyzer {
    /// The databases come from [`CRATE_DB_ENV`] and [`OPEN_DB_ENV`].
    pub fn new() -> SupplyAnalyzer {
        SupplyAnalyzer {
            crate_db: Source::from_env(CRATE_DB_ENV),
            open_db: Source::from_env(OPEN_DB_ENV),
            ..Self::default()
        }
    }

    pub fn with_crate_db(mut self, database: Option<PathBuf>) -> SupplyAnalyzer {
        self.crate_db = database.map_or(Source::Unset, Source::Dir);
        self
    }

    pub fn with_open_db(mut self, database: Option<PathBuf>) -> SupplyAnalyzer {
        self.open_db = database.map_or(Source::Unset, Source::Dir);
        self
    }

    /// Replaces the shipped advisories.
    pub fn with_shipped(mut self, database: Database) -> SupplyAnalyzer {
        self.shipped = database;
        self
    }

    /// Reads this checked snapshot, and not the directories
    /// [`CRATE_DB_ENV`] and [`OPEN_DB_ENV`] name.
    pub fn with_snapshot(mut self, snapshot: &Snapshot) -> SupplyAnalyzer {
        self.snapshot = Some((snapshot.database.clone(), snapshot.describe()));
        self
    }

    pub(crate) fn database(&self) -> Database {
        let mut db = self.shipped.clone();
        if let Some((snapshot, _)) = &self.snapshot {
            db.extend(snapshot.clone());
            return db;
        }
        if let Some(dir) = self.open_db.dir() {
            db.extend(open_db(dir));
        }
        if let Some(dir) = self.crate_db.dir() {
            db.extend(crate_db(dir));
        }
        db
    }
}

/// `"3 <what>: a, b, c"`, with at most five names.
fn listed(files: &[String], what: &str) -> String {
    let names = files.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    let more = match files.len() {
        n if n > 5 => format!(", and {} more", n - 5),
        _ => String::new(),
    };
    format!("{} {what}: {names}{more}", files.len())
}

impl ProjectAnalyzer for SupplyAnalyzer {
    fn id(&self) -> &'static str {
        "supply"
    }

    fn requires(&self) -> &MatcherGate {
        &GATE
    }

    fn analyze(&self, root: &Path, files: &[PathBuf]) -> Vec<(PathBuf, CandidateMatch)> {
        let root = root.canonicalize().unwrap_or_else(|_| root.to_owned());
        let mut run = Run::default();
        let outcome = catch_unwind(AssertUnwindSafe(|| self.gather(&root, files, &mut run)));
        let mut notes = Vec::new();
        if outcome.is_err() {
            notes.push("the supply-chain analysis stopped early on an internal error".to_owned());
        }
        let mut out = Vec::new();
        let mut capped = Vec::new();
        for (rel, text, hits) in run.hits {
            if hits.len() > MAX_HITS || out.len() + hits.len() > MAX_CANDIDATES {
                capped.push(rel.display().to_string());
            }
            let room = MAX_CANDIDATES.saturating_sub(out.len()).min(MAX_HITS);
            candidates(&rel, &text, hits.into_iter().take(room), &mut out);
        }
        let lists: [(&[String], &str); 6] = [
            (&run.unread, "lockfile(s) could not be read or parsed"),
            (&run.unread_other, "submodule or library file(s) could not be read or parsed"),
            (&run.other_forms, "lockfile(s) of a form this analyzer does not read"),
            (
                &run.v1,
                "package-lock file(s) of lockfile version 1, which records no install scripts",
            ),
            (
                &run.many_modules,
                "submodule file(s) list more submodules than are checked; the first 1000 were",
            ),
            (
                &run.unversioned,
                "contract librar(ies) with no package name and version in their checkout, not \
                 checked against advisories",
            ),
        ];
        for (list, what) in lists {
            if !list.is_empty() {
                notes.push(listed(list, what));
            }
        }
        if run.unread_ranges > 0 {
            notes.push(format!(
                "{} advisory range(s) had a version that could not be read and were left out",
                run.unread_ranges
            ));
        }
        let snapshot = self.snapshot.as_ref().map(|(_, line)| line);
        if let Some(line) = snapshot
            && (run.crates_locked || run.npm_locked)
        {
            notes.push(format!("packages were checked against the {line}"));
        }
        if run.crates_locked
            && snapshot.is_none()
            && let Some(why) = self.crate_db.why_not(CRATE_DB_ENV)
        {
            notes.push(format!(
                "Cargo.lock packages were checked against the shipped advisory data only ({why})"
            ));
        }
        if run.npm_locked
            && snapshot.is_none()
            && let Some(why) = self.open_db.why_not(OPEN_DB_ENV)
        {
            notes.push(format!(
                "npm packages and contract libraries were checked against the shipped advisory \
                 data only ({why})"
            ));
        }
        if !capped.is_empty() {
            notes.push(listed(&capped, "file(s) had more hits than are reported"));
        }
        *self.notes.lock().unwrap_or_else(|e| e.into_inner()) = notes;
        out
    }

    fn noise_tier(&self, slug: &str) -> Option<NoiseTier> {
        match slug {
            KNOWN_VULNERABILITY => Some(NoiseTier::Precise),
            UNMAINTAINED => Some(NoiseTier::Normal),
            INSTALL_SCRIPT => Some(NoiseTier::Noisy),
            _ => None,
        }
    }

    fn notes(&self) -> Vec<String> {
        self.notes.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
