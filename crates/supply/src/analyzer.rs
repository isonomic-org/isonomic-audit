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
use isonomic_audit_core::isolate::read_inside;
use isonomic_audit_core::registry::{MatcherGate, NoiseTier, ProjectAnalyzer};

use crate::advisory::{Database, Ecosystem, Kind};
use crate::database::{crate_db, open_db, shipped};
use crate::libraries::{Pin, foundry_lock, gitmodules, join, package_json};
use crate::lockfile::{Locked, cargo_lock, package_lock};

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
/// The most of one line a snippet shows.
const MAX_LINE_BYTES: usize = 400;

static GATE: MatcherGate = MatcherGate {
    tech: &[],
    sentinel_files: &[
        "Cargo.lock",
        "package-lock.json",
        "npm-shrinkwrap.json",
        ".gitmodules",
        "**/Cargo.lock",
        "**/package-lock.json",
        "**/npm-shrinkwrap.json",
        "**/.gitmodules",
    ],
    sentinel_contains: None,
};

/// Lockfiles of forms this analyzer does not read yet.
const UNREAD_LOCKS: &[&str] = &["yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"];

pub struct SupplyAnalyzer {
    crate_db: Option<PathBuf>,
    open_db: Option<PathBuf>,
    shipped: Database,
    notes: Mutex<Vec<String>>,
}

impl Default for SupplyAnalyzer {
    /// The shipped advisories only.
    fn default() -> SupplyAnalyzer {
        SupplyAnalyzer {
            crate_db: None,
            open_db: None,
            shipped: shipped(),
            notes: Mutex::new(Vec::new()),
        }
    }
}

impl SupplyAnalyzer {
    /// The databases come from [`CRATE_DB_ENV`] and [`OPEN_DB_ENV`].
    pub fn new() -> SupplyAnalyzer {
        let dir = |var: &str| std::env::var_os(var).map(PathBuf::from).filter(|p| p.is_dir());
        SupplyAnalyzer { crate_db: dir(CRATE_DB_ENV), open_db: dir(OPEN_DB_ENV), ..Self::default() }
    }

    pub fn with_crate_db(mut self, database: Option<PathBuf>) -> SupplyAnalyzer {
        self.crate_db = database;
        self
    }

    pub fn with_open_db(mut self, database: Option<PathBuf>) -> SupplyAnalyzer {
        self.open_db = database;
        self
    }

    /// Replaces the shipped advisories.
    pub fn with_shipped(mut self, database: Database) -> SupplyAnalyzer {
        self.shipped = database;
        self
    }

    fn database(&self) -> Database {
        let mut db = self.shipped.clone();
        if let Some(dir) = &self.open_db {
            db.extend(open_db(dir));
        }
        if let Some(dir) = &self.crate_db {
            db.extend(crate_db(dir));
        }
        db
    }
}

/// One hit in one file.
struct Hit {
    line: u32,
    slug: &'static str,
    message: String,
}

fn name_of(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or_default()
}

/// The directory of a root-relative path, as text with `/`.
fn dir_of(path: &Path) -> String {
    let parent = path.parent().map(|p| p.to_string_lossy().replace('\\', "/"));
    parent.unwrap_or_default()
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

fn advisory_hits(db: &Database, locked: &Locked, prefix: &str, out: &mut Vec<Hit>) {
    for advisory in db.matching(locked.ecosystem, &locked.name, &locked.version) {
        let what = match advisory.kind {
            Kind::Vulnerability => "Known vulnerability in",
            Kind::Unmaintained => "Unmaintained upstream:",
        };
        let message = format!(
            "{prefix}{what} {} {} ({}). Advisory: {}. {}. {}",
            locked.name,
            locked.version,
            locked.ecosystem.as_str(),
            advisory.id,
            advisory.title,
            advisory.url.as_deref().unwrap_or("N/A")
        );
        let slug = match advisory.kind {
            Kind::Vulnerability => KNOWN_VULNERABILITY,
            Kind::Unmaintained => UNMAINTAINED,
        };
        out.push(Hit { line: locked.line, slug, message });
    }
}

/// What one analyze call gathers before it becomes candidates and notes.
#[derive(Default)]
struct Run {
    hits: Vec<(PathBuf, String, Vec<Hit>)>,
    unread: Vec<String>,
    other_forms: Vec<String>,
    v1: Vec<String>,
    unversioned: Vec<String>,
    crates_locked: bool,
    npm_locked: bool,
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
        if !run.unread.is_empty() {
            notes.push(listed(&run.unread, "lockfile(s) could not be read or parsed"));
        }
        if !run.other_forms.is_empty() {
            notes.push(listed(
                &run.other_forms,
                "lockfile(s) of a form this analyzer does not read",
            ));
        }
        if !run.v1.is_empty() {
            notes.push(listed(
                &run.v1,
                "package-lock file(s) of lockfile version 1, which records no install scripts",
            ));
        }
        if !run.unversioned.is_empty() {
            notes.push(listed(
                &run.unversioned,
                "contract librar(ies) with no package name and version in their checkout, not \
                 checked against advisories",
            ));
        }
        if run.crates_locked && self.crate_db.is_none() {
            notes.push(format!(
                "Cargo.lock packages were checked against the shipped advisory data only \
                 ({CRATE_DB_ENV} is not set)"
            ));
        }
        if run.npm_locked && self.open_db.is_none() {
            notes.push(format!(
                "npm packages and contract libraries were checked against the shipped advisory \
                 data only ({OPEN_DB_ENV} is not set)"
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

impl SupplyAnalyzer {
    fn gather(&self, root: &Path, files: &[PathBuf], run: &mut Run) {
        let read = |rel: &Path| {
            read_inside(root, &root.join(rel), MAX_LOCK_BYTES)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).replace("\r\n", "\n"))
        };
        let shown = |rel: &Path| rel.display().to_string();
        // Libraries first: a lockfile inside one is the library's own.
        let mut libraries = Vec::new();
        for rel in files.iter().filter(|f| name_of(f) == ".gitmodules") {
            let Some(text) = read(rel) else { continue };
            let base = dir_of(rel);
            let pins = files
                .iter()
                .find(|f| name_of(f) == "foundry.lock" && dir_of(f) == base)
                .and_then(|f| read(f))
                .map(|t| foundry_lock(&t))
                .unwrap_or_default();
            for module in gitmodules(&text) {
                let Some(dir) = join(&base, &module.path) else { continue };
                let pin = join("", &module.path).and_then(|p| pins.get(&p)).cloned();
                libraries.push((rel.clone(), text.clone(), dir, module, pin));
            }
        }
        let inside_library = |rel: &Path| {
            let rel = rel.to_string_lossy().replace('\\', "/");
            libraries.iter().any(|(_, _, dir, _, _)| rel.starts_with(&format!("{dir}/")))
        };
        let wanted = |name: &str| {
            matches!(name, "Cargo.lock" | "package-lock.json" | "npm-shrinkwrap.json")
                || UNREAD_LOCKS.contains(&name)
        };
        let locks: Vec<&PathBuf> =
            files.iter().filter(|f| wanted(name_of(f)) && !inside_library(f)).collect();
        if locks.is_empty() && libraries.is_empty() {
            return;
        }
        let db = self.database();
        for rel in locks {
            let name = name_of(rel);
            if UNREAD_LOCKS.contains(&name) {
                run.other_forms.push(shown(rel));
                continue;
            }
            let Some(text) = read(rel) else {
                run.unread.push(shown(rel));
                continue;
            };
            let mut hits = Vec::new();
            if name == "Cargo.lock" {
                let Ok(locked) = cargo_lock(&text) else {
                    run.unread.push(shown(rel));
                    continue;
                };
                run.crates_locked = true;
                for package in &locked {
                    advisory_hits(&db, package, "", &mut hits);
                }
            } else {
                let Ok(lock) = package_lock(&text) else {
                    run.unread.push(shown(rel));
                    continue;
                };
                run.npm_locked = true;
                if lock.version < 2 {
                    run.v1.push(shown(rel));
                }
                for package in &lock.packages {
                    advisory_hits(&db, package, "", &mut hits);
                    if package.install_script {
                        let dev = if package.dev { " (development dependency)" } else { "" };
                        let message = format!(
                            "{} {} runs a script when it is installed{dev}",
                            package.name, package.version
                        );
                        hits.push(Hit { line: package.line, slug: INSTALL_SCRIPT, message });
                    }
                }
            }
            hits.sort_by_key(|h| h.line);
            run.hits.push((rel.clone(), text, hits));
        }
        let mut by_file: Vec<(PathBuf, String, Vec<Hit>)> = Vec::new();
        for (rel, text, dir, module, pin) in libraries {
            run.npm_locked = true;
            let packages: Vec<(String, String)> = files
                .iter()
                .filter(|f| name_of(f) == "package.json")
                .filter(|f| {
                    let parent = dir_of(f);
                    parent == dir
                        || Path::new(&parent).parent().is_some_and(|p| p == Path::new(&dir))
                })
                .filter_map(|f| read(f).and_then(|t| package_json(&t)))
                .collect();
            if packages.is_empty() {
                run.unversioned.push(dir);
                continue;
            }
            let pinned = match pin {
                Some(Pin { tag: Some(tag), .. }) => Some(format!("tag {tag}")),
                Some(Pin { rev: Some(rev), .. }) => Some(format!("commit {rev}")),
                _ => None,
            };
            let about: Vec<String> = module.url.clone().into_iter().chain(pinned).collect();
            let about =
                if about.is_empty() { String::new() } else { format!(" ({})", about.join(", ")) };
            let prefix = format!("Contract library {dir}{about}: ");
            let mut hits = Vec::new();
            for (name, version) in packages {
                let locked = Locked {
                    ecosystem: Ecosystem::Npm,
                    name,
                    version,
                    line: module.line,
                    install_script: false,
                    dev: false,
                };
                advisory_hits(&db, &locked, &prefix, &mut hits);
            }
            match by_file.iter_mut().find(|(r, _, _)| *r == rel) {
                Some((_, _, list)) => list.extend(hits),
                None => by_file.push((rel, text, hits)),
            }
        }
        for (rel, text, mut hits) in by_file {
            hits.sort_by_key(|h| h.line);
            run.hits.push((rel, text, hits));
        }
    }
}

/// One file's hits as candidates: the line with two either side, each
/// line no longer than a reader would follow.
fn candidates(
    rel: &Path,
    text: &str,
    hits: impl Iterator<Item = Hit>,
    out: &mut Vec<(PathBuf, CandidateMatch)>,
) {
    let lines: Vec<&str> = text.split('\n').collect();
    for hit in hits {
        let at = (hit.line as usize).saturating_sub(1).min(lines.len().saturating_sub(1));
        let shown: Vec<&str> = lines[at.saturating_sub(2)..lines.len().min(at + 3)]
            .iter()
            .map(|line| {
                let mut end = line.len().min(MAX_LINE_BYTES);
                while !line.is_char_boundary(end) {
                    end -= 1;
                }
                &line[..end]
            })
            .collect();
        let candidate = CandidateMatch::new(hit.slug, &[hit.line], shown.join("\n"), &hit.message);
        out.push((rel.to_owned(), candidate));
    }
}
