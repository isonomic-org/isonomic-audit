// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What one analyze call reads and finds: the libraries first, then each
//! lockfile outside them. Each file's text is held once, whatever the
//! number of hits or submodules in it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::isolate::read_inside;

use crate::advisory::{Database, Ecosystem, Kind};
use crate::analyzer::{
    INSTALL_SCRIPT, KNOWN_VULNERABILITY, MAX_LOCK_BYTES, MAX_SUBMODULES, SupplyAnalyzer,
    UNMAINTAINED, UNREAD_LOCKS,
};
use crate::libraries::{Pin, Submodule, foundry_lock, gitmodules, join, package_json};
use crate::lockfile::{Locked, cargo_lock, package_lock};

/// The most of one line a snippet shows.
const MAX_LINE_BYTES: usize = 400;

/// One hit in one file.
pub(crate) struct Hit {
    line: u32,
    slug: &'static str,
    message: String,
}

/// What one analyze call gathers before it becomes candidates and notes.
#[derive(Default)]
pub(crate) struct Run {
    pub hits: Vec<(PathBuf, String, Vec<Hit>)>,
    pub unread: Vec<String>,
    pub unread_other: Vec<String>,
    pub other_forms: Vec<String>,
    pub v1: Vec<String>,
    pub many_modules: Vec<String>,
    pub unversioned: Vec<String>,
    pub unread_ranges: usize,
    pub crates_locked: bool,
    pub npm_locked: bool,
}

fn name_of(path: &Path) -> &str {
    path.file_name().and_then(|n| n.to_str()).unwrap_or_default()
}

/// The directory of a root-relative path, as text with `/`.
fn dir_of(path: &Path) -> String {
    let parent = path.parent().map(|p| p.to_string_lossy().replace('\\', "/"));
    parent.unwrap_or_default()
}

fn shown(rel: &Path) -> String {
    rel.display().to_string()
}

fn advisory_hits(db: &Database, locked: &Locked, prefix: &str, out: &mut Vec<Hit>) {
    for advisory in db.matching(locked.ecosystem, &locked.name, &locked.version) {
        let (what, slug) = match advisory.kind {
            Kind::Vulnerability => ("Known vulnerability in", KNOWN_VULNERABILITY),
            Kind::Unmaintained => ("Unmaintained upstream:", UNMAINTAINED),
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
        out.push(Hit { line: locked.line, slug, message });
    }
}

/// A library: the `.gitmodules` it is in (by index), its directory, its
/// entry and its pin.
struct Library {
    file: usize,
    dir: String,
    module: Submodule,
    pin: Option<Pin>,
}

impl SupplyAnalyzer {
    pub(crate) fn gather(&self, root: &Path, files: &[PathBuf], run: &mut Run) {
        let read = |rel: &Path| {
            read_inside(root, &root.join(rel), MAX_LOCK_BYTES)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).replace("\r\n", "\n"))
        };
        // Libraries first: a lockfile inside one is the library's own.
        let mut module_files: Vec<(PathBuf, String)> = Vec::new();
        let mut libraries: Vec<Library> = Vec::new();
        for rel in files.iter().filter(|f| name_of(f) == ".gitmodules") {
            let Some(text) = read(rel) else {
                run.unread_other.push(shown(rel));
                continue;
            };
            let base = dir_of(rel);
            let mut pins = Default::default();
            if let Some(lock) =
                files.iter().find(|f| name_of(f) == "foundry.lock" && dir_of(f) == base)
            {
                match read(lock).map(|t| foundry_lock(&t)) {
                    Some(Ok(found)) => pins = found,
                    _ => run.unread_other.push(shown(lock)),
                }
            }
            let modules = gitmodules(&text);
            if modules.len() > MAX_SUBMODULES {
                run.many_modules.push(shown(rel));
            }
            for module in modules.into_iter().take(MAX_SUBMODULES) {
                let Some(dir) = join(&base, &module.path) else { continue };
                let pin = join("", &module.path).and_then(|p| pins.get(&p)).cloned();
                libraries.push(Library { file: module_files.len(), dir, module, pin });
            }
            module_files.push((rel.clone(), text));
        }
        let inside_library = |rel: &Path| {
            let rel = rel.to_string_lossy().replace('\\', "/");
            libraries.iter().any(|l| {
                rel.len() > l.dir.len()
                    && rel.starts_with(&l.dir)
                    && rel.as_bytes()[l.dir.len()] == b'/'
            })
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
        run.unread_ranges = db.unread_ranges;
        for rel in locks {
            self.lockfile(&db, rel, read(rel), run);
        }
        // Each package.json by its directory and by the one above that.
        let mut manifests: HashMap<String, Vec<&PathBuf>> = HashMap::new();
        let mut below: HashMap<String, Vec<&PathBuf>> = HashMap::new();
        for f in files.iter().filter(|f| name_of(f) == "package.json") {
            let dir = dir_of(f);
            if let Some(up) = Path::new(&dir).parent() {
                below.entry(up.to_string_lossy().replace('\\', "/")).or_default().push(f);
            }
            manifests.entry(dir).or_default().push(f);
        }
        let mut by_file: Vec<Vec<Hit>> = module_files.iter().map(|_| Vec::new()).collect();
        for library in libraries {
            let mut paths: Vec<&PathBuf> = manifests.get(&library.dir).cloned().unwrap_or_default();
            paths.extend(below.get(&library.dir).into_iter().flatten());
            paths.sort();
            let mut packages = Vec::new();
            for path in paths {
                match read(path).map(|t| package_json(&t)) {
                    Some(Ok(Some(found))) => packages.push(found),
                    Some(Ok(None)) => {}
                    _ => run.unread_other.push(shown(path)),
                }
            }
            if packages.is_empty() {
                run.unversioned.push(library.dir);
                continue;
            }
            run.npm_locked = true;
            let pinned = match &library.pin {
                Some(Pin { tag: Some(tag), .. }) => Some(format!("tag {tag}")),
                Some(Pin { rev: Some(rev), .. }) => Some(format!("commit {rev}")),
                _ => None,
            };
            let about: Vec<String> = library.module.url.clone().into_iter().chain(pinned).collect();
            let about =
                if about.is_empty() { String::new() } else { format!(" ({})", about.join(", ")) };
            let prefix = format!("Contract library {}{about}: ", library.dir);
            for (name, version) in packages {
                let locked = Locked {
                    ecosystem: Ecosystem::Npm,
                    name,
                    version,
                    line: library.module.line,
                    install_script: false,
                    dev: false,
                };
                advisory_hits(&db, &locked, &prefix, &mut by_file[library.file]);
            }
        }
        for ((rel, text), mut hits) in module_files.into_iter().zip(by_file) {
            if !hits.is_empty() {
                hits.sort_by_key(|h| h.line);
                run.hits.push((rel, text, hits));
            }
        }
        run.unread_other.sort();
        run.unread_other.dedup();
    }

    fn lockfile(&self, db: &Database, rel: &Path, text: Option<String>, run: &mut Run) {
        let name = name_of(rel);
        if UNREAD_LOCKS.contains(&name) {
            run.other_forms.push(shown(rel));
            return;
        }
        let Some(text) = text else {
            run.unread.push(shown(rel));
            return;
        };
        let mut hits = Vec::new();
        if name == "Cargo.lock" {
            let Ok(locked) = cargo_lock(&text) else {
                run.unread.push(shown(rel));
                return;
            };
            run.crates_locked = true;
            for package in &locked {
                advisory_hits(db, package, "", &mut hits);
            }
        } else {
            let Ok(lock) = package_lock(&text) else {
                run.unread.push(shown(rel));
                return;
            };
            run.npm_locked = true;
            if lock.version < 2 {
                run.v1.push(shown(rel));
            }
            for package in &lock.packages {
                advisory_hits(db, package, "", &mut hits);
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
        run.hits.push((rel.to_owned(), text, hits));
    }
}

/// One file's hits as candidates: the line with two either side, each
/// line no longer than a reader would follow.
pub(crate) fn candidates(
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
