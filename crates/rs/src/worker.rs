// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One batch of files, analysed in this process or in one of its own
//! (`isonomic_audit_core::isolate`): the parser walks a syntax tree by
//! recursion, so a file can be written to end the process that reads it.
//! The process answers file by file, one line each, so what it finished
//! before a file ended it is kept.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use isonomic_audit_core::isolate::{Watch, read_inside, run};
use serde::{Deserialize, Serialize};

use crate::detectors::Hit;
use crate::{manifest, source};

/// The argument that makes the executable serve one request.
pub const ARGUMENT: &str = "rs-worker";

/// The longest one batch may take.
pub const TIME_LIMIT: Duration = Duration::from_secs(60);

/// The most files in one batch.
pub const BATCH: usize = 100;

/// The largest file read.
pub const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;

const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Request {
    /// The scanned directory, canonical: nothing outside it is read.
    pub root: PathBuf,
    /// Relative to the root.
    pub files: Vec<PathBuf>,
    /// A checkout of the advisory database, when the operator gave one.
    pub advisory_db: Option<PathBuf>,
    /// The advisory database's files themselves, already read and checked
    /// (a release's snapshot), read in place of `advisory_db`. Sent only
    /// with a batch that has a `Cargo.lock`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory_files: Option<Vec<String>>,
}

/// What one file of a request came to.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    pub hits: Vec<Hit>,
    /// A file that could not be read, or a source file that does not
    /// parse.
    pub unread: bool,
    /// More hits than are reported ([`source::MAX_HITS`] a detector).
    pub capped: bool,
    /// A test, a bench or an example of a package, which is not read.
    #[serde(default)]
    pub left_out: bool,
}

/// Whether a file is one the analyzer reads.
pub fn wanted(rel: &Path) -> bool {
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    name == "Cargo.toml" || name == "Cargo.lock" || is_source(rel)
}

fn is_source(rel: &Path) -> bool {
    rel.extension().is_some_and(|e| e == "rs")
}

/// Whether the file is a test, a bench or an example of a package: under
/// a directory of that name at the top of the package the file belongs
/// to, whose manifest does not place its library or a binary there. C8
/// sees what a plain build compiles, which leaves those out. The package
/// is the nearest directory above the file with a `Cargo.toml`, so
/// `src/examples/` is not one, nor is a package that lives under
/// `examples/`.
fn beside_package(root: &Path, rel: &Path, memo: &mut Memo) -> bool {
    let Some(package) =
        rel.ancestors().skip(1).find(|dir| root.join(dir).join("Cargo.toml").exists())
    else {
        return false;
    };
    let top = rel.strip_prefix(package).ok().and_then(|inner| inner.components().next());
    let Some(name) = top.and_then(|c| c.as_os_str().to_str()) else { return false };
    if !(matches!(name, "tests" | "benches" | "examples")
        && rel.strip_prefix(package).is_ok_and(|inner| inner.components().count() > 1))
    {
        return false;
    }
    // A package's manifest is read once, however many files it has there.
    *memo.left_out.entry((package.to_owned(), name.to_owned())).or_insert_with(|| {
        text(root, &package.join("Cargo.toml"))
            .is_some_and(|manifest| manifest::leaves_out(&manifest, name))
    })
}

/// What one process keeps from file to file.
#[derive(Default)]
pub struct Memo {
    /// The advisory database, read at the first `Cargo.lock`.
    advisories: Option<manifest::Advisories>,
    /// Whether a package, by its directory, leaves out its `tests`,
    /// `benches` or `examples`.
    left_out: HashMap<(PathBuf, String), bool>,
}

fn text(root: &Path, rel: &Path) -> Option<String> {
    String::from_utf8(read_inside(root, &root.join(rel), MAX_SOURCE_BYTES).ok()?).ok()
}

/// Whether a directory above `rel`, inside the root, holds a workspace.
fn in_workspace(root: &Path, rel: &Path) -> bool {
    rel.parent()
        .into_iter()
        .flat_map(Path::ancestors)
        .skip(1)
        .any(|dir| text(root, &dir.join("Cargo.toml")).is_some_and(|t| manifest::kind(&t).0))
}

/// One file, in this process.
pub fn answer(request: &Request, rel: &Path, memo: &mut Memo) -> Answer {
    let root = &request.root;
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    // A file that is not there is unread too; `wanted` chose them all.
    let unread = Answer { unread: true, ..Answer::default() };
    let Some(text) = text(root, rel) else { return unread };
    if name == "Cargo.toml" {
        // Cargo reads profiles from the workspace root alone.
        let (workspace, package) = manifest::kind(&text);
        let read = workspace || (package && !in_workspace(root, rel));
        let hits = read.then(|| manifest::overflow_check(&text)).flatten().into_iter().collect();
        Answer { hits, ..Answer::default() }
    } else if name == "Cargo.lock" {
        let read = || match (&request.advisory_files, &request.advisory_db) {
            (Some(files), _) => Some(manifest::advisories_from(files)),
            (None, Some(database)) => Some(manifest::advisories(database)),
            (None, None) => None,
        };
        if memo.advisories.is_none() {
            memo.advisories = read();
        }
        let (hits, capped) = match &memo.advisories {
            Some(advisories) => manifest::known_vulnerabilities(&text, advisories),
            None => (Vec::new(), false),
        };
        Answer { hits, capped, ..Answer::default() }
    } else if is_source(rel) && beside_package(root, rel, memo) {
        Answer { left_out: true, ..Answer::default() }
    } else if is_source(rel) {
        match source::check(&text) {
            Ok(checked) => {
                Answer { hits: checked.hits, capped: checked.capped, ..Answer::default() }
            }
            Err(_) => unread,
        }
    } else {
        Answer::default()
    }
}

/// Serves the request on standard input: an [`Answer`] for each file, in
/// order, one to a line on standard output.
pub fn serve() -> i32 {
    // Before anything is read: the scan may already be gone.
    isonomic_audit_core::isolate::watch(Watch {
        orphaned: 2,
        time_limit: Some((TIME_LIMIT, 2)),
        over_memory: 2,
    });
    let request: Option<Request> = serde_json::from_reader(std::io::stdin().lock()).ok();
    let Some(request) = request else { return 2 };
    let mut out = std::io::stdout().lock();
    let mut memo = Memo::default();
    for rel in &request.files {
        let Ok(mut line) = serde_json::to_vec(&answer(&request, rel, &mut memo)) else {
            return 2;
        };
        line.push(b'\n');
        if out.write_all(&line).and_then(|()| out.flush()).is_err() {
            return 2;
        }
    }
    0
}

/// The batch, in a process of `executable` that may run for `time_limit`:
/// the answers it gave before it ended, which are all of them when it
/// ended well. `None` when the process could not be started.
pub fn request(executable: &Path, request: &Request, time_limit: Duration) -> Option<Vec<Answer>> {
    let body = serde_json::to_vec(request).ok()?;
    let outcome = run(executable, ARGUMENT, body, time_limit, MAX_OUTPUT_BYTES)?;
    // A last line without its end was cut off.
    let whole = outcome.output.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    let answers = outcome.output[..whole]
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map_while(|line| serde_json::from_slice(line).ok())
        .take(request.files.len())
        .collect();
    Some(answers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packages_manifest_is_read_once() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("tests")).unwrap();
        std::fs::write(root.join("Cargo.toml"), "[package]\nname = \"a\"\n").unwrap();
        for name in ["a.rs", "b.rs"] {
            std::fs::write(root.join("tests").join(name), "fn f() {}\n").unwrap();
        }
        let request = Request {
            root: root.clone(),
            files: Vec::new(),
            advisory_db: None,
            advisory_files: None,
        };
        let mut memo = Memo::default();
        assert!(answer(&request, Path::new("tests/a.rs"), &mut memo).left_out);
        // A manifest that now builds its library from `tests` is not read
        // again by the same process.
        std::fs::write(
            root.join("Cargo.toml"),
            "[package]\nname = \"a\"\n[lib]\npath = \"tests/lib.rs\"\n",
        )
        .unwrap();
        assert!(answer(&request, Path::new("tests/b.rs"), &mut memo).left_out);
        assert!(!answer(&request, Path::new("tests/b.rs"), &mut Memo::default()).left_out);
    }
}
