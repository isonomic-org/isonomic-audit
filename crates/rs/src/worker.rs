// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One batch of files, analysed in this process or in one of its own
//! (`isonomic_audit_core::isolate`): the parser walks a syntax tree by
//! recursion, so a file can be written to end the process that reads it.
//! The process answers file by file, one line each, so what it finished
//! before a file ended it is kept.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use isonomic_audit_core::isolate::{read_inside, run};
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
}

/// What one file of a request came to.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Answer {
    pub hits: Vec<Hit>,
    /// A source file that could not be read or parsed.
    pub unread: bool,
    /// More hits than are reported ([`source::MAX_HITS`] a detector).
    pub capped: bool,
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
/// a directory of that name beside the package's `Cargo.toml`, and not
/// where that manifest says its library or a binary is. C8 sees what a
/// plain build compiles, which leaves those out. `src/examples/` is not
/// one.
fn beside_package(root: &Path, rel: &Path) -> bool {
    rel.ancestors().skip(1).any(|dir| {
        let Some(name) = dir.file_name().and_then(|n| n.to_str()) else { return false };
        matches!(name, "tests" | "benches" | "examples")
            && dir
                .parent()
                .and_then(|package| text(root, &package.join("Cargo.toml")))
                .is_some_and(|manifest| manifest::leaves_out(&manifest, name))
    })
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
pub fn answer(
    request: &Request,
    rel: &Path,
    advisories: &mut Option<manifest::Advisories>,
) -> Answer {
    let root = &request.root;
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    let unread = Answer { unread: is_source(rel), ..Answer::default() };
    let Some(text) = text(root, rel) else { return unread };
    if name == "Cargo.toml" {
        // Cargo reads profiles from the workspace root alone.
        let (workspace, package) = manifest::kind(&text);
        let read = workspace || (package && !in_workspace(root, rel));
        let hits = read.then(|| manifest::overflow_check(&text)).flatten().into_iter().collect();
        Answer { hits, ..Answer::default() }
    } else if name == "Cargo.lock" {
        let hits = match &request.advisory_db {
            Some(database) => manifest::known_vulnerabilities(
                &text,
                advisories.get_or_insert_with(|| manifest::advisories(database)),
            ),
            None => Vec::new(),
        };
        Answer { hits, ..Answer::default() }
    } else if is_source(rel) && !beside_package(root, rel) {
        match source::check(&text) {
            Ok(checked) => Answer { hits: checked.hits, capped: checked.capped, unread: false },
            Err(_) => unread,
        }
    } else {
        Answer::default()
    }
}

/// Serves the request on standard input: an [`Answer`] for each file, in
/// order, one to a line on standard output.
pub fn serve() -> i32 {
    let request: Option<Request> = serde_json::from_reader(std::io::stdin().lock()).ok();
    let Some(request) = request else { return 2 };
    let mut out = std::io::stdout().lock();
    let mut advisories = None;
    for rel in &request.files {
        let Ok(mut line) = serde_json::to_vec(&answer(&request, rel, &mut advisories)) else {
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
/// ended well.
pub fn request(executable: &Path, request: &Request, time_limit: Duration) -> Vec<Answer> {
    let Ok(body) = serde_json::to_vec(request) else { return Vec::new() };
    let Some(outcome) = run(executable, ARGUMENT, body, time_limit, MAX_OUTPUT_BYTES) else {
        return Vec::new();
    };
    // A last line without its end was cut off.
    let whole = outcome.output.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
    outcome.output[..whole]
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map_while(|line| serde_json::from_slice(line).ok())
        .take(request.files.len())
        .collect()
}
