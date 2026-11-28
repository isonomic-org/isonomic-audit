// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One batch of files, analysed in this process or in one of its own
//! (`isonomic_audit_core::isolate`): the parser walks a syntax tree by
//! recursion, so a file can be written to end the process that reads it.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use isonomic_audit_core::isolate::{call, read_inside};
use serde::{Deserialize, Serialize};

use crate::detectors::Hit;
use crate::{manifest, source};

/// The argument that makes the executable serve one request.
pub const ARGUMENT: &str = "rs-worker";

/// The longest one batch may take.
pub const TIME_LIMIT: Duration = Duration::from_secs(120);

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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Response {
    pub hits: Vec<(PathBuf, Hit)>,
    /// Source files that could not be read or parsed.
    pub unread: Vec<PathBuf>,
}

/// Whether a file is one the analyzer reads.
pub fn wanted(rel: &Path) -> bool {
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
    name == "Cargo.toml" || name == "Cargo.lock" || is_source(rel)
}

/// A source file of a library or a binary. C8 sees what a plain build
/// compiles, which leaves out the tests, benches and examples beside it.
fn is_source(rel: &Path) -> bool {
    rel.extension().is_some_and(|e| e == "rs")
        && !rel.components().any(|c| {
            matches!(c, Component::Normal(n) if n == "tests" || n == "benches" || n == "examples")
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

/// The batch, in this process.
pub fn perform(request: &Request) -> Response {
    let root = &request.root;
    let mut response = Response::default();
    let mut advisories = None;
    for rel in &request.files {
        let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or_default();
        let Some(text) = text(root, rel) else {
            if is_source(rel) {
                response.unread.push(rel.clone());
            }
            continue;
        };
        let hits = if name == "Cargo.toml" {
            // Cargo reads profiles from the workspace root alone.
            let (workspace, package) = manifest::kind(&text);
            let read = workspace || (package && !in_workspace(root, rel));
            read.then(|| manifest::overflow_check(&text)).flatten().into_iter().collect()
        } else if name == "Cargo.lock" {
            match &request.advisory_db {
                Some(database) => manifest::known_vulnerabilities(
                    &text,
                    advisories.get_or_insert_with(|| manifest::advisories(database)),
                ),
                None => Vec::new(),
            }
        } else if is_source(rel) {
            match source::check(&text) {
                Ok(hits) => hits,
                Err(_) => {
                    response.unread.push(rel.clone());
                    continue;
                }
            }
        } else {
            continue;
        };
        response.hits.extend(hits.into_iter().map(|h| (rel.clone(), h)));
    }
    response
}

/// Serves the request on standard input; the response goes to standard
/// output.
pub fn serve() -> i32 {
    let request: Option<Request> = serde_json::from_reader(std::io::stdin().lock()).ok();
    let Some(request) = request else { return 2 };
    match serde_json::to_writer(std::io::stdout().lock(), &perform(&request)) {
        Ok(()) => 0,
        Err(_) => 2,
    }
}

/// The batch, in a process of `executable`. `None` when that process did
/// not end well.
pub fn request(executable: &Path, request: &Request) -> Option<Response> {
    let body = serde_json::to_vec(request).ok()?;
    match call(executable, ARGUMENT, body, TIME_LIMIT, MAX_OUTPUT_BYTES)? {
        (0, output) => serde_json::from_slice(&output).ok(),
        _ => None,
    }
}
