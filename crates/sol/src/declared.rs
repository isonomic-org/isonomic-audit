// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The names a project's Solidity declares, from C1's syntax tree, for
//! detecting C5's protocol types (Isonomic addition, spec 5.10, "Threat
//! profiles"); `isonomic_audit_core::profiles` scores them.
//!
//! Read: the run's Solidity files in path order, at most [`MAX_FILES`]
//! read (files left out below, or not read, do not count) and
//! [`MAX_TOTAL_BYTES`] in all, each a regular file that with its
//! symbolic links followed is under the root, at most [`MAX_FILE_BYTES`].
//! Left out: tests and scripts (`.t.sol`, `.s.sol`, a `test`, `tests`,
//! `script`, `scripts` or `mocks` directory), the paths C5's entry-point
//! listing leaves out, and library dependencies (as for linting). A file
//! C1 cannot parse, even with recovery, gives no names.
//!
//! Taken from each contract, abstract contract and library: its name,
//! the contracts it inherits (an interface's `I` prefix dropped as well),
//! and the names of its functions, modifiers, state variables, structs
//! and their fields, events, errors, enums and value types; free
//! functions and file-level types too. Interfaces are skipped: a project
//! declares them for what it calls as much as for what it is. Imports are
//! not read for the same reason, and local variables and parameters are
//! not names the contract is known by.
//!
//! Parsing runs in a process of its own when an executable is given, as
//! for `sol_entry_points`.

use std::collections::HashMap;
use std::path::Path;

use isonomic_audit_core::profiles::{Declared, detect};
use serde::{Deserialize, Serialize};
use solar::ast::{ContractKind, FunctionKind, Item, ItemKind};

use crate::entry_points::{Source, excluded, parsed, request_with, serve_with};
use crate::project::project_root;

/// The argument that makes the executable serve one request.
pub const ARGUMENT: &str = "sol-declared-names";

/// The most files read for one run.
pub const MAX_FILES: usize = 2000;

/// The largest file read.
pub const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// The most source bytes read for one run.
pub const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Directory names whose files are tests, scripts or mocks.
const NOT_SOURCE_DIRS: &[&str] = &["test", "tests", "script", "scripts", "mocks"];

/// One file's declared names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names {
    pub functions: Vec<String>,
    pub others: Vec<String>,
}

/// The names `text` declares. `Err` when C1 cannot parse it.
pub fn names(text: &str) -> Result<Names, String> {
    parsed(text, |_, unit| {
        let mut n = Names::default();
        items(unit.items.iter(), &mut n);
        n.functions.sort();
        n.functions.dedup();
        n.others.sort();
        n.others.dedup();
        n
    })
}

fn items<'a, 'ast: 'a>(list: impl Iterator<Item = &'a Item<'ast>>, n: &mut Names) {
    for item in list {
        match &item.kind {
            ItemKind::Contract(c) => {
                if c.kind == ContractKind::Interface {
                    continue;
                }
                n.others.push(c.name.to_string());
                for b in c.bases.iter() {
                    let base = b.name.last().to_string();
                    let mut chars = base.chars();
                    if chars.next() == Some('I') && chars.next().is_some_and(char::is_uppercase) {
                        n.others.push(base[1..].to_owned());
                    }
                    n.others.push(base);
                }
                items(c.body.iter(), n);
            }
            ItemKind::Function(f) => match (f.kind, f.header.name) {
                (FunctionKind::Function, Some(name)) => n.functions.push(name.to_string()),
                (FunctionKind::Modifier, Some(name)) => n.others.push(name.to_string()),
                _ => {}
            },
            ItemKind::Variable(v) => n.others.extend(v.name.map(|i| i.to_string())),
            ItemKind::Struct(s) => {
                n.others.push(s.name.to_string());
                n.others.extend(s.fields.iter().filter_map(|f| f.name.map(|i| i.to_string())));
            }
            ItemKind::Event(e) => n.others.push(e.name.to_string()),
            ItemKind::Error(e) => n.others.push(e.name.to_string()),
            ItemKind::Enum(e) => n.others.push(e.name.to_string()),
            ItemKind::Udvt(u) => n.others.push(u.name.to_string()),
            _ => {}
        }
    }
}

/// Every source's names, `None` for one C1 cannot parse.
pub fn list(sources: &[Source]) -> Vec<Option<Names>> {
    sources.iter().map(|s| names(&s.text).ok()).collect()
}

/// Serves one request on standard input: sources in, names out, as JSON.
pub fn serve() -> i32 {
    serve_with(|sources: Vec<Source>| list(&sources))
}

/// The sources' names, parsed in a process of `executable` when one is
/// given and in this process otherwise.
pub fn request(
    executable: Option<&Path>,
    sources: &[Source],
) -> Result<Vec<Option<Names>>, String> {
    request_with(executable, ARGUMENT, sources, list)
}

/// Whether a root-relative Solidity path is read for its names.
pub fn in_scope(rel: &str) -> bool {
    let parts: Vec<&str> = rel.split('/').collect();
    let dirs = &parts[..parts.len().saturating_sub(1)];
    rel.ends_with(".sol")
        && !rel.ends_with(".t.sol")
        && !rel.ends_with(".s.sol")
        && !excluded(rel)
        && !dirs.iter().any(|d| NOT_SOURCE_DIRS.contains(d))
}

/// The sources read for `sol_files`, root-relative, as the module says.
pub fn read_sources<S: AsRef<str>>(root: &Path, sol_files: &[S]) -> Vec<Source> {
    let mut files: Vec<&str> =
        sol_files.iter().map(AsRef::as_ref).filter(|f| in_scope(f)).collect();
    files.sort_unstable();
    files.dedup();
    let Ok(jail) = root.canonicalize() else { return vec![] };
    let mut library: HashMap<&Path, bool> = HashMap::new();
    let (mut out, mut bytes) = (Vec::new(), 0usize);
    for rel in files {
        if out.len() >= MAX_FILES {
            break;
        }
        let parent = Path::new(rel).parent().unwrap_or(Path::new(""));
        // Every file of a directory belongs to the same project.
        let lib = *library
            .entry(parent)
            .or_insert_with(|| project_root(root, &parent.join("_.sol")).is_none());
        if lib {
            continue;
        }
        let Some(text) = read(&jail, &root.join(rel)) else { continue };
        if bytes + text.len() > MAX_TOTAL_BYTES {
            break;
        }
        bytes += text.len();
        out.push(Source { path: rel.to_owned(), text });
    }
    out
}

fn read(jail: &Path, path: &Path) -> Option<String> {
    let path = path.canonicalize().ok()?;
    if !path.starts_with(jail) {
        return None;
    }
    String::from_utf8(crate::run::read_capped(&path, MAX_FILE_BYTES).ok()?).ok()
}

/// The names of all the sources, as `isonomic_audit_core::profiles` reads
/// them.
pub fn declared(files: &[Option<Names>]) -> Declared {
    let mut d = Declared::default();
    for n in files.iter().flatten() {
        n.functions.iter().for_each(|f| d.function(f));
        n.others.iter().for_each(|o| d.name(o));
    }
    d
}

/// C5's protocol types for the run's Solidity files, ranked: empty when
/// none is detected, `Err` when the parser failed (stopped, timed out,
/// went over its memory or output limit, or answered unreadably), so the
/// caller can say detection did not happen.
pub fn detect_profiles<S: AsRef<str>>(
    root: &Path,
    sol_files: &[S],
    executable: Option<&Path>,
) -> Result<Vec<String>, String> {
    let sources = read_sources(root, sol_files);
    if sources.is_empty() {
        return Ok(vec![]);
    }
    request(executable, &sources).map(|files| detect(&declared(&files)))
}
