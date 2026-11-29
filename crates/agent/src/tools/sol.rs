// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `sol_entry_points` (spec 5.10): the entry points of the Solidity files
//! under a path, as C5's entry-point script lists them, from C1's syntax
//! tree (`isonomic_audit_sol::entry_points`). The files are read here,
//! through the jail and the size limit; the parser gets their text only.

use std::fmt::Write as _;

use isonomic_audit_sol::entry_points::{Source, excluded, render, request};
use serde::Deserialize;

use super::ToolBox;
use super::fs::{files, read_text, show};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SolEntryPoints {
    #[serde(default)]
    path: String,
}

pub(super) fn entry_points(tb: &ToolBox, a: SolEntryPoints) -> Result<String, String> {
    let (rel, abs) = tb.resolve(&a.path)?;
    let wanted: Vec<String> = if abs.is_file() {
        vec![rel.clone()]
    } else if abs.is_dir() {
        let prefix = if rel.is_empty() { String::new() } else { format!("{rel}/") };
        files(tb).into_iter().filter(|f| f.starts_with(&prefix) && f.ends_with(".sol")).collect()
    } else {
        return Err(format!("no such file or directory: {}", show(&rel)));
    };
    let mut wanted: Vec<String> = wanted.into_iter().filter(|f| !excluded(f)).collect();
    let total = wanted.len();
    wanted.truncate(tb.caps.list_entries);
    let (mut sources, mut unread) = (Vec::new(), Vec::new());
    for f in wanted {
        match tb.resolve(&f).and_then(|(_, abs)| read_text(tb, &f, &abs)) {
            Ok(text) => sources.push(Source { path: f, text }),
            Err(e) => unread.push(format!("{f}: {e}")),
        }
    }
    if sources.is_empty() && unread.is_empty() {
        return Ok(format!(
            "no .sol files under {} (paths containing /interfaces/ or /mock/ are skipped)",
            show(&rel)
        ));
    }
    let listed = request(tb.sol_worker.as_deref(), &sources)?;
    let mut out = render(&listed, &unread);
    if total > tb.caps.list_entries {
        let _ = writeln!(
            out,
            "[{} of {total} .sol files listed; narrow the path for the rest]",
            tb.caps.list_entries
        );
    }
    Ok(out)
}
