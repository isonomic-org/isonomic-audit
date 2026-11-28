// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Keeping the tool's own data out of a scan (port of R1's data-ignore
//! globs).

use std::fs;
use std::path::Path;

/// The glob patterns that keep the tool's own data out of a scan: R1's
/// data-ignore globs. Only project directories whose `project.json`
/// names them are ignored, under the active data root and under `root/data`.
pub fn data_ignore_globs(root: &Path, data_root: &Path) -> Vec<String> {
    let abs_root = std::path::absolute(root).unwrap_or_else(|_| root.to_owned());
    let mut globs = Vec::new();
    let mut seen = Vec::new();
    for data in [
        std::path::absolute(data_root).unwrap_or_else(|_| data_root.to_owned()),
        abs_root.join("data"),
    ] {
        if seen.contains(&data) {
            continue;
        }
        seen.push(data.clone());
        let Ok(rel) = data.strip_prefix(&abs_root) else { continue };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&data) else { continue };
        let mut entries: Vec<_> = entries.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            if !e.file_type().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_project_dir(&e.path(), &name) {
                continue;
            }
            let p = escape_glob(&format!("{rel}/{name}"));
            for tail in ["files/**", "runs/**", "reports/**", "project.json", "tech.json"] {
                globs.push(format!("{p}/{tail}"));
            }
        }
    }
    globs
}

fn is_project_dir(dir: &Path, id: &str) -> bool {
    fs::read_to_string(dir.join("project.json"))
        .ok()
        .and_then(|t| serde_json::from_str::<isonomic_audit_core::types::ProjectConfig>(&t).ok())
        .is_some_and(|c| c.project_id == id)
}

/// R1-D2's `escape(s, { magicalBraces: true })`.
fn escape_glob(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '?' | '*' | '(' | ')' | '[' | ']' | '{' | '}') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}
