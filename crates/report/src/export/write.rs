// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `--format md-dir`: one markdown file per finding under a directory per
//! severity, named as R1 names them. Files left in those severity
//! directories from an earlier export, and no longer exported, are
//! removed; nothing outside them is touched.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use isonomic_audit_core::types::Severity;
use sha1::{Digest, Sha1};

use super::Exported;

fn safe(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' }).collect()
}

/// R1's `findingFilename`.
pub fn finding_filename(f: &Exported) -> String {
    let lines: Vec<String> = f.finding.line_numbers.iter().map(ToString::to_string).collect();
    let key =
        format!("{}\0{}\0{}\0{}", f.project_id, f.file_path, lines.join(","), f.finding.vuln_slug);
    let digest = Sha1::digest(key.as_bytes());
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}.md", safe(&f.project_id), safe(&f.finding.vuln_slug), &hex[..10])
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct MdDirOutcome {
    pub written: usize,
    pub removed_stale: usize,
    pub root: PathBuf,
}

/// `path.resolve`: absolute, with `.` and `..` folded lexically.
fn resolve(p: &Path) -> std::io::Result<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in std::path::absolute(p)?.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    Ok(out)
}

pub fn write_md_dir(findings: &[Exported], out: &Path) -> std::io::Result<MdDirOutcome> {
    let root = resolve(out)?;
    std::fs::create_dir_all(&root)?;
    let wanted: HashSet<PathBuf> = findings
        .iter()
        .map(|f| root.join(f.finding.severity.as_str()).join(finding_filename(f)))
        .collect();
    let mut removed = 0;
    for sev in Severity::ALL {
        let dir = root.join(sev.as_str());
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        for e in rd.filter_map(Result::ok) {
            let is_md = e.file_name().to_str().is_some_and(|n| n.ends_with(".md"));
            let is_file = e.file_type().is_ok_and(|t| t.is_file());
            if is_file && is_md && !wanted.contains(&e.path()) {
                std::fs::remove_file(e.path())?;
                removed += 1;
            }
        }
        if std::fs::read_dir(&dir).is_ok_and(|mut d| d.next().is_none()) {
            let _ = std::fs::remove_dir(&dir);
        }
    }
    for f in findings {
        let dir = root.join(f.finding.severity.as_str());
        std::fs::create_dir_all(&dir)?;
        let body = format!("# {}\n\n{}\n", f.title(), f.description);
        std::fs::write(dir.join(finding_filename(f)), body)?;
    }
    Ok(MdDirOutcome { written: findings.len(), removed_stale: removed, root })
}
