// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What some lens passes carry beside their fragment (spec 5.10), worked
//! out once per run: the specification documents (`specDocs`) for a lens
//! that requires `spec-docs`, and the change's blast radius for one that
//! requires `changed-contract`.
//!
//! Spec documents are read through the root jail, regular files only, at
//! most [`MAX_SPEC_DOC_BYTES`] each and [`MAX_SPEC_TOTAL_BYTES`] in all; a
//! longer one is cut and says so, a binary one (a NUL byte) is skipped.
//!
//! The blast radius is static (`isonomic_audit_agent::prompt::blast_radius`
//! says what it misses): `git diff -U0` against the run's base gives the
//! changed lines; the changed functions' names and the changed files'
//! contract names are then searched for in one pass over the project's
//! Solidity, script and test files, at most [`MAX_SEARCH_FILES`] files and
//! [`MAX_SEARCH_BYTES`] bytes, outside `node_modules/`, `lib/`, build
//! output and the run's data root. The work stops once the run is cancelled.

use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use isonomic_audit_agent::prompt::SpecDoc;
use isonomic_audit_agent::prompt::blast_radius::{
    ChangedFile, MAX_NAMES, NameIndex, Radius, changed_lines, is_test_path, outline, render,
};
use isonomic_audit_agent::prompt::cut;
use isonomic_audit_core::paths::jail;
use isonomic_audit_core::registry::CancelToken;
use isonomic_audit_scanner::walk::{IgnoreSet, walk_files};

use super::facts::read_capped;
use crate::files::DiffBase;

pub(super) const MAX_SPEC_DOC_BYTES: usize = 256 * 1024;
pub(super) const MAX_SPEC_TOTAL_BYTES: usize = 512 * 1024;
const MAX_SEARCH_FILES: usize = 5000;
const MAX_SEARCH_BYTES: usize = 64 * 1024 * 1024;
/// The most changed files given a blast radius in one run.
const MAX_CHANGED_FILES: usize = 500;

const SEARCH_IGNORE: &[&str] = &[
    "**/node_modules/**",
    "**/.git/**",
    "**/.isonomic-audit/**",
    "**/target/**",
    "**/dist/**",
    "**/build/**",
    "**/out/**",
    "**/cache/**",
    "**/artifacts/**",
    "lib/**",
];
const SEARCHED: &[&str] = &[".sol", ".ts", ".js", ".mjs", ".cjs", ".py"];

/// Reads the listed spec documents. Returns what was read and a warning
/// for each document that was not, or was cut.
pub(super) fn load_spec_docs(root: &Path, listed: &[String]) -> (Vec<SpecDoc>, Vec<String>) {
    let (mut docs, mut notes) = (Vec::new(), Vec::new());
    let mut left = MAX_SPEC_TOTAL_BYTES;
    let warn = |d: &str, why: &str| format!("[isonomic-audit] specDocs: {d}: {why}");
    for d in listed {
        if left == 0 {
            notes.push(warn(
                d,
                &format!("not read: the documents reach {MAX_SPEC_TOTAL_BYTES} bytes before it"),
            ));
            continue;
        }
        let Ok(path) = jail(root, d) else {
            notes.push(warn(d, "not read: it is outside the codebase root"));
            continue;
        };
        if !fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            notes.push(warn(d, "not read: no such file"));
            continue;
        }
        let cap = MAX_SPEC_DOC_BYTES.min(left);
        let mut buf = Vec::new();
        let read = fs::File::open(&path).and_then(|f| f.take(cap as u64 + 1).read_to_end(&mut buf));
        if let Err(e) = read {
            notes.push(warn(d, &format!("not read: {e}")));
            continue;
        }
        if buf.contains(&0) {
            notes.push(warn(d, "not read: not a text file"));
            continue;
        }
        let truncated = buf.len() > cap;
        let text = String::from_utf8_lossy(&buf).into_owned();
        let text = cut(&text, cap).to_owned();
        if truncated {
            notes.push(warn(d, &format!("cut at {cap} bytes")));
        }
        left -= text.len();
        docs.push(SpecDoc { path: d.clone(), text, truncated });
    }
    (docs, notes)
}

/// The run's blast radius, worked out on first use.
pub(super) struct Blast {
    base: DiffBase,
    /// The data root relative to the codebase root, with a trailing `/`,
    /// when it is inside it: never searched.
    data_dir: Option<String>,
    /// The run's changed contract files.
    changed: Vec<String>,
    built: OnceLock<(HashMap<String, ChangedFile>, Radius)>,
}

impl Blast {
    pub(super) fn new(
        base: DiffBase,
        mut changed: Vec<String>,
        root: &Path,
        data_root: &Path,
    ) -> Blast {
        changed.sort();
        changed.dedup();
        let abs = |p: &Path| std::path::absolute(p).unwrap_or_else(|_| p.to_owned());
        let data_dir = abs(data_root)
            .strip_prefix(abs(root))
            .ok()
            .map(|rel| rel.to_string_lossy().replace('\\', "/"))
            .filter(|rel| !rel.is_empty())
            .map(|rel| format!("{rel}/"));
        Blast { base, data_dir, changed, built: OnceLock::new() }
    }

    /// The blast-radius text for `files`, or `None` when none of them is
    /// a changed contract. Blocking.
    pub(super) fn render(
        &self,
        root: &Path,
        files: &[String],
        cancel: &CancelToken,
    ) -> Option<String> {
        let (by_path, radius) = self.built.get_or_init(|| self.build(root, cancel));
        let picked: Vec<&ChangedFile> = files.iter().filter_map(|f| by_path.get(f)).collect();
        (!picked.is_empty()).then(|| render(&self.base.describe(), &picked, radius))
    }

    fn build(&self, root: &Path, cancel: &CancelToken) -> (HashMap<String, ChangedFile>, Radius) {
        let mut radius = Radius::default();
        let lines = match self.base.hunks(root) {
            Ok(diff) => changed_lines(&diff),
            Err(e) => {
                radius.notes.push(format!("No line information: {e}."));
                Default::default()
            }
        };
        if self.changed.len() > MAX_CHANGED_FILES {
            radius.notes.push(format!(
                "Only the first {MAX_CHANGED_FILES} of {} changed contracts have a blast radius.",
                self.changed.len()
            ));
        }
        let mut by_path = HashMap::new();
        for path in self.changed.iter().take(MAX_CHANGED_FILES) {
            let Some(text) = read_capped(root, path) else { continue };
            let ranges = lines.get(path).cloned();
            by_path.insert(
                path.clone(),
                ChangedFile { path: path.clone(), ranges, outline: outline(&text) },
            );
        }
        let mut names: Vec<String> = Vec::new();
        for f in by_path.values() {
            names.extend(
                f.changed_functions().iter().filter(|f| f.callable()).map(|f| f.name.clone()),
            );
            names.extend(f.outline.contracts.iter().cloned());
        }
        names.sort();
        names.dedup();
        if names.len() > MAX_NAMES {
            radius.notes.push(format!(
                "Only {MAX_NAMES} of the {} changed function and contract names were searched for.",
                names.len()
            ));
        }
        let Some(index) = NameIndex::new(names) else { return (by_path, radius) };
        // The data root is pruned as a glob when its name has no glob
        // characters, and its files are left out either way.
        let data_glob = self
            .data_dir
            .as_ref()
            .filter(|d| !d.contains(['*', '?', '[', ']', '{', '}', '\\', '!']))
            .map(|d| format!("{d}**"));
        let mut globs: Vec<&str> = SEARCH_IGNORE.to_vec();
        globs.extend(data_glob.as_deref());
        let ignore = IgnoreSet::new(&globs).unwrap_or_default();
        let files: Vec<String> = walk_files(root, &ignore)
            .into_iter()
            .filter(|f| SEARCHED.iter().any(|e| f.ends_with(e)))
            .filter(|f| self.data_dir.as_ref().is_none_or(|d| !f.starts_with(d.as_str())))
            .collect();
        let (mut read, mut bytes, mut stopped) = (0usize, 0usize, None);
        for f in &files {
            if cancel.is_cancelled() {
                stopped = Some("the run was stopped".to_owned());
                break;
            }
            if read >= MAX_SEARCH_FILES || bytes >= MAX_SEARCH_BYTES {
                stopped = Some(format!(
                    "the search stops at {MAX_SEARCH_FILES} files or {} MiB",
                    MAX_SEARCH_BYTES >> 20
                ));
                break;
            }
            let test = is_test_path(f);
            if !test && !f.ends_with(".sol") {
                continue;
            }
            let Some(text) = read_capped(root, f) else { continue };
            read += 1;
            bytes += text.len();
            if test {
                for (name, _) in index.mentions(&text) {
                    *radius.tests.entry(name).or_default().entry(f.clone()).or_default() += 1;
                }
            } else {
                for (name, line) in index.calls(&text) {
                    radius.calls.entry(name).or_default().add(f, line);
                }
            }
        }
        radius.notes.push(match stopped {
            None => format!("Searched {read} files."),
            Some(why) => {
                format!("Searched {read} of {} files: {why}; counts are lower bounds.", files.len())
            }
        });
        (by_path, radius)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, text: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn the_data_root_is_not_searched() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        write(root, "src/Sale.sol", b"contract Sale { function buy() external {} }\n");
        write(root, "src/Router.sol", b"contract R { function go() external { s.buy(); } }\n");
        write(
            root,
            "audit-data/p/x/Copy.sol",
            b"contract X { function go() external { s.buy(); } }\n",
        );
        let blast = Blast::new(
            DiffBase::Working,
            vec!["src/Sale.sol".into()],
            root,
            &root.join("audit-data"),
        );
        let (_, radius) = blast.build(root, &CancelToken::new());
        assert_eq!(radius.calls["buy"].shown, ["src/Router.sol:1"], "{radius:?}");
    }

    #[test]
    fn spec_docs_are_jailed_capped_and_text_only() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("repo");
        write(&root, "SPEC.md", b"The fee MUST be 0.3%.\n");
        write(&root, "big.md", &vec![b'a'; MAX_SPEC_DOC_BYTES + 10]);
        write(&root, "blob.pdf", b"%PDF\0\x01");
        write(d.path(), "outside.md", b"secret");
        let listed: Vec<String> = ["SPEC.md", "big.md", "blob.pdf", "missing.md", "../outside.md"]
            .map(str::to_owned)
            .to_vec();
        let (docs, notes) = load_spec_docs(&root, &listed);
        assert_eq!(docs.len(), 2);
        assert_eq!((docs[0].path.as_str(), docs[0].truncated), ("SPEC.md", false));
        assert_eq!((docs[1].text.len(), docs[1].truncated), (MAX_SPEC_DOC_BYTES, true));
        assert_eq!(notes.len(), 4, "{notes:?}");
        assert!(notes[0].contains("big.md: cut at"));
        assert!(notes[1].contains("blob.pdf: not read: not a text file"));
        assert!(notes[2].contains("missing.md: not read: no such file"));
        assert!(notes[3].contains("outside the codebase root"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.path().join("outside.md"), root.join("link.md")).unwrap();
            let (docs, notes) = load_spec_docs(&root, &["link.md".to_owned()]);
            assert!(docs.is_empty() && notes[0].contains("outside"), "{notes:?}");
        }
        // The total cap: the third full-size document is cut to what is left.
        let many: Vec<String> = vec!["big.md".into(), "big.md".into(), "big.md".into()];
        let (docs, _) = load_spec_docs(&root, &many);
        let total: usize = docs.iter().map(|d| d.text.len()).sum();
        assert!(total <= MAX_SPEC_TOTAL_BYTES && docs.len() == 2, "{total} {}", docs.len());
    }
}
