// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The file walk: R1's `glob(patterns, { cwd: root, ignore, nodir: true })`.
//!
//! The tree is walked once with the ignore crate (no gitignore or hidden
//! filters: R1 applies neither) and each matcher group filters the result
//! with its own patterns. Ignore patterns follow R1's glob library:
//! matched with `dot: true` against `rel` and `rel/`, and a pattern ending
//! in `**` prunes a directory whose `dir/` it matches.
//!
//! Isonomic change: symlinked directories are never entered, and a
//! symlinked file is kept only when its target lies inside the root.

use std::path::Path;

use crate::glob::{Glob, GlobError, brace_expand};

/// R1's `IGNORE_DIRS`, with its own data directory renamed to ours.
pub const IGNORE_DIRS: &[&str] = &[
    "**/node_modules/**",
    "**/.git/**",
    "**/.isonomic-audit/data/**",
    "**/dist/**",
    "**/build/**",
    "**/target/**",
    "**/.next/**",
    "**/coverage/**",
    "**/.turbo/**",
    "**/__tests__/**",
    "**/*.test.{ts,tsx,js,jsx}",
    "**/*.spec.{ts,tsx,js,jsx}",
    "**/test/**",
    "**/tests/**",
    "**/fixtures/**",
    "**/testserver/**",
    "**/*.d.ts",
    "**/jest-setup.*",
    "**/*.mdx",
    "**/*.md",
    "**/content/docs/**",
    "**/content/docs-wip/**",
];

/// One brace alternative of an ignore pattern.
#[derive(Debug, Clone)]
struct IgnoreGlob {
    glob: Glob,
    absolute: bool,
    children: bool,
}

/// A compiled ignore list.
#[derive(Debug, Clone, Default)]
pub struct IgnoreSet {
    globs: Vec<IgnoreGlob>,
}

impl IgnoreSet {
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> Result<IgnoreSet, GlobError> {
        let mut globs = Vec::new();
        for p in patterns {
            for alt in brace_expand(p.as_ref()) {
                let mut alt = alt.as_str();
                while let Some(rest) = alt.strip_prefix("./") {
                    alt = rest;
                }
                let children = alt == "**" || alt.ends_with("/**");
                let absolute = alt.starts_with('/');
                globs.push(IgnoreGlob { glob: Glob::new(alt, true)?, absolute, children });
            }
        }
        Ok(IgnoreSet { globs })
    }

    /// glob's `ignored(p)`: `rel` (or `.` for the root) or `rel/` matches.
    pub fn ignored(&self, rel: &str, abs: &str) -> bool {
        let rel = if rel.is_empty() { "." } else { rel };
        let (rels, abss) = (format!("{rel}/"), format!("{abs}/"));
        self.globs.iter().any(|g| {
            if g.absolute {
                g.glob.is_match(abs) || g.glob.is_match(&abss)
            } else {
                g.glob.is_match(rel) || g.glob.is_match(&rels)
            }
        })
    }

    /// glob's `childrenIgnored(p)`: a `**`-terminated pattern matches `dir/`.
    pub fn children_ignored(&self, rel: &str, abs: &str) -> bool {
        let rel = if rel.is_empty() { "." } else { rel };
        let (rels, abss) = (format!("{rel}/"), format!("{abs}/"));
        self.globs
            .iter()
            .filter(|g| g.children)
            .any(|g| if g.absolute { g.glob.is_match(&abss) } else { g.glob.is_match(&rels) })
    }
}

/// Every file under `root` that `ignore` keeps, as sorted root-relative
/// POSIX paths.
pub fn walk_files(root: &Path, ignore: &IgnoreSet) -> Vec<String> {
    let root_abs = std::path::absolute(root).unwrap_or_else(|_| root.to_owned());
    let root_real = root_abs.canonicalize().unwrap_or_else(|_| root_abs.clone());
    let filter_root = root_abs.clone();
    let filter_ignore = ignore.clone();
    let walker = ignore::WalkBuilder::new(&root_abs)
        .standard_filters(false)
        .follow_links(false)
        .sort_by_file_name(|a, b| a.cmp(b))
        .filter_entry(move |e| {
            if !e.file_type().is_some_and(|t| t.is_dir()) || e.depth() == 0 {
                return true;
            }
            let rel = rel_of(&filter_root, e.path());
            !filter_ignore.children_ignored(&rel, &posix(e.path()))
        })
        .build();
    let mut out = Vec::new();
    for entry in walker.flatten() {
        let Some(ft) = entry.file_type() else { continue };
        let keep = if ft.is_file() {
            true
        } else if ft.is_symlink() {
            symlinked_file_inside(entry.path(), &root_real)
        } else {
            false
        };
        if !keep {
            continue;
        }
        let rel = rel_of(&root_abs, entry.path());
        if rel.is_empty() || ignore.ignored(&rel, &posix(entry.path())) {
            continue;
        }
        out.push(rel);
    }
    out.sort();
    out
}

/// The files of `files` that any of `patterns` matches (R1's `dot: false`).
pub fn filter_files(files: &[String], patterns: &[Glob]) -> Vec<String> {
    files.iter().filter(|f| patterns.iter().any(|g| g.is_match(f))).cloned().collect()
}

fn symlinked_file_inside(path: &Path, root_real: &Path) -> bool {
    match path.canonicalize() {
        Ok(target) => target.starts_with(root_real) && target.is_file(),
        Err(_) => false,
    }
}

fn rel_of(root: &Path, path: &Path) -> String {
    path.strip_prefix(root).map(posix).unwrap_or_default()
}

fn posix(p: &Path) -> String {
    let s = p.to_string_lossy();
    if std::path::MAIN_SEPARATOR == '/' {
        s.into_owned()
    } else {
        s.replace(std::path::MAIN_SEPARATOR, "/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn set() -> IgnoreSet {
        IgnoreSet::new(IGNORE_DIRS).unwrap()
    }

    #[test]
    fn ignore_list_table() {
        let s = set();
        for (rel, want) in [
            ("src/a.ts", false),
            ("src/a.test.ts", true),
            ("src/a.spec.jsx", true),
            ("src/a.test.py", false),
            ("README.md", true),
            ("docs/x.mdx", true),
            ("types/x.d.ts", true),
            ("jest-setup.js", true),
            ("a/node_modules/b.js", true),
            ("node_modules/b.js", true),
            ("src/test", true),
            ("src/testing/a.ts", false),
            (".isonomic-audit/data/p/files/a.json", true),
            (".isonomic-audit/audit.toml", false),
            ("content/docs/a.ts", true),
            ("target/debug/a.rs", true),
        ] {
            assert_eq!(s.ignored(rel, &format!("/r/{rel}")), want, "{rel}");
        }
        assert!(s.children_ignored("a/node_modules", "/r/a/node_modules"));
        assert!(s.children_ignored("tests", "/r/tests"));
        assert!(!s.children_ignored("src", "/r/src"));
    }

    #[test]
    fn walk_prunes_and_keeps_dot_files() {
        let d = tempfile::tempdir().unwrap();
        for f in [
            "src/a.ts",
            "src/a.test.ts",
            "node_modules/x/i.js",
            ".github/workflows/ci.yml",
            "tests/t.py",
        ] {
            let p = d.path().join(f);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "x").unwrap();
        }
        let files = walk_files(d.path(), &set());
        assert_eq!(files, vec![".github/workflows/ci.yml", "src/a.ts"]);
        let ts = filter_files(&files, &[Glob::new("**/*.ts", false).unwrap()]);
        assert_eq!(ts, vec!["src/a.ts"]);
        let yml = filter_files(&files, &[Glob::new("**/*.yml", false).unwrap()]);
        assert!(yml.is_empty(), "dot:false keeps ** out of .github");
        let wf = filter_files(&files, &[Glob::new(".github/workflows/**/*.yml", false).unwrap()]);
        assert_eq!(wf, vec![".github/workflows/ci.yml"]);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_stay_inside_the_root() {
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("secret.ts"), "x").unwrap();
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("src")).unwrap();
        fs::write(d.path().join("src/a.ts"), "x").unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret.ts"), d.path().join("src/out.ts"))
            .unwrap();
        std::os::unix::fs::symlink(d.path().join("src/a.ts"), d.path().join("src/in.ts")).unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join("linked")).unwrap();
        let files = walk_files(d.path(), &set());
        assert_eq!(files, vec!["src/a.ts", "src/in.ts"]);
    }
}
