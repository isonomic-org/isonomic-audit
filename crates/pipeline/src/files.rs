// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The file list for `process` direct mode: port of R1's
//! `file-sources.ts`. Exactly one source; paths come back POSIX and
//! root-relative, deduplicated, existing files only, and (unless
//! `no_ignore`) without what the scanner's IGNORE_DIRS and data globs
//! drop. Git runs through the hardened runner.

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use isonomic_audit_agent::tools::hardened_git;
use isonomic_audit_scanner::glob::{Glob, brace_expand};
use isonomic_audit_scanner::scan::data_ignore_globs;
use isonomic_audit_scanner::walk::IGNORE_DIRS;

const GIT_TIMEOUT: Duration = Duration::from_secs(30);
const GIT_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileSources {
    /// A ref or range for `git diff`.
    pub diff: Option<String>,
    pub diff_staged: bool,
    pub diff_working: bool,
    pub files: Vec<String>,
    /// A path, or `-` for stdin.
    pub files_from: Option<String>,
    pub no_ignore: bool,
}

impl FileSources {
    /// The flags given, in R1's order.
    pub fn given(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.diff.is_some() {
            v.push("--diff");
        }
        if self.diff_staged {
            v.push("--diff-staged");
        }
        if self.diff_working {
            v.push("--diff-working");
        }
        if !self.files.is_empty() {
            v.push("--files");
        }
        if self.files_from.is_some() {
            v.push("--files-from");
        }
        v
    }

    pub fn is_direct(&self) -> bool {
        !self.given().is_empty()
    }

    /// What the change set is taken against, for a run over a diff.
    pub fn diff_base(&self) -> Option<DiffBase> {
        if let Some(d) = &self.diff {
            Some(DiffBase::Ref(d.clone()))
        } else if self.diff_staged {
            Some(DiffBase::Staged)
        } else if self.diff_working {
            Some(DiffBase::Working)
        } else {
            None
        }
    }
}

/// The base of a run over a diff (the pull request job): `--diff <ref>`,
/// `--diff-staged` or `--diff-working`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DiffBase {
    Ref(String),
    Staged,
    Working,
}

impl DiffBase {
    /// The arguments for `git diff` with line numbers and no context. The
    /// prefixes are given so that a repository's `diff.noprefix` or
    /// `diff.mnemonicPrefix` does not change them; paths are not quoted;
    /// renames are found as the file list finds them, so a pure rename has
    /// no changed lines.
    pub(crate) fn hunk_args(&self) -> Vec<String> {
        let mut args: Vec<String> = [
            "-c",
            "core.quotePath=false",
            "diff",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--no-relative",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--find-renames",
            "--diff-filter=AMRC",
        ]
        .map(str::to_owned)
        .to_vec();
        match self {
            DiffBase::Ref(r) => args.push(r.clone()),
            DiffBase::Staged => args.push("--cached".to_owned()),
            DiffBase::Working => {}
        }
        args.push("--".to_owned());
        args
    }

    /// The base as the prompt names it.
    pub(crate) fn describe(&self) -> String {
        match self {
            DiffBase::Ref(r) => format!("`{r}` (`git_show` with that revision, or the left side of a range, gives a file's earlier version)"),
            DiffBase::Staged => "the index, staged changes against `HEAD` (`git_show` with `HEAD` gives a file's earlier version)".to_owned(),
            DiffBase::Working => "the working tree against the index, untracked files included (`git_show` with `HEAD` gives a file's earlier version)".to_owned(),
        }
    }

    /// Runs `git diff` for the changed lines; at most [`GIT_LIMIT`] bytes
    /// of its output are read.
    pub fn hunks(&self, root: &Path) -> Result<String, String> {
        if let DiffBase::Ref(r) = self
            && r.starts_with('-')
        {
            return Err(format!("--diff: not a ref or range: {r}"));
        }
        let args = self.hunk_args();
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let abs = std::path::absolute(root).map_err(|e| e.to_string())?;
        hardened_git(&abs, &refs, GIT_TIMEOUT, GIT_LIMIT)
            .map_err(|e| format!("git diff for the changed lines failed: {e}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedFiles {
    pub file_paths: Vec<String>,
    /// Such as `git-diff:origin/main` or `files:cli`.
    pub source_label: String,
}

fn git_names(root: &Path, args: &[&str]) -> Result<Vec<String>, String> {
    let out = hardened_git(root, args, GIT_TIMEOUT, GIT_LIMIT)
        .map_err(|e| format!("git {} failed: {e}", args.join(" ")))?;
    Ok(out.split('\n').filter(|l| !l.is_empty()).map(str::to_owned).collect())
}

fn read_lines(p: &str) -> Result<Vec<String>, String> {
    let text = if p == "-" {
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("Could not read file list from stdin: {e}"))?;
        s
    } else {
        if !Path::new(p).exists() {
            return Err(format!("--files-from: file not found: {p}"));
        }
        std::fs::read_to_string(p).map_err(|e| format!("--files-from: {p}: {e}"))?
    };
    Ok(text.split('\n').map(str::to_owned).collect())
}

fn ignore_globs(root: &Path, data_root: &Path) -> Vec<Glob> {
    IGNORE_DIRS
        .iter()
        .map(|s| (*s).to_owned())
        .chain(data_ignore_globs(root, data_root))
        .flat_map(|p| brace_expand(&p))
        .filter_map(|p| Glob::new(&p, true).ok())
        .collect()
}

/// R1's `resolveFiles`. `data_root` is the store's root, for the data
/// globs.
pub fn resolve_files(
    root: &Path,
    data_root: &Path,
    s: &FileSources,
) -> Result<ResolvedFiles, String> {
    let given = s.given();
    match given.len() {
        0 => return Err("resolveFiles: no source specified".to_owned()),
        1 => {}
        _ => {
            return Err(format!(
                "Conflicting file sources: {}. Pick exactly one.",
                given.join(", ")
            ));
        }
    }
    let abs_root = std::path::absolute(root).map_err(|e| e.to_string())?;
    let (raw, label) = if let Some(d) = &s.diff {
        // A leading dash would be read as an option.
        if d.starts_with('-') {
            return Err(format!("--diff: not a ref or range: {d}"));
        }
        (
            git_names(&abs_root, &["diff", "--name-only", "--diff-filter=AMRC", d, "--"])?,
            format!("git-diff:{d}"),
        )
    } else if s.diff_staged {
        (
            git_names(&abs_root, &["diff", "--name-only", "--diff-filter=AMRC", "--cached"])?,
            "git-diff:staged".to_owned(),
        )
    } else if s.diff_working {
        let mut v = git_names(&abs_root, &["diff", "--name-only", "--diff-filter=AMRC"])?;
        v.extend(git_names(&abs_root, &["ls-files", "--others", "--exclude-standard"])?);
        (v, "git-diff:working".to_owned())
    } else if !s.files.is_empty() {
        (s.files.clone(), "files:cli".to_owned())
    } else {
        let p = s.files_from.as_deref().unwrap_or("-");
        let label = if p == "-" { "stdin" } else { p };
        (read_lines(p)?, format!("files-from:{label}"))
    };

    let globs = if s.no_ignore { Vec::new() } else { ignore_globs(&abs_root, data_root) };
    let real_root = abs_root.canonicalize().unwrap_or_else(|_| abs_root.clone());
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let Some(rel) = normalize(&entry, &abs_root) else { continue };
        if out.contains(&rel) {
            continue;
        }
        let abs = abs_root.join(&rel);
        if !abs.is_file() {
            continue;
        }
        // A symlink that leads out of the root is not read (Isonomic change).
        match abs.canonicalize() {
            Ok(real) if real.starts_with(&real_root) => {}
            _ => continue,
        }
        if globs.iter().any(|g| g.is_match(&rel)) {
            continue;
        }
        out.push(rel);
    }
    Ok(ResolvedFiles { file_paths: out, source_label: label })
}

/// One entry as a root-relative POSIX path, or `None` when it is empty
/// or leaves the root.
fn normalize(entry: &str, abs_root: &Path) -> Option<String> {
    let t = entry.trim();
    if t.is_empty() {
        return None;
    }
    let mut rel = t.replace('\\', "/");
    if let Some(r) = rel.strip_prefix("./") {
        rel = r.to_owned();
    }
    if Path::new(&rel).is_absolute() {
        let abs = lexical(Path::new(&rel));
        let r = abs.strip_prefix(abs_root).ok()?;
        rel = r.to_string_lossy().replace('\\', "/");
    }
    if rel == ".." || rel.starts_with("../") || rel.is_empty() {
        return None;
    }
    // R1 joins and checks existence; an inner `..` must not climb out.
    let joined = lexical(&abs_root.join(&rel));
    if !joined.starts_with(abs_root) {
        return None;
    }
    Some(joined.strip_prefix(abs_root).ok()?.to_string_lossy().replace('\\', "/"))
}

fn lexical(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_entries() {
        let root = Path::new("/r");
        for (e, want) in [
            ("src/a.ts", Some("src/a.ts")),
            ("./src/a.ts", Some("src/a.ts")),
            ("  src\\a.ts ", Some("src/a.ts")),
            ("/r/src/a.ts", Some("src/a.ts")),
            ("/elsewhere/a.ts", None),
            ("../a.ts", None),
            ("src/../../a.ts", None),
            ("src/x/../a.ts", Some("src/a.ts")),
            ("", None),
        ] {
            assert_eq!(normalize(e, root).as_deref(), want, "{e:?}");
        }
    }

    #[test]
    fn one_source_only() {
        let s = FileSources { diff_staged: true, files: vec!["a".into()], ..Default::default() };
        let e = resolve_files(Path::new("."), Path::new("data"), &s).unwrap_err();
        assert_eq!(e, "Conflicting file sources: --diff-staged, --files. Pick exactly one.");
        assert!(resolve_files(Path::new("."), Path::new("d"), &FileSources::default()).is_err());
    }
}
