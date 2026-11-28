// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Solidity project analyzer (spec 5.10): runs C2's lints over a
//! project's contracts and hands each diagnostic to the scanner as a
//! candidate. Never fails a scan: a file whose imports cannot be resolved
//! gets the syntax-level lints, a file that cannot be parsed gets none, and
//! both are reported in the notes. Reads nothing outside the scanned
//! directory, whatever the files in it say.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::registry::{MatcherGate, NoiseTier, ProjectAnalyzer};

use crate::host::config::lint::Severity;
use crate::project::project_root;
use crate::run::Output;
use crate::sol::SolLint;
use crate::worker::{Request, perform};

/// The prefix of every slug the analyzer produces.
pub const PREFIX: &str = "sol-";

/// High, medium and low; informational, gas and code-size lints are off by
/// default (`[sol] severities` in `audit.toml`).
pub const DEFAULT_SEVERITIES: &[&str] = &["high", "med", "low"];

static GATE: MatcherGate =
    MatcherGate { tech: &["solidity"], sentinel_files: &[], sentinel_contains: None };

pub struct SolAnalyzer {
    severities: Vec<String>,
    /// The executable that serves a run in a process of its own.
    worker: Option<PathBuf>,
    notes: Mutex<Vec<String>>,
}

impl SolAnalyzer {
    /// `severities` as written in `audit.toml`: `high`, `med`, `low`,
    /// `info`, `gas`, `code-size`.
    pub fn new(severities: &[String]) -> Result<SolAnalyzer, String> {
        for s in severities {
            s.parse::<Severity>().map_err(|_| format!("unknown Solidity severity `{s}`"))?;
        }
        Ok(SolAnalyzer {
            severities: severities.to_vec(),
            worker: None,
            notes: Mutex::new(Vec::new()),
        })
    }

    /// Runs each lint run in a process of `executable`, which must serve
    /// [`crate::worker::ARGUMENT`], so that a run that dies or does not end
    /// costs its own files and not the scan. Without it runs are in-process.
    pub fn with_worker(mut self, executable: Option<PathBuf>) -> SolAnalyzer {
        self.worker = executable;
        self
    }
}

impl Default for SolAnalyzer {
    fn default() -> Self {
        let severities: Vec<String> = DEFAULT_SEVERITIES.iter().map(|s| (*s).to_owned()).collect();
        SolAnalyzer::new(&severities).expect("the default severities parse")
    }
}

/// The lint a slug names, when it is one of the analyzer's.
fn lint_of(slug: &str) -> Option<SolLint> {
    slug.strip_prefix(PREFIX)?.parse().ok()
}

impl ProjectAnalyzer for SolAnalyzer {
    fn id(&self) -> &'static str {
        "sol"
    }

    fn requires(&self) -> &MatcherGate {
        &GATE
    }

    fn analyze(&self, root: &Path, files: &[PathBuf]) -> Vec<(PathBuf, CandidateMatch)> {
        let mut notes = Vec::new();
        let mut out = Vec::new();
        // Every path below is under the canonical root, so a file reached
        // through a symbolic link is recognised for what it is.
        let root = &root.canonicalize().unwrap_or_else(|_| root.to_owned());
        if !self.severities.is_empty() {
            // One run per project: a directory with its own `foundry.toml`.
            let mut projects: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
            let mut dependencies: Vec<&PathBuf> = Vec::new();
            for rel in files.iter().filter(|f| f.extension().is_some_and(|e| e == "sol")) {
                // Dependencies are read when imported, not linted.
                match project_root(root, rel) {
                    Some(project) => projects.entry(project).or_default().push(rel.clone()),
                    None => dependencies.push(rel),
                }
            }
            if !dependencies.is_empty() {
                // Said every time: the directories come from the scanned
                // repository's own configuration.
                notes.push(format!(
                    "{} Solidity file(s) are under a library directory and were not linted: {}",
                    dependencies.len(),
                    shown(&dependencies)
                ));
            }
            for (project, rels) in projects {
                analyze_project(self, root, &project, &rels, &mut out, &mut notes);
            }
        }
        *self.notes.lock().unwrap_or_else(|e| e.into_inner()) = notes;
        out
    }

    fn noise_tier(&self, slug: &str) -> Option<NoiseTier> {
        Some(match lint_of(slug)?.severity() {
            Severity::High => NoiseTier::Precise,
            Severity::Med | Severity::Low => NoiseTier::Normal,
            Severity::Info | Severity::Gas | Severity::CodeSize => NoiseTier::Noisy,
        })
    }

    fn fails_scan(&self, slug: &str) -> bool {
        lint_of(slug).is_some_and(|l| l.severity() == Severity::High)
    }

    fn notes(&self) -> Vec<String> {
        self.notes.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The first few of a list of files, for a note.
fn shown(files: &[&PathBuf]) -> String {
    let names: Vec<String> = files.iter().take(5).map(|f| f.display().to_string()).collect();
    let more =
        if files.len() > 5 { format!(", and {} more", files.len() - 5) } else { String::new() };
    format!("{}{more}", names.join(", "))
}

/// A lint run that cannot take the scan down with it: in a process of
/// its own when there is a worker, else behind a panic guard.
fn guarded(worker: Option<&Path>, request: &Request) -> Output {
    match worker {
        Some(executable) => crate::worker::request(executable, request),
        None => catch_unwind(AssertUnwindSafe(|| perform(request))).unwrap_or_else(|_| Output {
            json: Vec::new(),
            error: Some("the analysis stopped unexpectedly".to_owned()),
        }),
    }
}

/// Lints the request's files together; when that fails, each half on its
/// own, down to the single files that cannot be analysed in full. One file
/// with a missing import stops a whole run, and running every file alone
/// would read their common imports once per file.
fn lint_groups<'a>(
    worker: Option<&Path>,
    base: &Request,
    files: &[&'a PathBuf],
    full: &mut Vec<Output>,
    partial: &mut Vec<&'a PathBuf>,
) {
    let files_abs = files.iter().map(|rel| base.root.join(rel)).collect();
    let output = guarded(worker, &Request { files: files_abs, ..base.clone() });
    if output.error.is_none() {
        full.push(output);
    } else if let [file] = files {
        partial.push(file);
    } else {
        let (left, right) = files.split_at(files.len() / 2);
        lint_groups(worker, base, left, full, partial);
        lint_groups(worker, base, right, full, partial);
    }
}

fn analyze_project(
    analyzer: &SolAnalyzer,
    root: &Path,
    project_root: &Path,
    rels: &[PathBuf],
    out: &mut Vec<(PathBuf, CandidateMatch)>,
    notes: &mut Vec<String>,
) {
    // What is linted is the file a path leads to. A path that leads out of
    // the scanned directory is not read.
    let mut listed: BTreeMap<PathBuf, Vec<&PathBuf>> = BTreeMap::new();
    let mut outside: Vec<&PathBuf> = Vec::new();
    for rel in rels {
        match root
            .join(rel)
            .canonicalize()
            .ok()
            .and_then(|p| Some(p.strip_prefix(root).ok()?.to_owned()))
        {
            Some(real) => listed.entry(real).or_default().push(rel),
            None => outside.push(rel),
        }
    }
    if !outside.is_empty() {
        notes.push(format!(
            "{} Solidity file(s) lead outside the scanned directory and were not read: {}",
            outside.len(),
            shown(&outside)
        ));
    }
    let targets: Vec<&PathBuf> = listed.keys().collect();
    if targets.is_empty() {
        return;
    }
    let worker = analyzer.worker.as_deref();
    let base = Request {
        root: root.to_owned(),
        project: project_root.to_owned(),
        files: Vec::new(),
        severities: analyzer.severities.clone(),
        syntax: false,
    };
    let abs = |rel: &PathBuf| root.join(rel);

    let mut full: Vec<Output> = Vec::new();
    let mut partial: Vec<&PathBuf> = Vec::new();
    lint_groups(worker, &base, &targets, &mut full, &mut partial);
    let mut parsed: BTreeSet<&PathBuf> = BTreeSet::new();
    // Each file on its own again: one that does not parse must not take
    // the others' results with it.
    for rel in &partial {
        let syntax =
            guarded(worker, &Request { files: vec![abs(rel)], syntax: true, ..base.clone() });
        if syntax.error.is_none() {
            parsed.insert(rel);
            full.push(syntax);
        }
    }

    let mut sources: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for output in &full {
        for (real, candidate) in candidates(root, &output.json, &mut sources) {
            // Under every listed path that leads to the file.
            for rel in listed.get(&real).into_iter().flatten() {
                let key = ((*rel).clone(), candidate.vuln_slug.clone(), lines_key(&candidate));
                if seen.insert((key, candidate.matched_pattern.clone())) {
                    out.push(((*rel).clone(), candidate.clone()));
                }
            }
        }
    }

    let names = |files: Vec<&PathBuf>| -> Vec<&PathBuf> {
        files.into_iter().flat_map(|real| listed[real].iter().copied()).collect()
    };
    let syntax_only = names(partial.iter().copied().filter(|r| parsed.contains(r)).collect());
    if !syntax_only.is_empty() {
        notes.push(format!(
            "{} Solidity file(s) could not be analysed in full (an import that does not \
             resolve, or an error in the analysis); only the syntax-level lints ran on them, \
             so lints that need the whole program are missing: {}",
            syntax_only.len(),
            shown(&syntax_only)
        ));
    }
    let skipped = names(partial.iter().copied().filter(|r| !parsed.contains(r)).collect());
    if !skipped.is_empty() {
        notes.push(format!(
            "{} Solidity file(s) could not be read or parsed and were not linted: {}",
            skipped.len(),
            shown(&skipped)
        ));
    }
    let mut suppressions = 0;
    for rel in &targets {
        let text = sources.entry((*rel).clone()).or_insert_with(|| read(&abs(rel)));
        suppressions += text.as_deref().map_or(0, suppression_comments);
    }
    if suppressions > 0 {
        notes.push(format!("{suppressions} inline lint suppression comment(s) were honoured"));
    }
}

fn read(path: &Path) -> Option<String> {
    crate::run::read_capped(path, crate::run::MAX_SOURCE_BYTES)
        .ok()
        .map(|b| String::from_utf8_lossy(&b).replace("\r\n", "\n"))
}

fn lines_key(c: &CandidateMatch) -> String {
    c.line_numbers.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")
}

/// Comments that switch a lint off, in C2's own syntax.
fn suppression_comments(text: &str) -> usize {
    const MARKER: &str = concat!("forge", "-lint:");
    text.lines()
        .filter(|line| {
            line.split_once("//")
                .map(|(_, c)| c)
                .or_else(|| line.split_once("/*").map(|(_, c)| c))
                .is_some_and(|c| {
                    c.trim_start()
                        .strip_prefix(MARKER)
                        .is_some_and(|r| r.trim_start().starts_with("disable"))
                })
        })
        .count()
}

/// The lint diagnostics in C2's JSON output, one candidate each: the slug
/// is the lint ID with the prefix, the pattern is its message, the lines
/// are those of its primary span.
fn candidates(
    root: &Path,
    json: &[u8],
    sources: &mut BTreeMap<PathBuf, Option<String>>,
) -> Vec<(PathBuf, CandidateMatch)> {
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(json).lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        let Some(id) = v["code"]["code"].as_str().filter(|id| id.parse::<SolLint>().is_ok()) else {
            continue;
        };
        let Some(spans) = v["spans"].as_array() else { continue };
        let Some(span) =
            spans.iter().find(|s| s["is_primary"].as_bool() == Some(true)).or(spans.first())
        else {
            continue;
        };
        let (Some(file), Some(start)) = (span["file_name"].as_str(), span["line_start"].as_u64())
        else {
            continue;
        };
        let Some(rel) = relative(root, Path::new(file)) else { continue };
        let Ok(start) = u32::try_from(start) else { continue };
        let end = span["line_end"].as_u64().and_then(|e| u32::try_from(e).ok()).unwrap_or(start);
        // A lint that marks a whole block is anchored to its first lines.
        let lines: Vec<u32> = (start..=end.max(start)).take(20).collect();
        let text = sources.entry(rel.clone()).or_insert_with(|| read(&root.join(&rel)));
        let snippet = text.as_deref().map(|t| snippet(t, start)).unwrap_or_default();
        let message = v["message"].as_str().unwrap_or(id);
        out.push((rel, CandidateMatch::new(&format!("{PREFIX}{id}"), &lines, snippet, message)));
    }
    out
}

/// A diagnostic's file as a root-relative path. C1 names files relative to
/// the working directory when it can, and loads them by canonical path.
fn relative(root: &Path, file: &Path) -> Option<PathBuf> {
    let file = std::path::absolute(file).ok()?;
    if let Ok(rel) = file.strip_prefix(root) {
        return Some(rel.to_owned());
    }
    let canonical = root.canonicalize().ok()?;
    file.strip_prefix(&canonical).map(Path::to_owned).ok()
}

/// The line (1-based) with two lines either side, as the matchers cut it.
fn snippet(text: &str, line: u32) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let i = (line as usize).saturating_sub(1).min(lines.len().saturating_sub(1));
    lines[i.saturating_sub(2)..(i + 3).min(lines.len())].join("\n")
}
