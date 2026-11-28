// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Solidity project analyzer (spec 5.10): runs C2's lints over a
//! project's contracts and hands each diagnostic to the scanner as a
//! candidate. Never fails a scan: a file whose imports cannot be resolved
//! gets the syntax-level lints, a file that cannot be parsed gets none, and
//! both are reported in the notes.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::registry::{MatcherGate, NoiseTier, ProjectAnalyzer};

use crate::host::compilers::ProjectPathsConfig;
use crate::host::config::lint::Severity;
use crate::project::{Project, project_root};
use crate::run::{Options, Output, lint, lint_syntax};
use crate::sol::SolLint;

/// The prefix of every slug the analyzer produces.
pub const PREFIX: &str = "sol-";

/// High, medium and low; informational, gas and code-size lints are off by
/// default (`[sol] severities` in `audit.toml`).
pub const DEFAULT_SEVERITIES: &[&str] = &["high", "med", "low"];

static GATE: MatcherGate =
    MatcherGate { tech: &["solidity"], sentinel_files: &[], sentinel_contains: None };

pub struct SolAnalyzer {
    severities: Vec<Severity>,
    notes: Mutex<Vec<String>>,
}

impl SolAnalyzer {
    /// `severities` as written in `audit.toml`: `high`, `med`, `low`,
    /// `info`, `gas`, `code-size`.
    pub fn new(severities: &[String]) -> Result<SolAnalyzer, String> {
        let severities = severities
            .iter()
            .map(|s| s.parse::<Severity>().map_err(|_| format!("unknown Solidity severity `{s}`")))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(SolAnalyzer { severities, notes: Mutex::new(Vec::new()) })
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
        if !self.severities.is_empty() {
            // One run per project: a directory with its own `foundry.toml`.
            let mut projects: BTreeMap<PathBuf, Vec<PathBuf>> = BTreeMap::new();
            for rel in files.iter().filter(|f| f.extension().is_some_and(|e| e == "sol")) {
                // Dependencies are read when imported, not linted.
                if let Some(project) = project_root(root, rel) {
                    projects.entry(project).or_default().push(rel.clone());
                }
            }
            for (project, rels) in projects {
                analyze_project(root, &project, &rels, &self.severities, &mut out, &mut notes);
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

/// A lint run that cannot take the scan down with it.
fn guarded(run: impl FnOnce() -> Output) -> Output {
    catch_unwind(AssertUnwindSafe(run)).unwrap_or_else(|_| Output {
        json: Vec::new(),
        error: Some("the analysis stopped unexpectedly".to_owned()),
    })
}

fn analyze_project(
    root: &Path,
    project_root: &Path,
    rels: &[PathBuf],
    severities: &[Severity],
    out: &mut Vec<(PathBuf, CandidateMatch)>,
    notes: &mut Vec<String>,
) {
    let project = Project::read(project_root);
    let in_project = |rel: &Path| root.join(rel).strip_prefix(project_root).map(Path::to_owned);
    // Dependencies are read when imported, not linted.
    let targets: Vec<&PathBuf> =
        rels.iter().filter(|rel| in_project(rel).is_ok_and(|p| !project.is_library(&p))).collect();
    if targets.is_empty() {
        return;
    }
    let mut options = Options::new(project_root.to_owned());
    options.paths =
        ProjectPathsConfig::new(project_root.to_owned(), &project.test, &project.script);
    options.remappings = project.import_remappings();
    options.include_paths = project.include_paths();
    options.severity = Some(severities.to_vec());
    let abs = |rel: &PathBuf| root.join(rel);

    let all: Vec<PathBuf> = targets.iter().map(|r| abs(r)).collect();
    let mut full: Vec<Output> = Vec::new();
    let mut unresolved: Vec<&PathBuf> = Vec::new();
    let together = guarded(|| lint(&all, &options));
    if together.error.is_none() {
        full.push(together);
    } else {
        // One file with a missing import stops a run, so each file gets
        // its own; the ones that still fail fall back to syntax.
        for rel in &targets {
            let alone = guarded(|| lint(&[abs(rel)], &options));
            if alone.error.is_none() { full.push(alone) } else { unresolved.push(rel) }
        }
    }
    let mut parsed: BTreeSet<&PathBuf> = BTreeSet::new();
    if !unresolved.is_empty() {
        // Each file on its own again: one that does not parse must not
        // take the others' results with it.
        for rel in &unresolved {
            let syntax = guarded(|| lint_syntax(&[abs(rel)], &options));
            if syntax.error.is_none() {
                parsed.insert(rel);
                full.push(syntax);
            }
        }
    }

    let wanted: BTreeSet<&PathBuf> = targets.iter().copied().collect();
    let mut sources: BTreeMap<PathBuf, Option<String>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for output in &full {
        for (rel, candidate) in candidates(root, &output.json, &mut sources) {
            let key = (rel.clone(), candidate.vuln_slug.clone(), lines_key(&candidate));
            if wanted.contains(&rel) && seen.insert((key, candidate.matched_pattern.clone())) {
                out.push((rel, candidate));
            }
        }
    }

    let shown = |files: Vec<&&PathBuf>| {
        let names: Vec<String> = files.iter().take(5).map(|f| f.display().to_string()).collect();
        let more =
            if files.len() > 5 { format!(", and {} more", files.len() - 5) } else { String::new() };
        format!("{}{more}", names.join(", "))
    };
    let syntax_only: Vec<&&PathBuf> = unresolved.iter().filter(|r| parsed.contains(*r)).collect();
    if !syntax_only.is_empty() {
        notes.push(format!(
            "{} Solidity file(s) import something that could not be resolved; only the \
             syntax-level lints ran on them: {}",
            syntax_only.len(),
            shown(syntax_only)
        ));
    }
    let skipped: Vec<&&PathBuf> = unresolved.iter().filter(|r| !parsed.contains(*r)).collect();
    if !skipped.is_empty() {
        notes.push(format!(
            "{} Solidity file(s) could not be parsed and were not linted: {}",
            skipped.len(),
            shown(skipped)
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
    std::fs::read(path).ok().map(|b| String::from_utf8_lossy(&b).replace("\r\n", "\n"))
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
