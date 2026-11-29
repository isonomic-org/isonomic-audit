// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The Solidity project analyzer (spec 5.10): runs C2's lints over a
//! project's contracts and hands each diagnostic to the scanner as a
//! candidate. Never fails a scan: a file whose imports cannot be resolved
//! gets the syntax-level lints, a file that cannot be parsed gets none, and
//! both are reported in the notes, as are files that take too long and
//! files not reached in the time allowed. What does fail a scan is a lint
//! run that cannot be started at all. Reads nothing outside the scanned
//! directory, whatever the files in it say.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use isonomic_audit_core::CandidateMatch;
use isonomic_audit_core::registry::{MatcherGate, NoiseTier, ProjectAnalyzer};

use crate::host::config::lint::Severity;
use crate::project::project_root;
use crate::run::Output;
use crate::sol::SolLint;
use crate::worker::{Ended, Limits, Request, perform};

/// The prefix of every slug the analyzer produces.
pub const PREFIX: &str = "sol-";

/// High, medium and low; informational, gas and code-size lints are off by
/// default (`[sol] severities` in `audit.toml`).
pub const DEFAULT_SEVERITIES: &[&str] = &["high", "med", "low"];

/// The longest the analyzer works on one scan, over all its projects
/// (`[sol] timeBudgetSeconds`): five runs at their time limit. Files not
/// reached by then are not linted and are named in the notes.
pub const TIME_BUDGET: Duration = Duration::from_secs(600);

static GATE: MatcherGate =
    MatcherGate { tech: &["solidity"], sentinel_files: &[], sentinel_contains: None };

pub struct SolAnalyzer {
    severities: Vec<String>,
    /// The executable that serves a run in a process of its own.
    worker: Option<PathBuf>,
    limits: Limits,
    budget: Duration,
    notes: Mutex<Vec<String>>,
    error: Mutex<Option<String>>,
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
            limits: Limits::default(),
            budget: TIME_BUDGET,
            notes: Mutex::new(Vec::new()),
            error: Mutex::new(None),
        })
    }

    /// Runs each lint run in a process of `executable`, which must serve
    /// [`crate::worker::ARGUMENT`], so that a run that dies or does not end
    /// costs its own files and not the scan. Without it runs are in-process.
    pub fn with_worker(mut self, executable: Option<PathBuf>) -> SolAnalyzer {
        self.worker = executable;
        self
    }

    /// What each run in a process of its own may take.
    pub fn with_limits(mut self, limits: Limits) -> SolAnalyzer {
        self.limits = limits;
        self
    }

    /// Replaces [`TIME_BUDGET`].
    pub fn with_time_budget(mut self, budget: Duration) -> SolAnalyzer {
        self.budget = budget;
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
        let mut runs = Runs {
            worker: self.worker.as_deref(),
            limits: self.limits,
            // A budget too large to add is no budget.
            deadline: Instant::now().checked_add(self.budget),
            error: None,
            timed_out: Vec::new(),
            over_memory: Vec::new(),
            unreached: Vec::new(),
        };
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
                analyze_project(self, &mut runs, root, &project, &rels, &mut out, &mut notes);
            }
        }
        if !runs.timed_out.is_empty() {
            notes.push(format!(
                "{} Solidity file(s) took longer than the time limit of one lint run ({} s) \
                 and were not linted: {}",
                runs.timed_out.len(),
                self.limits.time.as_secs(),
                shown(&runs.timed_out.iter().collect::<Vec<_>>())
            ));
        }
        if !runs.over_memory.is_empty() {
            let mib = self.limits.memory.unwrap_or_default() / (1024 * 1024);
            notes.push(format!(
                "{} Solidity file(s) took more than the memory limit of one lint run \
                 ({mib} MiB) and were not linted: {}",
                runs.over_memory.len(),
                shown(&runs.over_memory.iter().collect::<Vec<_>>())
            ));
        }
        if !runs.unreached.is_empty() && runs.error.is_none() {
            notes.push(format!(
                "{} Solidity file(s) were not reached in the time allowed for the Solidity \
                 analysis ({} s) and were not linted: {}",
                runs.unreached.len(),
                self.budget.as_secs(),
                shown(&runs.unreached.iter().collect::<Vec<_>>())
            ));
        }
        *self.notes.lock().unwrap_or_else(|e| e.into_inner()) = notes;
        *self.error.lock().unwrap_or_else(|e| e.into_inner()) = runs.error;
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

    fn error(&self) -> Option<String> {
        self.error.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The first few of a list of files, for a note.
fn shown(files: &[&PathBuf]) -> String {
    let names: Vec<String> = files.iter().take(5).map(|f| f.display().to_string()).collect();
    let more =
        if files.len() > 5 { format!(", and {} more", files.len() - 5) } else { String::new() };
    format!("{}{more}", names.join(", "))
}

/// The lint runs of one `analyze` call, against its time budget.
struct Runs<'a> {
    worker: Option<&'a Path>,
    limits: Limits,
    /// `None` is no budget.
    deadline: Option<Instant>,
    /// Why a run could not be started, once one could not: no run is
    /// tried after it, and the scan fails.
    error: Option<String>,
    /// Files, by their listed names, that took a run's whole time limit
    /// or more than its memory limit on their own, and files never run,
    /// over all projects.
    timed_out: Vec<PathBuf>,
    over_memory: Vec<PathBuf>,
    unreached: Vec<PathBuf>,
}

impl Runs<'_> {
    /// A lint run that cannot take the scan down with it: in a process of
    /// its own when there is a worker, else behind a panic guard; not run
    /// once the budget is spent or a run could not be started.
    fn run(&mut self, request: &Request) -> Ended {
        let left =
            self.deadline.map_or(self.limits.time, |d| d.saturating_duration_since(Instant::now()));
        if self.error.is_some() || left.is_zero() {
            return Ended::NotReached;
        }
        let Some(executable) = self.worker else {
            return match catch_unwind(AssertUnwindSafe(|| perform(request))) {
                Ok(output) if output.error.is_none() => Ended::Done(output),
                Ok(_) => Ended::Failed,
                Err(_) => Ended::Stopped,
            };
        };
        let limits = Limits { time: self.limits.time.min(left), ..self.limits };
        match crate::worker::request(executable, request, &limits) {
            // Stopped by the budget, not by its own limit.
            Ended::TimedOut if limits.time < self.limits.time => Ended::NotReached,
            Ended::NotStarted => {
                self.error = Some(format!(
                    "the Solidity analysis could not be started: no lint run could be started \
                     from {}",
                    executable.display()
                ));
                Ended::NotStarted
            }
            ended => ended,
        }
    }
}

/// What the runs of one project came to.
#[derive(Default)]
struct Results<'a> {
    full: Vec<Output>,
    /// Files that cannot be analysed in full on their own.
    partial: Vec<&'a PathBuf>,
    timed_out: Vec<&'a PathBuf>,
    over_memory: Vec<&'a PathBuf>,
    unreached: Vec<&'a PathBuf>,
}

/// Lints the request's files together; when that fails, each half on its
/// own, down to the single files that cannot be analysed in full. One file
/// with a missing import stops a whole run, and running every file alone
/// would read their common imports once per file. The same holds for a
/// run that times out or goes over its memory limit, which may be the
/// group's size and not one file: a single file that does is not run
/// again, so it is timed out on its own once, and a slow file costs at
/// most log2 N + 1 runs at the limit, within the budget.
fn lint_groups<'a>(
    runs: &mut Runs,
    base: &Request,
    files: &[&'a PathBuf],
    results: &mut Results<'a>,
) {
    let files_abs = files.iter().map(|rel| base.root.join(rel)).collect();
    match runs.run(&Request { files: files_abs, ..base.clone() }) {
        Ended::Done(output) => results.full.push(output),
        Ended::NotReached | Ended::NotStarted => results.unreached.extend(files),
        Ended::TimedOut if files.len() == 1 => results.timed_out.extend(files),
        Ended::OverMemory if files.len() == 1 => results.over_memory.extend(files),
        Ended::Failed | Ended::Stopped if files.len() == 1 => results.partial.extend(files),
        Ended::TimedOut | Ended::OverMemory | Ended::Failed | Ended::Stopped => {
            let (left, right) = files.split_at(files.len() / 2);
            lint_groups(runs, base, left, results);
            lint_groups(runs, base, right, results);
        }
    }
}

fn analyze_project(
    analyzer: &SolAnalyzer,
    runs: &mut Runs,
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
    let base = Request {
        root: root.to_owned(),
        project: project_root.to_owned(),
        files: Vec::new(),
        severities: analyzer.severities.clone(),
        syntax: false,
        memory_limit: None,
    };
    let abs = |rel: &PathBuf| root.join(rel);

    let mut results = Results::default();
    lint_groups(runs, &base, &targets, &mut results);
    let Results { mut full, partial, mut timed_out, mut over_memory, mut unreached } = results;
    let (mut syntax_only, mut skipped) = (Vec::new(), Vec::new());
    // Each file on its own again: one that does not parse must not take
    // the others' results with it.
    for rel in partial {
        match runs.run(&Request { files: vec![abs(rel)], syntax: true, ..base.clone() }) {
            Ended::Done(syntax) => {
                syntax_only.push(rel);
                full.push(syntax);
            }
            Ended::NotReached | Ended::NotStarted => unreached.push(rel),
            Ended::TimedOut => timed_out.push(rel),
            Ended::OverMemory => over_memory.push(rel),
            Ended::Failed | Ended::Stopped => skipped.push(rel),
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
    runs.timed_out.extend(names(timed_out).into_iter().cloned());
    runs.over_memory.extend(names(over_memory).into_iter().cloned());
    runs.unreached.extend(names(unreached).into_iter().cloned());
    let syntax_only = names(syntax_only);
    if !syntax_only.is_empty() {
        notes.push(format!(
            "{} Solidity file(s) could not be analysed in full (an import that does not \
             resolve, or an error in the analysis); only the syntax-level lints ran on them, \
             so lints that need the whole program are missing: {}",
            syntax_only.len(),
            shown(&syntax_only)
        ));
    }
    let skipped = names(skipped);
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
