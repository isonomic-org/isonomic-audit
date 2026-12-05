// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `scan`: port of R1's `commands/scan.ts`.

use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use isonomic_audit_core::registry::{Matcher, ProjectAnalyzer};
use isonomic_audit_scanner::declarative::load_project_matchers;
use isonomic_audit_scanner::matchers::builtin;
use isonomic_audit_scanner::scan::{ScanParams, ScanProgress, merge_matchers, scan};

use crate::style::{BOLD, CYAN, DIM, GREEN, RESET, YELLOW, pad, to_fixed, tty};
use crate::workspace::Workspace;

/// Built-ins, then the project's declarative matchers, filtered by the
/// config's `matchers.only` / `matchers.exclude`.
pub fn registry(ws: &Workspace, root: &std::path::Path) -> Result<Vec<Arc<dyn Matcher>>> {
    let builtins = builtin();
    let taken: HashSet<String> = builtins.iter().map(|m| m.slug().to_owned()).collect();
    let project = load_project_matchers(root, &taken)?;
    let all = merge_matchers(&[&builtins, &project]);
    Ok(match &ws.config {
        Some(c) => all.into_iter().filter(|m| c.config.matchers.allows(m.slug())).collect(),
        None => all,
    })
}

/// The whole-project analyzers (spec 5.10), filtered by ID like matchers.
pub fn analyzers(ws: &Workspace) -> Result<Vec<Arc<dyn ProjectAnalyzer>>> {
    let config = ws.config.as_ref().map(|c| &c.config);
    let sol = match config.and_then(|c| c.sol.severities.as_ref()) {
        Some(severities) => isonomic_audit_sol::analyzer::SolAnalyzer::new(severities)
            .map_err(anyhow::Error::msg)?,
        None => isonomic_audit_sol::analyzer::SolAnalyzer::default(),
    }
    .with_worker(std::env::current_exe().ok());
    let sol_config = config.map(|c| &c.sol);
    let sol = match sol_config.and_then(|c| c.time_budget_seconds) {
        Some(0) => {
            return Err(anyhow::anyhow!(
                "[sol] timeBudgetSeconds must be at least 1; to skip Solidity linting, \
                 exclude the `sol` analyzer in [matchers]"
            ));
        }
        Some(seconds) => sol.with_time_budget(std::time::Duration::from_secs(seconds)),
        None => sol,
    };
    let sol = match sol_config.and_then(|c| c.memory_limit_mib) {
        Some(mib) => sol.with_limits(isonomic_audit_sol::worker::Limits {
            memory: (mib > 0).then(|| mib.saturating_mul(1024 * 1024)),
            ..Default::default()
        }),
        None => sol,
    };
    let mut rs =
        isonomic_audit_rs::analyzer::RsAnalyzer::new().with_worker(std::env::current_exe().ok());
    let mut supply = isonomic_audit_supply::analyzer::SupplyAnalyzer::new();
    // The advisory snapshot, when there is one, is all the advisory data a
    // scan reads; one that fails its checks stops the scan.
    let wants_advisories =
        config.is_none_or(|c| c.matchers.allows("rs") || c.matchers.allows("supply"));
    if wants_advisories
        && let Some(snapshot) = isonomic_audit_supply::snapshot::from_env()
            .map_err(|e| anyhow::anyhow!("advisory snapshot rejected: {e}"))?
    {
        rs = rs.with_advisory_files(snapshot.crate_files.clone());
        supply = supply.with_snapshot(&snapshot);
    }
    let all: Vec<Arc<dyn ProjectAnalyzer>> = vec![Arc::new(sol), Arc::new(rs), Arc::new(supply)];
    Ok(all.into_iter().filter(|a| config.is_none_or(|c| c.matchers.allows(a.id()))).collect())
}

/// What the analyzers skipped, for the end of a scan's output.
pub fn print_notes(notes: &[String]) {
    if !notes.is_empty() {
        eprintln!();
        eprintln!("{}Analyzer notes{}", BOLD(), RESET());
        for note in notes {
            eprintln!("  {}{note}{}", DIM(), RESET());
        }
    }
}

#[derive(Default)]
struct Progress {
    past_globbing: bool,
    matcher_total: usize,
    matcher_idx: usize,
    current: String,
    last_render: Option<Instant>,
    last_milestone: i64,
    hits_by_slug: Vec<(String, usize)>,
    hits_by_file: HashMap<String, usize>,
    file_order: Vec<String>,
    files_with_matches: usize,
    total_matches: usize,
}

impl Progress {
    fn render(&mut self, force: bool) {
        if !self.past_globbing || self.matcher_total == 0 {
            return;
        }
        let n = self.total_matches;
        let s = if n == 1 { "" } else { "s" };
        let ratio = (self.matcher_idx as f64 / self.matcher_total as f64).min(1.0);
        if tty() {
            let now = Instant::now();
            if !force && self.last_render.is_some_and(|t| now.duration_since(t).as_millis() < 50) {
                return;
            }
            self.last_render = Some(now);
            let width = 24;
            let filled = (ratio * width as f64).round() as usize;
            let bar = "█".repeat(filled) + &"░".repeat(width - filled);
            let pct = format!("{:>3}", (ratio * 100.0).round() as u32);
            let slug = if self.current.is_empty() {
                String::new()
            } else {
                format!(" {}{}{}", DIM(), self.current, RESET())
            };
            eprint!(
                "\r  {}{bar}{} {pct}% {}({}/{} matchers, {n} hit{s}){}{slug}\x1b[K",
                BOLD(),
                RESET(),
                DIM(),
                self.matcher_idx,
                self.matcher_total,
                RESET()
            );
            let _ = std::io::stderr().flush();
        } else {
            let quartile = ((ratio * 4.0).floor() as i64).min(4);
            if force || quartile > self.last_milestone {
                self.last_milestone = quartile;
                eprintln!(
                    "{}  Progress {}/{} matchers — {n} hit{s} so far{}",
                    DIM(),
                    self.matcher_idx,
                    self.matcher_total,
                    RESET()
                );
            }
        }
    }

    fn on(&mut self, p: ScanProgress) {
        let slug = match &p {
            ScanProgress::MatcherStarted { slug, .. } | ScanProgress::MatcherDone { slug, .. } => {
                Some(slug.as_str())
            }
            ScanProgress::FileScanned { .. } => None,
        };
        if slug == Some("glob") {
            if let ScanProgress::MatcherStarted { message, .. } = &p
                && let Some((done, total)) = glob_counts(message)
            {
                if tty() {
                    eprint!("\r{}  Discovering files… {done}/{total}{}\x1b[K", DIM(), RESET());
                    let _ = std::io::stderr().flush();
                } else if done == 1 || done == total {
                    eprintln!("{}  Discovering files… {done}/{total}{}", DIM(), RESET());
                }
            }
            return;
        }
        if !self.past_globbing {
            self.past_globbing = true;
            if tty() {
                eprint!("\r\x1b[K");
            } else {
                eprintln!("{}  Running matchers…{}", DIM(), RESET());
            }
        }
        match p {
            ScanProgress::MatcherStarted { slug, index, total, .. } => {
                if let Some(t) = total
                    && self.matcher_total == 0
                {
                    self.matcher_total = t;
                }
                if let Some(i) = index {
                    self.matcher_idx = i;
                }
                self.current = slug;
                self.render(false);
            }
            ScanProgress::MatcherDone { slug, matches, index, .. } => {
                if matches > 0 {
                    match self.hits_by_slug.iter_mut().find(|(s, _)| *s == slug) {
                        Some(e) => e.1 = matches,
                        None => self.hits_by_slug.push((slug, matches)),
                    }
                }
                if let Some(i) = index {
                    self.matcher_idx = i;
                }
                self.render(false);
            }
            ScanProgress::FileScanned { file_path, matches, .. } => {
                self.files_with_matches += 1;
                self.total_matches += matches;
                if matches > 0 {
                    if !self.hits_by_file.contains_key(&file_path) {
                        self.file_order.push(file_path.clone());
                    }
                    *self.hits_by_file.entry(file_path).or_default() += matches;
                }
                self.render(false);
            }
        }
    }
}

/// The `(\d+)/(\d+)` of a "Globbing pattern X/Y" message.
fn glob_counts(message: &str) -> Option<(usize, usize)> {
    message.split_whitespace().find_map(|w| {
        let w = w.trim_end_matches(':');
        let (a, b) = w.split_once('/')?;
        Some((a.parse().ok()?, b.parse().ok()?))
    })
}

pub fn run(project_id: Option<&str>, root: Option<&str>, matchers: Option<&str>) -> Result<()> {
    let ws = Workspace::load()?;
    let project_id = ws.project_id(project_id)?;
    let slugs: Option<Vec<String>> =
        matchers.map(|m| m.split(',').map(|s| s.trim().to_owned()).collect());
    let root = ws.scan_root(&project_id, root)?;
    let registry = registry(&ws, &root)?;
    let analyzers = analyzers(&ws)?;

    let (b, r, d) = (BOLD(), RESET(), DIM());
    eprintln!("{b}Scanning{r} {} for project {b}{project_id}{r}", root.display());
    if let Some(s) = &slugs {
        eprintln!("{d}Filtered matchers:{r} {}", s.join(", "));
    }
    let started = Instant::now();
    let mut prog = Progress { last_milestone: -1, ..Default::default() };
    let result = scan(
        &ws.store,
        ScanParams {
            project_id: &project_id,
            root: &root,
            matchers: &registry,
            analyzers: &analyzers,
            matcher_slugs: slugs.as_deref(),
            ignore_paths: None,
        },
        &mut |p| prog.on(p),
    )?;
    prog.render(true);
    if tty() {
        eprint!("\r\x1b[K");
    }
    let elapsed = started.elapsed();

    eprintln!();
    eprintln!("{b}Detected tech{r}");
    if result.detected.tags.is_empty() {
        eprintln!("  {d}(none — no manifests / lockfiles recognized){r}");
    } else {
        for row in result.detected.tags.chunks(6) {
            eprintln!("  {}", row.join(", "));
        }
    }
    let total = result.active_matchers.len() + result.skipped_matchers.len();
    let dormant = if result.skipped_matchers.is_empty() {
        String::new()
    } else {
        format!(
            " {d}({} dormant — your repo doesn't use those frameworks){r}",
            result.skipped_matchers.len()
        )
    };
    eprintln!("  {d}{}/{total} matchers active{r}{dormant}", result.active_matchers.len());

    if !result.language_stats.is_empty() {
        eprintln!();
        eprintln!("{b}Coverage by language{r}");
        let mut sorted = result.language_stats.clone();
        sorted.sort_by_key(|s| std::cmp::Reverse(s.scanned_files));
        for s in &sorted {
            let pct = if s.scanned_files == 0 { 0.0 } else { s.match_rate * 100.0 };
            let pct_str = format!("{}%", to_fixed(pct, if pct < 1.0 { 2 } else { 1 }));
            let low = s.scanned_files >= 50 && s.match_rate < 0.01;
            let coloured = if low { format!("{}{pct_str}{r}", YELLOW()) } else { pct_str };
            eprintln!(
                "  {} {} {} {coloured}",
                pad(s.language, 11),
                pad(&format!("{} files", s.scanned_files), 12),
                pad(&format!("{} hits", s.candidates), 12)
            );
        }
    }

    if !prog.hits_by_slug.is_empty() {
        eprintln!();
        eprintln!("{b}Matchers that fired{r}");
        let mut sorted = prog.hits_by_slug.clone();
        sorted.sort_by_key(|e| std::cmp::Reverse(e.1));
        for (slug, count) in sorted.iter().take(12) {
            let es = if *count == 1 { "" } else { "es" };
            eprintln!("  {} {d}{count} match{es}{r}", pad(slug, 36));
        }
        if sorted.len() > 12 {
            eprintln!("  {d}… and {} more matcher(s) with hits{r}", sorted.len() - 12);
        }
    }

    if let Ok(records) = ws.store.load_all_file_records(&project_id) {
        let active: HashSet<&str> = result.active_matchers.iter().map(String::as_str).collect();
        let by_path: HashMap<&str, _> = records.iter().map(|r| (r.file_path.as_str(), r)).collect();
        let mut top: Vec<(&String, usize)> =
            prog.file_order.iter().map(|f| (f, prog.hits_by_file[f])).collect();
        top.sort_by_key(|e| std::cmp::Reverse(e.1));
        top.truncate(5);
        if !top.is_empty() {
            eprintln!();
            eprintln!("{b}Top files by candidate count{r}");
            for (file, count) in top {
                let mut cand: Vec<&str> = Vec::new();
                if let Some(rec) = by_path.get(file.as_str()) {
                    for c in &rec.candidates {
                        let slug = c.vuln_slug.as_str();
                        let analyzed =
                            slug.split_once('-').is_some_and(|(id, _)| active.contains(id));
                        if (active.contains(slug) || analyzed)
                            && !cand.contains(&c.vuln_slug.as_str())
                        {
                            cand.push(&c.vuln_slug);
                        }
                    }
                }
                let shown = &cand[..cand.len().min(4)];
                let more = if shown.len() < cand.len() { ", …" } else { "" };
                let list = shown.join(", ") + more;
                let suffix = if list.is_empty() { String::new() } else { format!(" ({list})") };
                let s = if count == 1 { "" } else { "s" };
                eprintln!("  {} {d}{count} hit{s}{suffix}{r}", pad(file, 56));
            }
        }
    }

    print_notes(&result.analyzer_notes);

    for s in result.language_stats.iter().filter(|s| s.scanned_files >= 50 && s.match_rate < 0.01) {
        let severity = if s.match_rate < 0.002 { "very low" } else { "low" };
        eprintln!();
        eprintln!("{}⚠ Low matcher coverage for {}{r} {d}({severity}){r}", YELLOW(), s.language);
        eprintln!(
            "  Scanned {} {} file(s) but produced {} candidate(s) ({}%).",
            s.scanned_files,
            s.language,
            s.candidates,
            to_fixed(s.match_rate * 100.0, 2)
        );
        eprintln!("  {d}The built-in matchers may not cover your {} stack.{r}", s.language);
        eprintln!("  {d}See docs/writing-matchers.md for how to add a project matcher.{r}");
    }

    eprintln!();
    let total_matches =
        if prog.total_matches > 0 { prog.total_matches } else { prog.files_with_matches };
    eprintln!(
        "{}Scan complete{r} {d}in {}s{r} {d}—{r} {b}{}{r} file(s) with candidates, {b}{total_matches}{r} total matches",
        GREEN(),
        to_fixed(elapsed.as_secs_f64(), 1),
        result.candidate_count
    );
    eprintln!("{d}Run ID: {}{r}", result.run_id);
    eprintln!();
    eprintln!("{b}Next{r}");
    eprintln!("  {}isonomic-audit process --project-id {project_id}{r}", CYAN());
    if result.candidate_count == 0 {
        eprintln!(
            "  {d}(no candidates yet — consider widening matchers or writing custom ones){r}"
        );
    } else if result.candidate_count > 200 {
        eprintln!(
            "  {d}Large candidate set — consider --only-slugs or --filter <path> to focus the AI run{r}"
        );
    }
    for w in ws.store.take_warnings() {
        eprintln!("{}warning:{r} {w}", YELLOW());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn glob_counts() {
        assert_eq!(super::glob_counts("Globbing pattern 3/41: **/*.ts"), Some((3, 41)));
        assert_eq!(super::glob_counts("Found 3 files"), None);
    }
}
