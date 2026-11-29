// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `export`: port of R1's `commands/export.ts`. Findings across projects,
//! filtered, with owners and an issue-ready description, sorted most
//! severe first (R1's export order, HIGH_BUG above MEDIUM). Written as one
//! JSON array, a directory of markdown files, or SARIF.

mod owners;
mod write;

use std::collections::HashSet;

use isonomic_audit_core::sc_label::sc_label;
use isonomic_audit_core::types::{AnalysisEntry, FileRecord, Finding, Severity, Verdict};
use isonomic_audit_core::{Num, Store};
use serde_json::{Map, Value, json};

pub use owners::{OwnerSummary, build_description, github_link, summarize_owners};
pub use write::{MdDirOutcome, finding_filename, write_md_dir};

/// R1's export order.
pub fn export_rank(s: Severity) -> u8 {
    match s {
        Severity::Critical => 0,
        Severity::High => 1,
        Severity::HighBug => 2,
        Severity::Medium => 3,
        Severity::Bug => 4,
        Severity::Low => 5,
    }
}

pub(crate) fn confidence(f: &Finding) -> String {
    serde_json::to_value(f.confidence)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

#[derive(Clone, Debug, Default)]
pub struct ExportFilters {
    pub min_severity: Option<Severity>,
    pub only_severity: Option<Severity>,
    /// Latest analysis in `[since, until)`, as epoch milliseconds.
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    pub only_true_positive: bool,
    pub include_resolved: bool,
    pub only_slugs: Vec<String>,
    pub skip_slugs: Vec<String>,
    pub require_owner: bool,
    pub only_agent: Option<String>,
    pub only_marker: Option<f64>,
}

/// One exported finding.
#[derive(Clone, Debug)]
pub struct Exported {
    pub project_id: String,
    pub file_path: String,
    pub finding: Finding,
    pub description: String,
    pub labels: Vec<String>,
    pub owners: OwnerSummary,
    pub github_url: Option<String>,
    pub discovered_at: String,
    pub run_id: String,
}

impl Exported {
    pub fn title(&self) -> String {
        format!("[{}] {}", self.finding.severity.as_str(), self.finding.title)
    }

    /// R1's `ExportedFinding`, keys in its order.
    pub fn to_json(&self) -> Value {
        let f = &self.finding;
        let mut meta = Map::new();
        meta.insert("projectId".into(), json!(self.project_id));
        meta.insert("filePath".into(), json!(self.file_path));
        meta.insert("lineNumbers".into(), json!(f.line_numbers));
        meta.insert("severity".into(), json!(f.severity));
        meta.insert("vulnSlug".into(), json!(f.vuln_slug));
        meta.insert("confidence".into(), json!(confidence(f)));
        meta.insert("discoveredAt".into(), json!(self.discovered_at));
        meta.insert("runId".into(), json!(self.run_id));
        if let Some(r) = &f.revalidation {
            meta.insert(
                "revalidation".into(),
                json!({"verdict": r.verdict, "reasoning": r.reasoning}),
            );
        }
        if let Some(u) = &self.github_url {
            meta.insert("githubUrl".into(), json!(u));
        }
        meta.insert("owners".into(), self.owners.to_json());
        let mut m = Map::new();
        m.insert("title".into(), json!(self.title()));
        m.insert("description".into(), json!(self.description));
        m.insert("severity".into(), json!(f.severity));
        m.insert("labels".into(), json!(self.labels));
        if let Some(a) = &self.owners.assignee {
            m.insert("assignee".into(), json!(a));
        }
        m.insert("metadata".into(), Value::Object(meta));
        Value::Object(m)
    }
}

#[derive(Debug, Default)]
pub struct ExportOutcome {
    pub findings: Vec<Exported>,
    /// (project, emitted) in the order asked; `Err` text when it was skipped.
    pub per_project: Vec<(String, Result<usize, String>)>,
    pub dropped_no_owner: usize,
    pub with_assignee: usize,
    pub with_team: usize,
}

/// R1's `listProjectIds`: data-root directories holding a `project.json`.
pub fn list_project_ids(store: &Store) -> Vec<String> {
    let Ok(rd) = std::fs::read_dir(store.root().path()) else { return Vec::new() };
    let mut ids: Vec<String> = rd
        .filter_map(Result::ok)
        .filter(|e| e.path().join("project.json").is_file())
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .collect();
    ids.sort();
    ids
}

fn resolved(f: &Finding) -> bool {
    matches!(
        f.revalidation.as_ref().map(|r| r.verdict),
        Some(Verdict::Fixed | Verdict::FalsePositive | Verdict::AcceptedRisk | Verdict::Duplicate)
    )
}

/// Which history entry produced the i-th finding: findings are appended
/// in history order, `findingCount` at a time.
fn sources(record: &FileRecord) -> Vec<&AnalysisEntry> {
    let mut v = Vec::new();
    for h in &record.analysis_history {
        let n = h.finding_count.as_u64().unwrap_or(0);
        for _ in 0..n {
            v.push(h);
        }
    }
    v
}

fn keep(f: &Finding, o: &ExportFilters, only: &HashSet<&str>, skip: &HashSet<&str>) -> bool {
    if o.min_severity.is_some_and(|m| export_rank(f.severity) > export_rank(m)) {
        return false;
    }
    if o.only_severity.is_some_and(|s| f.severity != s) {
        return false;
    }
    if !only.is_empty() && !only.contains(f.vuln_slug.as_str()) {
        return false;
    }
    if skip.contains(f.vuln_slug.as_str()) {
        return false;
    }
    if o.only_true_positive
        && f.revalidation.as_ref().map(|r| r.verdict) != Some(Verdict::TruePositive)
    {
        return false;
    }
    o.include_resolved || !resolved(f)
}

pub fn collect(store: &Store, project_ids: &[String], o: &ExportFilters) -> ExportOutcome {
    let only: HashSet<&str> = o.only_slugs.iter().map(String::as_str).collect();
    let skip: HashSet<&str> = o.skip_slugs.iter().map(String::as_str).collect();
    let mut out = ExportOutcome::default();
    for pid in project_ids {
        let records = match store.load_all_file_records(pid) {
            Ok(r) => r,
            Err(e) => {
                out.per_project.push((pid.clone(), Err(e.to_string())));
                continue;
            }
        };
        let repo_url = store.read_project_config(pid).ok().and_then(|p| p.github_url);
        let mut emitted = 0;
        for record in &records {
            let Some(latest) = record.analysis_history.last() else { continue };
            if let Some(since) = o.since_ms {
                let t = isonomic_audit_core::clock::ms_from_iso(&latest.investigated_at);
                let until = o.until_ms.unwrap_or(i64::MAX);
                if !t.is_some_and(|t| t >= since && t < until) {
                    continue;
                }
            }
            let src = sources(record);
            for (i, f) in record.findings.iter().enumerate() {
                if !keep(f, o, &only, &skip) {
                    continue;
                }
                let source = src.get(i).copied();
                if let Some(a) = &o.only_agent
                    && source.map(|s| s.agent_type.as_str()) != Some(a.as_str())
                {
                    continue;
                }
                if let Some(m) = o.only_marker
                    && source.and_then(|s| s.reinvestigate_marker).map(Num::get) != Some(m)
                {
                    continue;
                }
                let lines: Vec<String> = f.line_numbers.iter().map(ToString::to_string).collect();
                let github_url = github_link(repo_url.as_deref(), &record.file_path, &lines);
                let owners = summarize_owners(record);
                let has_owner = owners.has_owner();
                if o.require_owner && !has_owner {
                    out.dropped_no_owner += 1;
                    continue;
                }
                let mut labels = vec![
                    "security".to_owned(),
                    format!("project:{pid}"),
                    format!("severity:{}", f.severity.as_str()),
                    format!("slug:{}", f.vuln_slug),
                    format!("confidence:{}", confidence(f)),
                ];
                labels.extend(sc_label(&f.vuln_slug).map(|sc| format!("sc:{sc}")));
                if let Some(r) = &f.revalidation {
                    labels.push(format!("revalidation:{}", r.verdict.as_str()));
                }
                labels.extend(owners.teams.iter().take(3).map(|(_, s)| format!("owning-team:{s}")));
                if !has_owner {
                    labels.push("missing-owner".to_owned());
                }
                out.with_assignee += usize::from(owners.assignee.is_some());
                out.with_team += usize::from(!owners.teams.is_empty());
                let description = build_description(f, record, pid, &owners, github_url.as_deref());
                out.findings.push(Exported {
                    project_id: pid.clone(),
                    file_path: record.file_path.clone(),
                    finding: f.clone(),
                    description,
                    labels,
                    owners,
                    github_url,
                    discovered_at: latest.investigated_at.clone(),
                    run_id: latest.run_id.clone(),
                });
                emitted += 1;
            }
        }
        out.per_project.push((pid.clone(), Ok(emitted)));
    }
    // R1 compares with localeCompare; plain string order agrees on ASCII paths.
    out.findings.sort_by(|a, b| {
        export_rank(a.finding.severity)
            .cmp(&export_rank(b.finding.severity))
            .then_with(|| a.project_id.cmp(&b.project_id))
            .then_with(|| a.file_path.cmp(&b.file_path))
    });
    out
}

/// `JSON.stringify(findings, null, 2)`.
pub fn to_json_string(findings: &[Exported]) -> String {
    let v: Vec<Value> = findings.iter().map(Exported::to_json).collect();
    serde_json::to_string_pretty(&v).unwrap_or_else(|_| "[]".to_owned())
}
