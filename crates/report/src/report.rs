// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `report`: port of R1's `commands/report.ts`. The JSON and markdown
//! reports over the analyzed records (optionally one run's), and the
//! numbers the terminal summary prints.

use isonomic_audit_core::sc_label::sc_label;
use isonomic_audit_core::types::{FileRecord, FileStatus, Finding, Severity, Verdict};
use serde_json::{Value, json};

/// The severities the report counts; LOW is left out, as in R1.
pub const ACTIONABLE: [Severity; 5] =
    [Severity::Critical, Severity::High, Severity::Medium, Severity::HighBug, Severity::Bug];

/// Findings shown per severity in the terminal summary.
pub const STDOUT_PER_SEVERITY_LIMIT: usize = 10;

/// One finding with the path of its file.
pub struct Located<'a> {
    pub file_path: &'a str,
    pub finding: &'a Finding,
}

/// R1's record selection: analyzed records, and with `run_id` only those
/// the run analysed.
pub fn select<'a>(records: &'a [FileRecord], run_id: Option<&str>) -> Vec<&'a FileRecord> {
    records
        .iter()
        .filter(|r| run_id.is_none_or(|id| r.analysis_history.iter().any(|a| a.run_id == id)))
        .filter(|r| r.status == FileStatus::Analyzed)
        .collect()
}

/// Findings of one severity, in record order.
pub fn by_severity<'a>(records: &[&'a FileRecord], s: Severity) -> Vec<Located<'a>> {
    records
        .iter()
        .flat_map(|r| {
            r.findings
                .iter()
                .filter(move |f| f.severity == s)
                .map(move |f| Located { file_path: &r.file_path, finding: f })
        })
        .collect()
}

pub fn total_actionable(records: &[&FileRecord]) -> usize {
    ACTIONABLE.iter().map(|s| by_severity(records, *s).len()).sum()
}

fn confidence(f: &Finding) -> String {
    serde_json::to_value(f.confidence)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `report.json`.
pub fn report_json(
    records: &[&FileRecord],
    project_id: &str,
    run_id: Option<&str>,
    now: &str,
) -> Value {
    let n = |s| by_severity(records, s).len();
    json!({
        "projectId": project_id,
        "generatedAt": now,
        "runId": run_id,
        "summary": {
            "filesAnalyzed": records.len(),
            "totalFindings": total_actionable(records),
            "critical": n(Severity::Critical),
            "high": n(Severity::High),
            "medium": n(Severity::Medium),
            "highBug": n(Severity::HighBug),
            "bug": n(Severity::Bug),
        },
        "files": records.iter().map(|r| json!({
            "filePath": r.file_path,
            "findings": r.findings,
            "analysisHistory": r.analysis_history,
        })).collect::<Vec<_>>(),
    })
}

/// `report.md`: R1's `generateMarkdown`. Its header counts every finding,
/// LOW included, over the selected records.
pub fn report_markdown(records: &[&FileRecord], project_id: &str, now: &str) -> String {
    let all: usize = records.iter().map(|r| r.findings.len()).sum();
    let analyzed = records.iter().filter(|r| r.status == FileStatus::Analyzed).count();
    let mut md = String::from("# Vulnerability Scan Report\n\n");
    md += "| Field | Value |\n|-------|-------|\n";
    md += &format!("| Project | {project_id} |\n");
    md += &format!("| Date | {now} |\n");
    md += &format!("| Files tracked | {} |\n", records.len());
    md += &format!("| Files analyzed | {analyzed} |\n");
    md += &format!("| Total findings | {all} |\n\n");
    md += "## Summary\n\n| Severity | Count |\n|----------|-------|\n";
    for s in ACTIONABLE {
        md += &format!("| {} | {} |\n", s.as_str(), by_severity(records, s).len());
    }
    md += "\n";
    for s in ACTIONABLE {
        let found = by_severity(records, s);
        if found.is_empty() {
            continue;
        }
        md += &format!("## {} ({})\n\n", s.as_str(), found.len());
        for Located { file_path, finding: f } in found {
            md += &format!("### {}\n\n", f.title);
            md += &format!("- **File:** `{file_path}`\n");
            if let Some(r) = records.iter().find(|r| r.file_path == file_path)
                && let Some(g) = &r.git_info
                && !g.recent_committers.is_empty()
            {
                let c: Vec<String> = g
                    .recent_committers
                    .iter()
                    .map(|c| format!("{} <{}>", c.name, c.email))
                    .collect();
                md += &format!("- **Recent committers:** {}\n", c.join(", "));
            }
            let lines: Vec<String> = f.line_numbers.iter().map(ToString::to_string).collect();
            md += &format!("- **Lines:** {}\n", lines.join(", "));
            md += &format!("- **Slug:** {}\n", f.vuln_slug);
            if let Some(sc) = sc_label(&f.vuln_slug) {
                md += &format!("- **SC label:** {sc}\n");
            }
            md += &format!("- **Confidence:** {}\n", confidence(f));
            if let Some(v) = &f.revalidation {
                let label = match v.verdict {
                    Verdict::TruePositive => "confirmed",
                    Verdict::FalsePositive => "~~false positive~~",
                    _ => "uncertain",
                };
                md += &format!("- **Revalidation:** {label}\n");
                md += &format!("- **Reasoning:** {}\n", v.reasoning);
            }
            md += &format!("\n{}\n\n", f.description);
            md += &format!("**Recommendation:** {}\n\n", f.recommendation);
            md += "---\n\n";
        }
    }
    md
}

/// The terminal summary's list: findings not revalidated as false
/// positive, fixed or duplicate.
pub fn shown(found: Vec<Located<'_>>) -> Vec<Located<'_>> {
    found
        .into_iter()
        .filter(|l| {
            !matches!(
                l.finding.revalidation.as_ref().map(|r| r.verdict),
                Some(Verdict::FalsePositive | Verdict::Fixed | Verdict::Duplicate)
            )
        })
        .collect()
}
