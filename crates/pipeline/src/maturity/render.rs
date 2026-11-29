// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The readiness report's text: the facts as the model pass is shown them,
//! and the Markdown and JSON documents. Model-written text is kept on one
//! line with `<` and `|` escaped.

use isonomic_audit_agent::parse::maturity::CategoryRating;
use isonomic_audit_agent::prompt::maturity::{CATEGORIES, Category};
use serde_json::{Value, json};

use super::MaturityOutcome;
use super::facts::{Facts, MAX_LISTED, category_hint};

/// The most slugs listed in the facts.
const MAX_SLUGS: usize = 30;

fn counts<T: AsRef<str>>(items: &[(T, usize)]) -> String {
    if items.is_empty() {
        return "none".to_owned();
    }
    items.iter().map(|(k, n)| format!("{} {n}", k.as_ref())).collect::<Vec<_>>().join(", ")
}

/// What the store and checkout say about one category, one line each.
pub fn category_facts(f: &Facts, id: &str) -> Vec<String> {
    let mut out = Vec::new();
    let slugs: Vec<String> = f
        .slugs
        .iter()
        .filter(|s| s.category == Some(id))
        .map(|s| format!("{} ({}, {} standing)", s.slug, s.total, s.standing))
        .collect();
    if !slugs.is_empty() {
        out.push(format!("Findings by slug: {}", slugs.join(", ")));
    }
    let lenses: Vec<String> = f
        .lenses
        .iter()
        .filter(|(l, _)| category_hint(l) == Some(id))
        .map(|(l, n)| format!("{l} ({n} file(s))"))
        .collect();
    if !lenses.is_empty() {
        out.push(format!("Lenses run: {}", lenses.join(", ")));
    }
    let c = &f.checkout;
    let e = &f.entry_points;
    match id {
        "complexity" | "access-controls" if c.found => out.push(format!(
            "{} entry point(s) in {} of {} Solidity file(s) outside tests",
            e.total, e.files_with, e.sol_files
        )),
        "documentation" if c.found => {
            out.push(format!("{} document(s): {}", c.docs, list_or_none(&c.docs_sample)))
        }
        "testing" if c.found => {
            out.push(format!("{} test file(s): {}", c.test_files, list_or_none(&c.test_sample)));
            out.push(format!(
                "{} fuzz test function(s), {} invariant function(s)",
                c.fuzz_functions, c.invariant_functions
            ));
            out.push(format!("CI workflows: {}", list_or_none(&c.ci_workflows)));
        }
        _ => {}
    }
    out
}

fn list_or_none(items: &[String]) -> String {
    if items.is_empty() { "none".to_owned() } else { items.join(", ") }
}

/// The facts as the model pass is shown them.
pub fn facts_text(f: &Facts) -> String {
    facts_with(f, true)
}

/// The facts, with or without the per-category lines.
fn facts_with(f: &Facts, by_category: bool) -> String {
    let mut t = format!("Project: {} (tags: {})\n", f.project_id, f.tags.join(", "));
    let sev: Vec<(&str, usize)> = f.by_severity.iter().map(|(s, n)| (s.as_str(), *n)).collect();
    t += &format!(
        "Files on record: {}; investigated: {}\nFindings: {} (by severity: {}; by verdict: {})\n",
        f.records,
        f.investigated,
        f.findings,
        counts(&sev),
        counts(&f.by_status)
    );
    let [scans, processes, revalidations] = f.runs;
    t += &format!(
        "Runs: {scans} scan, {processes} process, {revalidations} revalidation; last scan {}\n",
        f.last_scan.as_deref().unwrap_or("none")
    );
    let checks: Vec<&str> = f.checks.iter().take(MAX_LISTED).map(String::as_str).collect();
    let more = f.checks.len().saturating_sub(MAX_LISTED);
    let more = if more > 0 { format!(" and {more} more") } else { String::new() };
    t += &format!(
        "Checks the last scan ran: {}{more}\n",
        list_or_none(&checks.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    );
    t += &format!("Lenses run (files): {}\n", counts(&f.lenses));
    t += "\nFindings by slug (total, standing):\n";
    for s in f.slugs.iter().take(MAX_SLUGS) {
        t += &format!("- {}: {}, {}\n", s.slug, s.total, s.standing);
    }
    if f.slugs.len() > MAX_SLUGS {
        t += &format!("- and {} more slugs\n", f.slugs.len() - MAX_SLUGS);
    }
    let e = &f.entry_points;
    if let Some(err) = &e.error {
        t += &format!("\nEntry points: not listed ({err})\n");
    } else {
        t += &format!(
            "\nEntry points: {} in {} of {} Solidity file(s) outside tests; {} file(s) skipped\n",
            e.total, e.files_with, e.sol_files, e.skipped
        );
        for l in &e.lines {
            t += &format!("{l}\n");
        }
        if e.total > e.lines.len() {
            t += &format!("[{} of {} shown]\n", e.lines.len(), e.total);
        }
    }
    for c in CATEGORIES.into_iter().filter(|_| by_category) {
        let lines = category_facts(f, c.id);
        if !lines.is_empty() {
            t += &format!("\n{}:\n", c.title);
            for l in lines {
                t += &format!("- {l}\n");
            }
        }
    }
    t
}

/// Model text, made safe for one Markdown line or table cell.
fn safe(s: &str) -> String {
    s.replace('<', "&lt;").replace('|', "\\|")
}

fn rated(o: &MaturityOutcome, c: Category) -> Option<&CategoryRating> {
    o.answer.as_ref()?.ratings.iter().find(|r| r.category == c)
}

/// The average score of the rated categories, and how many there are.
pub fn overall(o: &MaturityOutcome) -> Option<(f64, usize)> {
    let r = &o.answer.as_ref()?.ratings;
    let sum: u32 = r.iter().map(|r| u32::from(r.rating.score())).sum();
    (!r.is_empty()).then(|| (f64::from(sum) / r.len() as f64, r.len()))
}

fn pass_line(o: &MaturityOutcome) -> String {
    let p = &o.pass;
    let cost = p.cost_usd.map(|c| format!(", ${c:.4}")).unwrap_or_default();
    let mut line = format!(
        "Model pass: {} ({}; {} turn(s), {} input and {} output tokens{cost})",
        p.status.as_str(),
        p.model,
        p.turns,
        p.input_tokens,
        p.output_tokens
    );
    if let Some(r) = p.status.reason() {
        line += &format!(": {}", safe(r));
    }
    if let Some(l) = &p.limit {
        line += &format!(". The pass reached its {l} and gave its final answer early.");
    }
    line
}

/// The Markdown document.
pub fn markdown(o: &MaturityOutcome, now: &str) -> String {
    let f = &o.facts;
    let date: String = now.chars().take(10).collect();
    let mut m = format!("# Code maturity: {}\n\n", f.project_id);
    m += &format!(
        "Generated {date}. A readiness document for the external auditors, run by hand; it is not a gate. \
         The criteria are C6's code maturity framework, nine categories rated Missing (0) to Strong (4).\n\n"
    );
    m += &format!("{}.\n\n## Summary\n\n", pass_line(o));
    match o.answer.as_ref().filter(|a| !a.summary.is_empty()) {
        Some(a) => m += &format!("{}\n\n", safe(&a.summary)),
        None if o.pass.status.rated() => m += "The model pass gave no summary.\n\n",
        None => {
            m += "No ratings: the model pass did not give a usable answer. The facts below come from the store and the checkout only.\n\n"
        }
    }
    m += "## Scorecard\n\n| Category | Rating | Notes |\n|---|---|---|\n";
    for c in CATEGORIES {
        match rated(o, c) {
            Some(r) => {
                let note: String = r.justification.chars().take(140).collect();
                let more = if r.justification.chars().count() > 140 { "…" } else { "" };
                m += &format!(
                    "| {} | {} ({}/4) | {}{more} |\n",
                    c.title,
                    r.rating.title(),
                    r.rating.score(),
                    safe(&note)
                );
            }
            None => m += &format!("| {} | Not rated | |\n", c.title),
        }
    }
    match overall(o) {
        Some((avg, n)) => {
            m += &format!("\n**Overall**: {avg:.1} / 4.0 ({n} of 9 categories rated)\n")
        }
        None => m += "\n**Overall**: not rated\n",
    }
    m += "\n## Categories\n\n";
    for (i, c) in CATEGORIES.into_iter().enumerate() {
        m += &format!("### {}. {}", i + 1, c.title);
        match rated(o, c) {
            Some(r) => {
                m += &format!(": {} ({}/4)\n\n", r.rating.title(), r.rating.score());
                if !r.justification.is_empty() {
                    m += &format!("{}\n\n", safe(&r.justification));
                }
                for (head, items) in [("Evidence", &r.evidence), ("Gaps", &r.gaps)] {
                    if !items.is_empty() {
                        m += &format!("{head}:\n\n");
                        items.iter().for_each(|x| m += &format!("- {}\n", safe(x)));
                        m += "\n";
                    }
                }
            }
            None => m += ": not rated\n\n",
        }
        let lines = category_facts(f, c.id);
        if !lines.is_empty() {
            m += "From the store and the checkout:\n\n";
            lines.iter().for_each(|l| m += &format!("- {l}\n"));
            m += "\n";
        }
    }
    if let Some(a) = o.answer.as_ref().filter(|a| !a.notes.is_empty()) {
        m += "## Notes on the model's answer\n\n";
        a.notes.iter().for_each(|n| m += &format!("- {}\n", safe(n)));
        m += "\n";
    }
    m += "## Facts from the store and the checkout\n\n";
    m += &fenced_facts(f);
    m += &format!("\nPrompt version: {}\n", o.prompt_version);
    m
}

fn fenced_facts(f: &Facts) -> String {
    format!("```text\n{}```\n", facts_with(f, false).replace("```", "'''"))
}

fn rating_json(r: &CategoryRating) -> Value {
    json!({
        "rating": r.rating.as_str(),
        "score": r.rating.score(),
        "justification": r.justification,
        "evidence": r.evidence,
        "gaps": r.gaps,
    })
}

/// The JSON document.
pub fn json(o: &MaturityOutcome, now: &str) -> Value {
    let f = &o.facts;
    let categories: Vec<Value> = CATEGORIES
        .into_iter()
        .map(|c| {
            let mut v = rated(o, c).map(rating_json).unwrap_or_else(|| json!({"rating": null}));
            v["id"] = json!(c.id);
            v["title"] = json!(c.title);
            v["facts"] = json!(category_facts(f, c.id));
            v
        })
        .collect();
    let p = &o.pass;
    let e = &f.entry_points;
    let c = &f.checkout;
    json!({
        "projectId": f.project_id,
        "generatedAt": now,
        "criteria": "C6 code maturity, nine categories, Missing (0) to Strong (4)",
        "promptVersion": o.prompt_version,
        "summary": o.answer.as_ref().map(|a| a.summary.clone()),
        "overall": overall(o).map(|(avg, n)| json!({"score": (avg * 10.0).round() / 10.0, "rated": n})),
        "categories": categories,
        "notes": o.answer.as_ref().map(|a| a.notes.clone()).unwrap_or_default(),
        "pass": {
            "status": p.status.as_str(),
            "reason": p.status.reason(),
            "model": p.model,
            "limit": p.limit,
            "turns": p.turns,
            "inputTokens": p.input_tokens,
            "outputTokens": p.output_tokens,
            "costUsd": p.cost_usd,
            "durationMs": p.duration_ms,
        },
        "facts": {
            "tags": f.tags,
            "records": f.records,
            "investigated": f.investigated,
            "findings": f.findings,
            "bySeverity": f.by_severity.iter().map(|(s, n)| json!([s.as_str(), n])).collect::<Vec<_>>(),
            "byStatus": f.by_status,
            "slugs": f.slugs.iter().map(|s| json!({"slug": s.slug, "total": s.total,
                "standing": s.standing, "category": s.category})).collect::<Vec<_>>(),
            "runs": {"scan": f.runs[0], "process": f.runs[1], "revalidate": f.runs[2]},
            "lastScan": f.last_scan,
            "checks": f.checks,
            "lenses": f.lenses,
            "entryPoints": {"total": e.total, "filesWith": e.files_with, "solFiles": e.sol_files,
                "skipped": e.skipped, "listed": e.lines, "error": e.error},
            "checkout": {"found": c.found, "testFiles": c.test_files, "fuzzFunctions": c.fuzz_functions,
                "invariantFunctions": c.invariant_functions, "ciWorkflows": c.ci_workflows,
                "docs": c.docs},
        },
    })
}
