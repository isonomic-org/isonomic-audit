// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! R1's metrics tables, as text.

use super::{
    AgentStats, Counter, ProjectMetrics, Tokens, add_agent, format_cache_hit_rate, format_cost,
    format_tokens,
};

/// The escape codes to colour with; all empty for plain text.
#[derive(Clone, Copy, Debug, Default)]
pub struct Palette {
    pub bold: &'static str,
    pub dim: &'static str,
    pub reset: &'static str,
    pub red: &'static str,
    pub green: &'static str,
    pub yellow: &'static str,
    pub cyan: &'static str,
}

impl Palette {
    pub const ANSI: Palette = Palette {
        bold: "\x1b[1m",
        dim: "\x1b[2m",
        reset: "\x1b[0m",
        red: "\x1b[31m",
        green: "\x1b[32m",
        yellow: "\x1b[33m",
        cyan: "\x1b[36m",
    };
}

fn visible(s: &str) -> usize {
    let mut n = 0;
    let mut esc = false;
    for c in s.chars() {
        match (esc, c) {
            (false, '\x1b') => esc = true,
            (true, 'm') => esc = false,
            (true, _) => {}
            _ => n += 1,
        }
    }
    n
}

fn bar(w: usize) -> String {
    "─".repeat(w)
}

fn row(cols: &[String], widths: &[usize], right: &[usize]) -> String {
    let cells: Vec<String> = cols
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let pad = " ".repeat(widths[i].saturating_sub(visible(c)));
            if right.contains(&i) { format!("{pad}{c}") } else { format!("{c}{pad}") }
        })
        .collect();
    format!("│ {} │", cells.join(" │ "))
}

fn rule(widths: &[usize], l: &str, m: &str, r: &str) -> String {
    let parts: Vec<String> = widths.iter().map(|w| bar(w + 2)).collect();
    format!("{l}{}{r}", parts.join(m))
}

fn header(cols: &[&str], widths: &[usize], p: &Palette) -> String {
    let bold: Vec<String> = cols.iter().map(|c| format!("{}{c}{}", p.bold, p.reset)).collect();
    format!(
        "{}\n{}\n{}",
        rule(widths, "┌", "┬", "┐"),
        row(&bold, widths, &[]),
        rule(widths, "├", "┼", "┤")
    )
}

fn n(v: f64) -> String {
    isonomic_audit_core::Num::from(v).to_string()
}

fn dim_zero(v: f64, color: &str, p: &Palette) -> String {
    if v == 0.0 {
        format!("{}0{}", p.dim, p.reset)
    } else if !color.is_empty() {
        format!("{color}{}{}", n(v), p.reset)
    } else {
        n(v)
    }
}

#[derive(Default)]
struct Totals {
    files: f64,
    analyzed: f64,
    pending: f64,
    by_severity: Counter,
    tp: f64,
    fp: f64,
    rev_pending: f64,
    rev_unc: f64,
    fixed: f64,
    cost: f64,
    analysis_count: f64,
    tokens: Tokens,
    by_vuln_type: Counter,
    by_vuln_type_tp: Counter,
    by_triage: Counter,
    by_agent: Vec<(String, AgentStats)>,
}

/// The whole `metrics` output.
pub fn render_metrics(all: &[ProjectMetrics], min_sev: &str, p: &Palette) -> String {
    let (b, r, d) = (p.bold, p.reset, p.dim);
    let mut out = vec![format!("\n{b}Vulnerability Metrics{r} (min severity: {min_sev})\n")];
    let sev_w = [22, 6, 5, 5, 5, 5, 5, 5, 5, 5, 5];
    let sev_h =
        ["Project", "Files", "Done", "CRIT", "HIGH", "MED", "HBUG", "BUG", "LOW", "TP", "FP"];
    let sev_r: Vec<usize> = (1..=10).collect();
    out.push(header(&sev_h, &sev_w, p));
    let mut t = Totals::default();
    for m in all {
        let s = &m.by_severity;
        let v = &m.revalidation;
        out.push(row(
            &[
                m.project_id.clone(),
                n(m.total_files),
                dim_zero(m.analyzed, "", p),
                dim_zero(s.get("CRITICAL"), p.red, p),
                dim_zero(s.get("HIGH"), p.yellow, p),
                dim_zero(s.get("MEDIUM"), p.cyan, p),
                dim_zero(s.get("HIGH_BUG"), "", p),
                dim_zero(s.get("BUG"), "", p),
                dim_zero(s.get("LOW"), "", p),
                dim_zero(v.tp, p.green, p),
                dim_zero(v.fp, p.red, p),
            ],
            &sev_w,
            &sev_r,
        ));
        t.files += m.total_files;
        t.analyzed += m.analyzed;
        t.pending += m.pending;
        t.tp += v.tp;
        t.fp += v.fp;
        t.rev_pending += v.pending;
        t.rev_unc += v.uncertain;
        t.fixed += v.fixed;
        t.cost += m.cost;
        t.analysis_count += m.analysis_count;
        t.tokens.add(&m.tokens);
        t.by_severity.merge(&m.by_severity);
        t.by_vuln_type.merge(&m.by_vuln_type);
        t.by_vuln_type_tp.merge(&m.by_vuln_type_tp);
        t.by_triage.merge(&m.by_triage);
        for (k, s) in &m.by_agent {
            add_agent(&mut t.by_agent, k, s);
        }
    }
    if all.len() > 1 {
        let s = &t.by_severity;
        let bo = |v: f64, c: &str| format!("{b}{c}{}{r}", n(v));
        out.push(rule(&sev_w, "├", "┼", "┤"));
        out.push(row(
            &[
                format!("{b}TOTAL{r}"),
                bo(t.files, ""),
                bo(t.analyzed, ""),
                bo(s.get("CRITICAL"), p.red),
                bo(s.get("HIGH"), p.yellow),
                bo(s.get("MEDIUM"), p.cyan),
                bo(s.get("HIGH_BUG"), ""),
                bo(s.get("BUG"), ""),
                bo(s.get("LOW"), ""),
                bo(t.tp, p.green),
                bo(t.fp, p.red),
            ],
            &sev_w,
            &sev_r,
        ));
    }
    out.push(rule(&sev_w, "└", "┴", "┘"));

    if t.analysis_count > 0.0 {
        out.push(format!("\n{b}Cost & Tokens{r}\n"));
        let w = [22, 9, 10, 8, 8, 9, 11];
        let h = ["Project", "Analyses", "Cost", "Input", "Output", "Cache Hit", "$/Analysis"];
        let right: Vec<usize> = (1..=6).collect();
        out.push(header(&h, &w, p));
        let with: Vec<&ProjectMetrics> = all.iter().filter(|m| m.analysis_count > 0.0).collect();
        for m in &with {
            out.push(row(
                &[
                    m.project_id.clone(),
                    n(m.analysis_count),
                    format_cost(m.cost),
                    format_tokens(m.tokens.input),
                    format_tokens(m.tokens.output),
                    format_cache_hit_rate(&m.tokens),
                    format_cost(m.cost / m.analysis_count),
                ],
                &w,
                &right,
            ));
        }
        if with.len() > 1 {
            out.push(rule(&w, "├", "┼", "┤"));
            let bo = |s: String| format!("{b}{s}{r}");
            out.push(row(
                &[
                    bo("TOTAL".into()),
                    bo(n(t.analysis_count)),
                    bo(format_cost(t.cost)),
                    bo(format_tokens(t.tokens.input)),
                    bo(format_tokens(t.tokens.output)),
                    bo(format_cache_hit_rate(&t.tokens)),
                    bo(format_cost(t.cost / t.analysis_count)),
                ],
                &w,
                &right,
            ));
        }
        out.push(rule(&w, "└", "┴", "┘"));
    }

    let mut agents = t.by_agent.clone();
    agents.sort_by(|a, b| b.1.cost.partial_cmp(&a.1.cost).unwrap_or(std::cmp::Ordering::Equal));
    if !agents.is_empty() {
        out.push(format!("\n{b}By Agent / Model{r}\n"));
        let w = [36, 9, 10, 11, 8];
        out.push(header(&["Agent / Model", "Analyses", "Cost", "$/Analysis", "Avg Turns"], &w, p));
        for (k, s) in &agents {
            let turns = if s.analyses > 0.0 {
                format!("{:.1}", s.turns / s.analyses)
            } else {
                "—".into()
            };
            out.push(row(
                &[
                    k.clone(),
                    n(s.analyses),
                    format_cost(s.cost),
                    format_cost(s.cost / s.analyses),
                    turns,
                ],
                &w,
                &[1, 2, 3, 4],
            ));
        }
        out.push(rule(&w, "└", "┴", "┘"));
    }

    if t.by_triage.total() > 0.0 {
        out.push(format!("\n{b}Triage Breakdown{r}\n"));
        let w = [22, 5, 5, 5, 6];
        out.push(header(&["Project", "P0", "P1", "P2", "Skip"], &w, p));
        for m in all.iter().filter(|m| m.by_triage.total() > 0.0) {
            let x = &m.by_triage;
            out.push(row(
                &[
                    m.project_id.clone(),
                    dim_zero(x.get("P0"), p.red, p),
                    dim_zero(x.get("P1"), p.yellow, p),
                    dim_zero(x.get("P2"), "", p),
                    dim_zero(x.get("skip"), "", p),
                ],
                &w,
                &[1, 2, 3, 4],
            ));
        }
        out.push(rule(&w, "└", "┴", "┘"));
    }

    if t.tp > 0.0 {
        out.push(format!("\n{b}True Positives by Vulnerability Type{r}\n"));
        let w = [30, 4, 5, 5];
        out.push(header(&["Category", "TP", "Total", "Rate"], &w, p));
        let mut types = t.by_vuln_type.0.clone();
        types.sort_by(|a, c| {
            let (ta, tc) = (t.by_vuln_type_tp.get(&a.0), t.by_vuln_type_tp.get(&c.0));
            tc.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal)
        });
        let (mut o_tp, mut o_total, mut o_count) = (0.0, 0.0, 0);
        for (slug, total) in types {
            let tp = t.by_vuln_type_tp.get(&slug);
            if slug.starts_with("other-") && tp <= 2.0 {
                o_tp += tp;
                o_total += total;
                o_count += 1;
                continue;
            }
            if tp == 0.0 {
                continue;
            }
            let rate = if total > 0.0 { (tp / total * 100.0).round() } else { 0.0 };
            let rate_s = if rate == 100.0 {
                format!("{}{}%{r}", p.green, n(rate))
            } else if rate >= 90.0 {
                format!("{}{}%{r}", p.yellow, n(rate))
            } else {
                format!("{}%", n(rate))
            };
            out.push(row(
                &[slug, format!("{}{}{r}", p.green, n(tp)), n(total), rate_s],
                &w,
                &[1, 2, 3],
            ));
        }
        if o_count > 0 && o_tp > 0.0 {
            let rate = if o_total > 0.0 { (o_tp / o_total * 100.0).round() } else { 0.0 };
            out.push(row(
                &[
                    format!("{d}other ({o_count} categories){r}"),
                    format!("{}{}{r}", p.green, n(o_tp)),
                    n(o_total),
                    format!("{}%", n(rate)),
                ],
                &w,
                &[1, 2, 3],
            ));
        }
        out.push(rule(&w, "└", "┴", "┘"));
    }

    let mut bits = vec![format!("Files: {} analyzed, {} pending", n(t.analyzed), n(t.pending))];
    if t.rev_pending > 0.0 {
        bits.push(format!("{} findings pending revalidation", n(t.rev_pending)));
    }
    if t.rev_unc > 0.0 {
        bits.push(format!("{} uncertain", n(t.rev_unc)));
    }
    if t.fixed > 0.0 {
        bits.push(format!("{} fixed", n(t.fixed)));
    }
    out.push(String::new());
    out.push(format!("{d}{}{r}", bits.join(" • ")));
    out.push(String::new());
    out.join("\n")
}
