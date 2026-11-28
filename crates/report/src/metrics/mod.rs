// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! `metrics`: port of R1's `commands/metrics.ts`. Per-project rollups of
//! findings (by severity, slug, triage, revalidation) and of the work done
//! (analyses, cost, tokens, by agent and model), and R1's number formats.
//! Rendering is in `render.rs`.

mod render;

use isonomic_audit_core::types::{FileRecord, FileStatus, Priority, Severity, Verdict};

pub use render::{Palette, render_metrics};

use crate::severity_rank;

/// Counts keyed by string, in first-seen order (a JavaScript object).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Counter(pub Vec<(String, f64)>);

impl Counter {
    pub fn add(&mut self, k: &str, n: f64) {
        match self.0.iter_mut().find(|(x, _)| x == k) {
            Some((_, v)) => *v += n,
            None => self.0.push((k.to_owned(), n)),
        }
    }
    pub fn get(&self, k: &str) -> f64 {
        self.0.iter().find(|(x, _)| x == k).map_or(0.0, |(_, v)| *v)
    }
    pub fn total(&self) -> f64 {
        self.0.iter().map(|(_, v)| v).sum()
    }
    pub fn merge(&mut self, o: &Counter) {
        for (k, v) in &o.0 {
            self.add(k, *v);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Tokens {
    pub input: f64,
    pub output: f64,
    pub cache_read: f64,
    pub cache_creation: f64,
}

impl Tokens {
    fn add(&mut self, o: &Tokens) {
        self.input += o.input;
        self.output += o.output;
        self.cache_read += o.cache_read;
        self.cache_creation += o.cache_creation;
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentStats {
    pub analyses: f64,
    pub cost: f64,
    pub duration_ms: f64,
    pub turns: f64,
    pub tokens: Tokens,
}

impl AgentStats {
    fn add(&mut self, o: &AgentStats) {
        self.analyses += o.analyses;
        self.cost += o.cost;
        self.duration_ms += o.duration_ms;
        self.turns += o.turns;
        self.tokens.add(&o.tokens);
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct RevalidationCounts {
    pub tp: f64,
    pub fp: f64,
    pub fixed: f64,
    pub uncertain: f64,
    pub duplicate: f64,
    pub pending: f64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProjectMetrics {
    pub project_id: String,
    pub total_files: f64,
    pub analyzed: f64,
    pub pending: f64,
    pub findings: f64,
    pub by_severity: Counter,
    pub by_vuln_type: Counter,
    pub by_vuln_type_tp: Counter,
    pub by_triage: Counter,
    pub revalidation: RevalidationCounts,
    pub cost: f64,
    pub analysis_count: f64,
    pub tokens: Tokens,
    /// "agentType / model", in first-seen order.
    pub by_agent: Vec<(String, AgentStats)>,
}

fn priority(p: Priority) -> &'static str {
    match p {
        Priority::P0 => "P0",
        Priority::P1 => "P1",
        Priority::P2 => "P2",
        Priority::Skip => "skip",
    }
}

/// R1's `getMetrics`. Findings above `min_severity` (display order) are
/// left out; the work done is counted regardless.
pub fn get_metrics(project_id: &str, records: &[FileRecord], min: Severity) -> ProjectMetrics {
    let min = severity_rank(min);
    let mut m = ProjectMetrics {
        project_id: project_id.to_owned(),
        total_files: records.len() as f64,
        analyzed: records.iter().filter(|r| r.status == FileStatus::Analyzed).count() as f64,
        pending: records
            .iter()
            .filter(|r| matches!(r.status, FileStatus::Pending | FileStatus::Error))
            .count() as f64,
        ..Default::default()
    };
    for r in records {
        for f in &r.findings {
            if severity_rank(f.severity) > min {
                continue;
            }
            m.findings += 1.0;
            m.by_severity.add(f.severity.as_str(), 1.0);
            let slug = if f.vuln_slug.is_empty() { "unknown" } else { f.vuln_slug.as_str() };
            m.by_vuln_type.add(slug, 1.0);
            if let Some(t) = &f.triage {
                m.by_triage.add(priority(t.priority), 1.0);
            }
            let rv = &mut m.revalidation;
            match f.revalidation.as_ref().map(|v| v.verdict) {
                Some(Verdict::TruePositive) => {
                    rv.tp += 1.0;
                    m.by_vuln_type_tp.add(slug, 1.0);
                }
                Some(Verdict::FalsePositive) => rv.fp += 1.0,
                Some(Verdict::Fixed) => rv.fixed += 1.0,
                Some(Verdict::Uncertain) => rv.uncertain += 1.0,
                Some(Verdict::Duplicate) => rv.duplicate += 1.0,
                _ => rv.pending += 1.0,
            }
        }
        for a in &r.analysis_history {
            let cost = a.cost_usd.map_or(0.0, |c| c.get());
            let tokens = a.usage.as_ref().map(|u| Tokens {
                input: u.input_tokens.get(),
                output: u.output_tokens.get(),
                cache_read: u.cache_read_input_tokens.get(),
                cache_creation: u.cache_creation_input_tokens.get(),
            });
            m.analysis_count += 1.0;
            m.cost += cost;
            if let Some(t) = &tokens {
                m.tokens.add(t);
            }
            let key = if a.model.is_empty() {
                a.agent_type.clone()
            } else {
                format!("{} / {}", a.agent_type, a.model)
            };
            let one = AgentStats {
                analyses: 1.0,
                cost,
                duration_ms: a.duration_ms.get(),
                turns: a.num_turns.map_or(0.0, |n| n.get()),
                tokens: tokens.unwrap_or_default(),
            };
            add_agent(&mut m.by_agent, &key, &one);
        }
    }
    m
}

pub(crate) fn add_agent(list: &mut Vec<(String, AgentStats)>, key: &str, s: &AgentStats) {
    match list.iter_mut().find(|(k, _)| k == key) {
        Some((_, t)) => t.add(s),
        None => list.push((key.to_owned(), s.clone())),
    }
}

/// JavaScript's `toFixed`.
fn fixed(n: f64, digits: usize) -> String {
    format!("{n:.digits$}")
}

pub fn format_cost(n: f64) -> String {
    if n == 0.0 {
        "$0".to_owned()
    } else if n < 0.01 {
        format!("${}", fixed(n, 4))
    } else if n < 1.0 {
        format!("${}", fixed(n, 3))
    } else if n < 100.0 {
        format!("${}", fixed(n, 2))
    } else {
        format!("${}", fixed(n, 0))
    }
}

pub fn format_tokens(n: f64) -> String {
    if n == 0.0 {
        "0".to_owned()
    } else if n < 1000.0 {
        isonomic_audit_core::Num::from(n).to_string()
    } else if n < 1e6 {
        format!("{}K", fixed(n / 1e3, 1))
    } else if n < 1e9 {
        format!("{}M", fixed(n / 1e6, 1))
    } else {
        format!("{}B", fixed(n / 1e9, 1))
    }
}

pub fn format_pct(num: f64, den: f64) -> String {
    if den == 0.0 { "—".to_owned() } else { format!("{}%", (num / den * 100.0).round()) }
}

/// Cached input over all input (uncached, cache reads, cache writes).
pub fn format_cache_hit_rate(t: &Tokens) -> String {
    format_pct(t.cache_read, t.input + t.cache_read + t.cache_creation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(format_cost(0.0), "$0");
        assert_eq!(format_cost(0.00123), "$0.0012");
        assert_eq!(format_cost(0.5), "$0.500");
        assert_eq!(format_cost(12.345), "$12.35");
        assert_eq!(format_cost(250.4), "$250");
        assert_eq!(format_tokens(999.0), "999");
        assert_eq!(format_tokens(1500.0), "1.5K");
        assert_eq!(format_tokens(2_340_000.0), "2.3M");
        assert_eq!(format_tokens(3e9), "3.0B");
        assert_eq!(format_pct(1.0, 3.0), "33%");
        assert_eq!(format_pct(1.0, 0.0), "—");
    }
}
