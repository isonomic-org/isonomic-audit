// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Variant analysis (spec 5.10, from C6): when revalidation confirms a
//! finding, one follow-up pass looks for the same root cause elsewhere in
//! the project. It runs after the run's revalidation batches:
//!
//! - Eligible are the findings this run confirmed (`true-positive`) that a
//!   full `process` run produced: a hand-run audit, the run whose lens
//!   scope defaults to `all`. A finding from a run over a diff or listed
//!   files (the pull request job), from an earlier revalidation run, or
//!   with no producing run on record gets no pass.
//! - Findings sharing a root cause get one pass between them: the key is
//!   the file's language (TypeScript and JavaScript together) and the
//!   slug, and for an `other` slug also the title. The most severe finding
//!   stands for the group.
//! - At most `max_variant_passes` passes, most severe root cause first;
//!   budgets and the stop are checked before each.
//! - A pass is the investigator with its usual tools, over the project's
//!   files of the same language (at most [`MAX_VARIANT_TARGETS`]). The
//!   findings it reports are added to their records as this run's, and
//!   revalidated by this run like any other. They come from a revalidation
//!   run, so none of them is eligible for a pass: exactly one level.
//!
//! Provenance, in existing fields: each file a pass added findings to, and
//! the original finding's file, gets a `revalidate` analysis entry whose
//! `modelConfig` carries `variantOf` (the original finding's ID),
//! `variantOfFile` and, where it added any, `variantFindings` (their IDs).

use std::collections::{BTreeMap, HashMap, HashSet};

use isonomic_audit_agent::prompt::{
    AssembleParams, PROMPT_VERSION, assemble_prompt, language_for_file, languages_for_batch,
    variant_prompt,
};
use isonomic_audit_core::Num;
use isonomic_audit_core::merge::{append_new_findings, finding_signature};
use isonomic_audit_core::registry::{
    AgentProgress, InvestigateError, InvestigateOutput, ProgressKind,
};
use isonomic_audit_core::types::{
    AnalysisEntry, AnalysisPhase, FileRecord, Finding, InvocationMode, RunType, Usage, Verdict,
};
use isonomic_audit_core::{Store, StoreError};
use isonomic_audit_scanner::tech::read_tech_json;
use serde_json::{Map, Value};

use super::invoke::Run;
use super::invoke::hunt::Tally;
use crate::process::{ProcessProgress, ProgressType, emit};

/// `revalidate`'s default cap on variant passes per run.
pub const DEFAULT_MAX_VARIANT_PASSES: usize = 5;

/// The most files one variant pass is given to report in.
pub const MAX_VARIANT_TARGETS: usize = 200;

/// One root cause and the confirmed finding that stands for it.
struct Cause {
    path: String,
    finding: Finding,
}

fn family(path: &str) -> &'static str {
    match language_for_file(path) {
        Some("javascript") => "typescript",
        Some(l) => l,
        None => "",
    }
}

/// The root-cause key findings are grouped by.
fn root_cause(path: &str, f: &Finding) -> String {
    let slug = f.vuln_slug.trim().to_lowercase();
    if slug == "other" || slug.starts_with("other-") {
        format!("{}\0{}", family(path), finding_signature(&slug, &f.title))
    } else {
        format!("{}\0{slug}", family(path))
    }
}

/// Whether `run_id` is a full `process` run (a hand-run audit).
fn hand_run(store: &Store, pid: &str, run_id: &str, seen: &mut HashMap<String, bool>) -> bool {
    *seen.entry(run_id.to_owned()).or_insert_with(|| {
        store.read_run_meta(pid, run_id).is_ok_and(|m| {
            m.kind == RunType::Process
                && m.processor_config.and_then(|c| c.invocation_mode) == Some(InvocationMode::Scan)
        })
    })
}

/// The root causes this run confirmed, most severe first, one finding
/// each.
fn causes(store: &Store, pid: &str, run_id: &str, all: &[FileRecord]) -> Vec<Cause> {
    let mut seen = HashMap::new();
    let mut found: Vec<Cause> = Vec::new();
    for r in all {
        for f in &r.findings {
            let confirmed = f
                .revalidation
                .as_ref()
                .is_some_and(|v| v.verdict == Verdict::TruePositive && v.run_id == run_id);
            let produced = f.produced_by_run_id.as_deref();
            if confirmed && produced.is_some_and(|p| hand_run(store, pid, p, &mut seen)) {
                found.push(Cause { path: r.file_path.clone(), finding: f.clone() });
            }
        }
    }
    // Stable: records come in path order, findings in record order.
    found.sort_by_key(|c| c.finding.severity as u8);
    let mut keys = HashSet::new();
    found.retain(|c| keys.insert(root_cause(&c.path, &c.finding)));
    found
}

/// The files a pass over `source` may report in: the project's files of
/// its language, `source` first, at most [`MAX_VARIANT_TARGETS`].
fn targets(pid: &str, source: &str, all: &[FileRecord]) -> Vec<FileRecord> {
    let fam = family(source);
    let mut paths: Vec<&str> = vec![source];
    paths.extend(
        all.iter().map(|r| r.file_path.as_str()).filter(|p| *p != source && family(p) == fam),
    );
    paths.truncate(MAX_VARIANT_TARGETS);
    // Scanner hits and earlier findings are not what this pass is about.
    paths.into_iter().map(|p| FileRecord::new(pid, p)).collect()
}

fn progress_error(run: &Run<'_>, idx: usize, message: String) {
    emit(
        &run.o.on_progress,
        ProcessProgress {
            kind: ProgressType::AgentProgress,
            message: message.clone(),
            batch_index: Some(idx),
            total_batches: Some(run.total()),
            agent_progress: Some(AgentProgress {
                kind: ProgressKind::Error,
                message,
                candidate_file: None,
            }),
        },
    );
}

/// Runs the variant passes. Returns the findings they added, by file.
pub(super) async fn hunt(run: &Run<'_>) -> Result<BTreeMap<String, Vec<String>>, StoreError> {
    let o = run.o;
    let all = o.store.load_all_file_records(&o.project_id)?;
    let mut causes = causes(&o.store, &o.project_id, run.run_id(), &all);
    let over = causes.len().saturating_sub(o.max_variant_passes);
    causes.truncate(o.max_variant_passes);
    run.tally(Tally::Skipped, over);
    let tags = read_tech_json(o.store.root(), &o.project_id).map(|t| t.tags).unwrap_or_default();
    let mut added: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let n = causes.len();
    for (k, cause) in causes.into_iter().enumerate() {
        run.check_budgets();
        if run.stop.is_cancelled() || o.cancel.is_cancelled() {
            break;
        }
        let idx = run.total().saturating_sub(1);
        let batch = targets(&o.project_id, &cause.path, &all);
        let paths: Vec<&str> = batch.iter().map(|r| r.file_path.as_str()).collect();
        let langs = languages_for_batch(&paths);
        let base = assemble_prompt(&AssembleParams {
            detected_tags: &tags,
            batch_slugs: std::slice::from_ref(&cause.finding.vuln_slug),
            batch_languages: Some(&langs),
            project_info: None,
            prompt_append: None,
        })
        .prompt;
        let prompt = variant_prompt(&base, &cause.path, &cause.finding);
        let id = cause.finding.finding_id.clone().unwrap_or_default();
        let mut config = o.config.clone();
        config.insert("promptVersion".into(), Value::String(PROMPT_VERSION.into()));
        config.insert("variantOf".into(), Value::String(id.clone()));
        config.insert("variantOfFile".into(), Value::String(cause.path.clone()));
        run.emit(
            ProgressType::BatchComplete,
            format!(
                "Variant pass {}/{n}: {} from a confirmed finding, over {} file(s)",
                k + 1,
                cause.finding.vuln_slug,
                batch.len()
            ),
            idx,
        );
        run.tally(Tally::Passes, 1);
        match run.hunt(&batch, prompt, config.clone(), idx).await {
            Ok(out) => {
                for (path, ids) in record(run, &cause.path, &batch, &out, &config)? {
                    run.tally(Tally::Findings, ids.len());
                    added.entry(path).or_default().extend(ids);
                }
            }
            Err(InvestigateError::Cancelled | InvestigateError::QuotaExhausted(_)) => break,
            Err(e) => {
                run.tally(Tally::Errors, 1);
                progress_error(run, idx, format!("Variant pass {}/{n} failed: {e}", k + 1));
            }
        }
    }
    Ok(added)
}

/// Adds one pass's findings to their records, with the provenance entries.
/// Returns the IDs added, by file.
fn record(
    run: &Run<'_>,
    source: &str,
    batch: &[FileRecord],
    out: &InvestigateOutput,
    config: &Map<String, Value>,
) -> Result<Vec<(String, Vec<String>)>, StoreError> {
    let o = run.o;
    let allowed: HashSet<&str> = batch.iter().map(|r| r.file_path.as_str()).collect();
    let mut touched: Vec<(FileRecord, Vec<String>)> = Vec::new();
    for res in out.results.iter().filter(|r| allowed.contains(r.file_path.as_str())) {
        if res.findings.is_empty() && res.file_path != source {
            continue;
        }
        let Some(mut rec) = o.store.read_file_record(&o.project_id, &res.file_path)? else {
            continue;
        };
        let before = rec.findings.len();
        append_new_findings(&mut rec, res.findings.clone(), run.run_id());
        let ids = rec.findings[before..].iter().filter_map(|f| f.finding_id.clone()).collect();
        touched.push((rec, ids));
    }
    if !touched.iter().any(|(r, _)| r.file_path == source)
        && let Some(rec) = o.store.read_file_record(&o.project_id, source)?
    {
        touched.push((rec, Vec::new()));
    }
    touched.retain(|(r, ids)| !ids.is_empty() || r.file_path == source);
    let meta = &out.meta;
    let n = touched.len().max(1) as f64;
    let usage = meta.usage.as_ref().map(|u| Usage {
        input_tokens: Num(u.input_tokens.get() / n),
        output_tokens: Num(u.output_tokens.get() / n),
        cache_read_input_tokens: Num(u.cache_read_input_tokens.get() / n),
        cache_creation_input_tokens: Num(u.cache_creation_input_tokens.get() / n),
        extra: Default::default(),
    });
    let at = o.store.now_iso();
    let mut added = Vec::new();
    for (mut rec, ids) in touched {
        let mut model_config = config.clone();
        if !ids.is_empty() {
            model_config.insert("variantFindings".into(), Value::from(ids.clone()));
        }
        rec.analysis_history.push(AnalysisEntry {
            run_id: run.run_id().to_owned(),
            investigated_at: at.clone(),
            duration_ms: Num(meta.duration_ms / n),
            duration_api_ms: meta.duration_api_ms.map(|d| Num(d / n)),
            agent_type: o.investigator.agent_type().to_owned(),
            model: o.model.clone(),
            model_config,
            agent_session_id: meta.agent_session_id.clone(),
            finding_count: Num::from(ids.len()),
            num_turns: meta.num_turns.map(|t| Num(t / n)),
            phase: Some(AnalysisPhase::Revalidate),
            cost_usd: meta.cost_usd.map(|c| Num(c / n)),
            usage: usage.clone(),
            refusal: meta.refusal.clone(),
            reinvestigate_marker: None,
            extra: Default::default(),
        });
        if let Some(enrich) = &o.enrich
            && let Err(e) = enrich(&mut rec, run.root())
        {
            eprintln!("[isonomic-audit] enrich failed for {}: {e}", rec.file_path);
        }
        o.store.write_file_record(&rec)?;
        if !ids.is_empty() {
            added.push((rec.file_path.clone(), ids));
        }
    }
    Ok(added)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(slug: &str, title: &str) -> Finding {
        serde_json::from_value(serde_json::json!({"severity": "HIGH", "vulnSlug": slug,
            "title": title, "description": "d", "lineNumbers": [1], "recommendation": "r",
            "confidence": "high"}))
        .unwrap()
    }

    #[test]
    fn root_cause_keys() {
        let k = |p, s, t| root_cause(p, &f(s, t));
        assert_eq!(k("a.ts", "sqli", "one"), k("b/c.js", "sqli", "two"), "ts and js together");
        assert_ne!(k("a.ts", "sqli", "one"), k("a.py", "sqli", "one"), "other language");
        assert_ne!(k("a.ts", "sqli", "x"), k("a.ts", "xss", "x"));
        assert_ne!(k("a.ts", "other-logic", "one"), k("a.ts", "other-logic", "two"));
        assert_eq!(k("a.ts", "other", " One "), k("b.ts", "OTHER", "one"));
    }
}
