// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Variant analysis (spec 5.10, from C6): when revalidation confirms a
//! finding, one follow-up pass looks for the same root cause elsewhere in
//! the project. It runs after the run's revalidation batches:
//!
//! - Only in a revalidation run (`revalidate --run-id` naming a `process`
//!   run gets none). Eligible are the findings this run confirmed
//!   (`true-positive`) that a full `process` run produced: a hand-run
//!   audit, the run whose lens scope defaults to `all`. A finding from a
//!   run over a diff or listed files (the pull request job), from a
//!   revalidation run, with no producing run on record, or in a file of no
//!   known language gets none.
//! - Findings sharing a root cause get one pass between them: the key is
//!   the file's language (TypeScript and JavaScript together) and the
//!   slug, and for an `other` slug also the title. The most severe finding
//!   stands for the group.
//! - At most `max_variant_passes` passes in a run, most severe root cause
//!   first; budgets, the stop and the cancel are checked before each. A
//!   resumed run (`--run-id`) skips the root causes it already had a pass
//!   for, failed ones included, and counts them toward the cap; a pass
//!   stopped by a quota, budget or cancel is not recorded and runs again.
//! - A pass is the investigator with its usual tools, over the project's
//!   files of the same language (at most [`MAX_VARIANT_TARGETS`]). The
//!   findings it reports are added to their records as this run's (at most
//!   [`MAX_VARIANT_FINDINGS`], identical ones in a file merged) and
//!   revalidated by this run like any other. They come from a revalidation
//!   run, so none of them is eligible for a pass: exactly one level.
//! - A store error in the phase is a warning and a failed pass, not a
//!   failed run: the verdicts are already written.
//!
//! Provenance, in existing fields: the original finding's file, and each
//! file a pass added findings to, gets a `revalidate` analysis entry whose
//! `modelConfig` carries `variantOf` (the original finding's ID),
//! `variantOfFile`, and where it added any `variantFindings` (their IDs),
//! or for a failed pass `variantError`.

mod record;

use std::collections::{BTreeMap, HashMap, HashSet};

use isonomic_audit_agent::prompt::{
    AssembleParams, PROMPT_VERSION, assemble_prompt, language_for_file, languages_for_batch,
    variant_prompt,
};
use isonomic_audit_core::merge::finding_signature;
use isonomic_audit_core::registry::{AgentProgress, InvestigateError, ProgressKind};
use isonomic_audit_core::types::{FileRecord, Finding, InvocationMode, RunType, Verdict};
use isonomic_audit_core::{Store, StoreError};
use isonomic_audit_scanner::tech::read_tech_json;
use serde_json::Value;

use super::invoke::Run;
use super::invoke::hunt::Tally;
use crate::process::{ProcessProgress, ProgressType, emit};

/// `revalidate`'s default cap on variant passes per run.
pub const DEFAULT_MAX_VARIANT_PASSES: usize = 5;

/// The most files one variant pass is given to report in.
pub const MAX_VARIANT_TARGETS: usize = 200;

/// The most findings one variant pass adds, in the order reported.
pub const MAX_VARIANT_FINDINGS: usize = 10;

/// One root cause and the confirmed finding that stands for it.
struct Cause {
    path: String,
    finding: Finding,
}

/// The language a file is grouped by; `None` (no known language): no pass.
fn family(path: &str) -> Option<&'static str> {
    match language_for_file(path)? {
        "javascript" => Some("typescript"),
        l => Some(l),
    }
}

/// The root-cause key findings are grouped by.
fn root_cause(lang: &str, f: &Finding) -> String {
    let slug = f.vuln_slug.trim().to_lowercase();
    if slug == "other" || slug.starts_with("other-") {
        format!("{lang}\0{}", finding_signature(&slug, &f.title))
    } else {
        format!("{lang}\0{slug}")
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

/// The IDs of the findings this run already had a variant pass for.
fn hunted(run_id: &str, all: &[FileRecord]) -> HashSet<String> {
    let entries = all.iter().flat_map(|r| &r.analysis_history).filter(|h| h.run_id == run_id);
    entries.filter_map(|h| h.model_config.get("variantOf")?.as_str().map(str::to_owned)).collect()
}

/// The root causes this run confirmed and has had no pass for, most severe
/// first, one finding each; and how many it had a pass for.
fn causes(store: &Store, pid: &str, run_id: &str, all: &[FileRecord]) -> (Vec<Cause>, usize) {
    let done = hunted(run_id, all);
    let mut seen = HashMap::new();
    let mut found: Vec<(String, Cause)> = Vec::new();
    for r in all {
        let Some(lang) = family(&r.file_path) else { continue };
        for f in &r.findings {
            let confirmed = f
                .revalidation
                .as_ref()
                .is_some_and(|v| v.verdict == Verdict::TruePositive && v.run_id == run_id);
            let produced = f.produced_by_run_id.as_deref().filter(|p| *p != run_id);
            if confirmed && produced.is_some_and(|p| hand_run(store, pid, p, &mut seen)) {
                let key = root_cause(lang, f);
                found.push((key, Cause { path: r.file_path.clone(), finding: f.clone() }));
            }
        }
    }
    // Stable: records come in path order, findings in record order.
    found.sort_by_key(|(_, c)| super::rank(c.finding.severity));
    let is_done = |c: &Cause| c.finding.finding_id.as_ref().is_some_and(|id| done.contains(id));
    let done_keys: HashSet<String> =
        found.iter().filter(|(_, c)| is_done(c)).map(|(k, _)| k.clone()).collect();
    let mut keys = HashSet::new();
    found.retain(|(k, _)| !done_keys.contains(k) && keys.insert(k.clone()));
    (found.into_iter().map(|(_, c)| c).collect(), done_keys.len())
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

/// A line of the variant phase, as an agent progress event of its own.
fn say(run: &Run<'_>, kind: ProgressKind, message: String) {
    emit(
        &run.o.on_progress,
        ProcessProgress {
            kind: ProgressType::AgentProgress,
            message: message.clone(),
            batch_index: None,
            total_batches: None,
            agent_progress: Some(AgentProgress { kind, message, candidate_file: None }),
        },
    );
}

/// A store error: a warning and a failed pass.
fn store_error(run: &Run<'_>, e: StoreError) {
    let message = format!("[isonomic-audit] variant pass: {e}");
    say(run, ProgressKind::Error, message.clone());
    run.tally(Tally::Errors, 1);
    run.warn(message);
}

/// Runs the variant passes. Returns the findings they added, by file.
pub(super) async fn hunt(run: &Run<'_>) -> BTreeMap<String, Vec<String>> {
    let o = run.o;
    let mut added: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let revalidation = o
        .store
        .read_run_meta(&o.project_id, run.run_id())
        .is_ok_and(|m| m.kind == RunType::Revalidate);
    if !revalidation {
        return added;
    }
    let all = match o.store.load_all_file_records(&o.project_id) {
        Ok(all) => all,
        Err(e) => {
            store_error(run, e);
            return added;
        }
    };
    let (mut causes, done) = causes(&o.store, &o.project_id, run.run_id(), &all);
    let room = o.max_variant_passes.saturating_sub(done);
    run.tally(Tally::Skipped, causes.len().saturating_sub(room));
    causes.truncate(room);
    let tags = read_tech_json(o.store.root(), &o.project_id).map(|t| t.tags).unwrap_or_default();
    let n = causes.len();
    for (k, cause) in causes.into_iter().enumerate() {
        run.check_budgets();
        if run.stop.is_cancelled() || o.cancel.is_cancelled() {
            break;
        }
        let batch = targets(&o.project_id, &cause.path, &all);
        let paths: Vec<&str> = batch.iter().map(|r| r.file_path.as_str()).collect();
        let langs = languages_for_batch(&paths);
        let base = assemble_prompt(&AssembleParams {
            detected_tags: &tags,
            batch_slugs: std::slice::from_ref(&cause.finding.vuln_slug),
            batch_languages: Some(&langs),
            project_info: None,
            prompt_append: None,
            l2_chains: &[],
            threat_profiles: &[],
        })
        .prompt;
        let prompt = variant_prompt(&base, &cause.path, &cause.finding);
        let id = cause.finding.finding_id.clone().unwrap_or_default();
        let mut config = o.config.clone();
        config.insert("promptVersion".into(), Value::String(PROMPT_VERSION.into()));
        config.insert("variantOf".into(), Value::String(id));
        config.insert("variantOfFile".into(), Value::String(cause.path.clone()));
        let label = format!("Variant pass {}/{n}", k + 1);
        say(
            run,
            ProgressKind::Started,
            format!(
                "{label}: {} from a confirmed finding, over {} file(s)",
                cause.finding.vuln_slug,
                batch.len()
            ),
        );
        run.tally(Tally::Passes, 1);
        let res = run.hunt(&batch, prompt, config.clone(), k).await;
        let recorded = match res {
            Ok(out) => record::found(run, &cause.path, &batch, &out, &config),
            Err(InvestigateError::Cancelled | InvestigateError::QuotaExhausted(_)) => break,
            Err(e) => {
                run.tally(Tally::Errors, 1);
                say(run, ProgressKind::Error, format!("{label} failed: {e}"));
                record::failed(run, &cause.path, &config, &e.to_string()).map(|_| Vec::new())
            }
        };
        match recorded {
            Ok(found) => {
                for (path, ids) in found {
                    run.tally(Tally::Findings, ids.len());
                    added.entry(path).or_default().extend(ids);
                }
            }
            Err(e) => store_error(run, e),
        }
    }
    added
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
    fn root_cause_keys_and_families() {
        let k = |p, s, t| root_cause(family(p).unwrap(), &f(s, t));
        assert_eq!(k("a.ts", "sqli", "one"), k("b/c.js", "sqli", "two"), "ts and js together");
        assert_ne!(k("a.ts", "sqli", "one"), k("a.py", "sqli", "one"), "other language");
        assert_ne!(k("a.ts", "sqli", "x"), k("a.ts", "xss", "x"));
        assert_ne!(k("a.ts", "other-logic", "one"), k("a.ts", "other-logic", "two"));
        assert_eq!(k("a.ts", "other", " One "), k("b.ts", "OTHER", "one"));
        assert_eq!(family("Dockerfile"), None, "no known language: no pass");
    }
}
