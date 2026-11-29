// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! What a variant pass leaves on the records: the findings it added, at
//! most [`MAX_VARIANT_FINDINGS`] and identical ones merged, and the
//! provenance entries (`super`'s module documentation).

use std::collections::HashSet;

use isonomic_audit_core::merge::{append_new_findings, finding_signature};
use isonomic_audit_core::registry::{BatchMeta, InvestigateOutput};
use isonomic_audit_core::types::{AnalysisEntry, AnalysisPhase, FileRecord, Finding, Usage};
use isonomic_audit_core::{Num, StoreError};
use serde_json::{Map, Value};

use super::super::invoke::Run;
use super::MAX_VARIANT_FINDINGS;

/// The findings of `res` new to `rec`, identical ones (slug and title)
/// merged, at most `room`.
fn fresh(rec: &FileRecord, findings: &[Finding], room: usize) -> Vec<Finding> {
    let mut seen: HashSet<String> =
        rec.findings.iter().map(|f| finding_signature(&f.vuln_slug, &f.title)).collect();
    let new = findings.iter().filter(|f| seen.insert(finding_signature(&f.vuln_slug, &f.title)));
    new.take(room).cloned().collect()
}

/// Adds one pass's findings to their records, with the provenance entries.
/// Only files the pass was given count. Returns the IDs added, by file.
pub(super) fn found(
    run: &Run<'_>,
    source: &str,
    batch: &[FileRecord],
    out: &InvestigateOutput,
    config: &Map<String, Value>,
) -> Result<Vec<(String, Vec<String>)>, StoreError> {
    let o = run.o;
    let allowed: HashSet<&str> = batch.iter().map(|r| r.file_path.as_str()).collect();
    let mut touched: Vec<(FileRecord, Vec<String>)> = Vec::new();
    let (mut room, mut dropped) = (MAX_VARIANT_FINDINGS, 0);
    for res in out.results.iter().filter(|r| allowed.contains(r.file_path.as_str())) {
        if res.findings.is_empty() || touched.iter().any(|(r, _)| r.file_path == res.file_path) {
            continue;
        }
        let Some(mut rec) = o.store.read_file_record(&o.project_id, &res.file_path)? else {
            continue;
        };
        let all = fresh(&rec, &res.findings, usize::MAX);
        let kept: Vec<Finding> = all.iter().take(room).cloned().collect();
        dropped += all.len() - kept.len();
        room -= kept.len();
        let before = rec.findings.len();
        append_new_findings(&mut rec, kept, run.run_id());
        let ids: Vec<String> =
            rec.findings[before..].iter().filter_map(|f| f.finding_id.clone()).collect();
        if !ids.is_empty() {
            touched.push((rec, ids));
        }
    }
    if dropped > 0 {
        run.warn(format!(
            "[isonomic-audit] variant pass: {dropped} finding(s) over the cap of \
             {MAX_VARIANT_FINDINGS} not added"
        ));
    }
    if !touched.iter().any(|(r, _)| r.file_path == source)
        && let Some(rec) = o.store.read_file_record(&o.project_id, source)?
    {
        touched.push((rec, Vec::new()));
    }
    write(run, touched, config, &out.meta)
}

/// Records a failed pass on the source, so a resumed run does not retry it.
pub(super) fn failed(
    run: &Run<'_>,
    source: &str,
    config: &Map<String, Value>,
    error: &str,
) -> Result<(), StoreError> {
    let o = run.o;
    let Some(rec) = o.store.read_file_record(&o.project_id, source)? else { return Ok(()) };
    let mut config = config.clone();
    config.insert("variantError".into(), Value::String(error.to_owned()));
    write(run, vec![(rec, Vec::new())], &config, &BatchMeta::default()).map(|_| ())
}

/// One `revalidate` entry per record, the pass's cost split evenly.
fn write(
    run: &Run<'_>,
    touched: Vec<(FileRecord, Vec<String>)>,
    config: &Map<String, Value>,
    meta: &BatchMeta,
) -> Result<Vec<(String, Vec<String>)>, StoreError> {
    let o = run.o;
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
