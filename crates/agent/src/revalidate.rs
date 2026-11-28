// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1's `runRevalidateIdRepairLoop` (`agents/shared.ts`): after the
//! revalidation answer parses, reconcile it; while a requested finding has
//! no verdict, ask the same conversation, without tools, for just the
//! missing ones, up to `max_repairs` times. Repaired verdicts are appended,
//! so first-match-wins reconciliation only fills gaps.

use std::future::Future;

use isonomic_audit_core::registry::{
    InvestigateError, RawResponseKind, RevalidateRawResponse, RevalidateVerdict,
};

use crate::parse::parse_revalidate_verdicts;
use crate::prompt::id_repair_prompt;
use crate::reconcile::{ExpectedFinding, reconcile};

/// R1's `maxRepairs` default.
pub const MAX_ID_REPAIRS: usize = 2;

/// A tool-less turn in the same conversation. `Ok(None)` when the call
/// failed (R1's `undefined`); an error only for a quota stop or a cancel.
pub trait FollowUp {
    fn follow_up(
        &mut self,
        prompt: &str,
    ) -> impl Future<Output = Result<Option<String>, InvestigateError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct IdRepairOutcome {
    pub verdicts: Vec<RevalidateVerdict>,
    pub raw_responses: Vec<RevalidateRawResponse>,
    pub repair_attempts: usize,
}

pub async fn run_id_repair_loop<F: FollowUp + Send>(
    expected: &[ExpectedFinding],
    verdicts: Vec<RevalidateVerdict>,
    initial_raw: &str,
    mut follow: Option<&mut F>,
    max_repairs: usize,
    emit: &(dyn Fn(String) + Sync),
) -> Result<IdRepairOutcome, InvestigateError> {
    let mut out = IdRepairOutcome {
        raw_responses: vec![RevalidateRawResponse {
            kind: RawResponseKind::Initial,
            prompt: None,
            raw_text: initial_raw.to_owned(),
            parsed_count: Some(verdicts.len()),
        }],
        verdicts,
        repair_attempts: 0,
    };
    while out.repair_attempts < max_repairs {
        let rec = reconcile(expected, &out.verdicts);
        if rec.missing.is_empty() {
            break;
        }
        let Some(f) = follow.as_deref_mut() else { break };
        out.repair_attempts += 1;
        emit(format!(
            "{}/{} verdict(s) missing after reconciliation; requesting id-repair (attempt {}/{max_repairs})",
            rec.missing.len(),
            expected.len(),
            out.repair_attempts
        ));
        let unmatched: Vec<RevalidateVerdict> =
            rec.unknown.iter().chain(&rec.ambiguous).cloned().collect();
        let prompt = id_repair_prompt(rec.matches.len(), &rec.missing, &unmatched);
        let raw = |raw_text: String, parsed_count| RevalidateRawResponse {
            kind: RawResponseKind::IdRepair,
            prompt: Some(prompt.clone()),
            raw_text,
            parsed_count,
        };
        let Some(text) = f.follow_up(&prompt).await? else {
            out.raw_responses.push(raw("(follow-up failed)".to_owned(), None));
            break;
        };
        let repaired = match parse_revalidate_verdicts(&text) {
            Ok(v) => v,
            Err(_) => {
                out.raw_responses.push(raw(text, None));
                emit("id-repair response was not parseable JSON; stopping repair".to_owned());
                break;
            }
        };
        out.raw_responses.push(raw(text, Some(repaired.len())));
        if repaired.is_empty() {
            break;
        }
        out.verdicts.extend(repaired);
    }
    Ok(out)
}
