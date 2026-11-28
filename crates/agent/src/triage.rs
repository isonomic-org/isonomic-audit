// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of the model half of R1's `triage.ts`: a lightweight priority call
//! with no tools and no code reading. One turn: the prompt, the answer.

use std::sync::LazyLock;

use isonomic_audit_core::registry::{CancelToken, InvestigateError};
use isonomic_audit_core::types::{Exploitability, Finding, Impact, Priority};
use isonomic_audit_model::protocol::{Conversation, ToolChoice, Turn};
use isonomic_audit_model::{CallOptions, ModelClient, ModelError, Reply};
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;

use crate::js::{js_prefix, js_trim};
use crate::prompt::fill;

const TRIAGE: &str = include_str!("../prompts/triage.md");

/// R1's project-info cut for triage, in UTF-16 units.
const INFO_CHARS: usize = 2000;

/// R1's `TRIAGE_BATCH_SIZE`.
pub const TRIAGE_BATCH_SIZE: usize = 30;

/// One finding to triage, with its file.
pub struct TriageItem<'a> {
    pub file_path: &'a str,
    pub finding: &'a Finding,
}

#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct TriageVerdict {
    pub title: String,
    pub priority: Priority,
    pub exploitability: Exploitability,
    pub impact: Impact,
    pub reasoning: String,
}

fn json_str<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

pub fn build_triage_prompt(items: &[TriageItem<'_>], project_info: &str) -> String {
    let list: Vec<String> = items
        .iter()
        .enumerate()
        .map(|(i, it)| {
            let f = it.finding;
            let lines: Vec<String> = f.line_numbers.iter().map(|n| n.to_string()).collect();
            format!(
                "### {}. {}\n- **File:** `{}`\n- **Severity:** {}\n- **Slug:** {}\n- **Lines:** {}\n- **Confidence:** {}\n- **Description:** {}",
                i + 1,
                f.title,
                it.file_path,
                f.severity.as_str(),
                f.vuln_slug,
                lines.join(", "),
                json_str(&f.confidence),
                f.description
            )
        })
        .collect();
    let info = if project_info.is_empty() {
        String::new()
    } else {
        format!("## Project Context (summary only)\n\n{}\n", js_prefix(project_info, INFO_CHARS))
    };
    fill(TRIAGE, &[("{{project_info}}", &info), ("{{findings}}", &list.join("\n\n"))])
}

static JSON_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"```json\s*((?s:.*?))```").expect("static regex"));

/// R1's reading of the answer: the first ```` ```json ```` block, else the
/// whole text; unparseable JSON gives no verdicts. R1 stores whatever the
/// entries hold; ours are typed, so an entry with a missing or unknown
/// field is dropped. An answer that parses but is not an array fails the
/// batch, as it does in R1.
pub fn parse_triage_verdicts(text: &str) -> Result<Vec<TriageVerdict>, String> {
    let body = match JSON_BLOCK.captures(text).and_then(|c| c.get(1)) {
        Some(m) => js_trim(m.as_str()),
        None => js_trim(text),
    };
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Array(items)) => {
            Ok(items.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect())
        }
        Ok(_) => Err("verdicts is not iterable".to_owned()),
        Err(_) => Ok(Vec::new()),
    }
}

/// One tool-less turn.
pub async fn ask(
    client: &dyn ModelClient,
    prompt: String,
    timeout: std::time::Duration,
    cancel: CancelToken,
) -> Result<Reply, InvestigateError> {
    let conv = Conversation {
        turns: vec![Turn::user_text(prompt)],
        tool_choice: Some(ToolChoice::None),
        ..Default::default()
    };
    client.send(&conv, &CallOptions { timeout, cancel: Some(cancel) }).await.map_err(|e| match e {
        ModelError::Quota(q) => InvestigateError::QuotaExhausted(q.message),
        ModelError::Cancelled => InvestigateError::Cancelled,
        other => InvestigateError::Failed(other.to_string()),
    })
}
