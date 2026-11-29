// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The assessment pass (`report --maturity`) against a scripted client
//! that reports a price: the tool loop runs with the prompt as given, and
//! the cost limit winds it down to the final-answer ask, which the output
//! names.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use isonomic_audit_agent::investigator::{ChatInvestigator, LoopConfig};
use isonomic_audit_core::registry::{AssessParams, CancelToken, Investigator, TokenMeter};
use isonomic_audit_model::protocol::{Block, Conversation, Role, ToolChoice, Turn, Usage};
use isonomic_audit_model::{CallOptions, ModelClient, ModelDescription, ModelError, Reply};
use serde_json::json;

/// Answers with a tool call until it has been called `tool_turns` times
/// or tools are turned off, then with text; each reply costs `cost`.
struct Scripted {
    tool_turns: usize,
    cost: f64,
    seen: Mutex<Vec<Conversation>>,
}

#[async_trait]
impl ModelClient for Scripted {
    async fn send(&self, conv: &Conversation, _: &CallOptions) -> Result<Reply, ModelError> {
        let mut seen = self.seen.lock().unwrap();
        seen.push(conv.clone());
        let ask = conv.tool_choice == Some(ToolChoice::None);
        let block = if seen.len() <= self.tool_turns && !ask {
            Block::ToolUse {
                id: format!("c{}", seen.len()),
                name: "list_dir".into(),
                input: json!({}),
            }
        } else {
            Block::text("the answer")
        };
        let turn = Turn { id: None, role: Role::Assistant, blocks: vec![block] };
        Ok(Reply {
            conversation: Conversation { turns: vec![turn], ..Default::default() },
            usage: Usage { input_tokens: Some(10), output_tokens: Some(5), ..Default::default() },
            cost_usd: Some(self.cost),
            duration_ms: 1,
        })
    }

    fn describe(&self) -> ModelDescription {
        ModelDescription { name: "scripted".into(), context_tokens: None, tool_calls: true }
    }
}

async fn assess(tool_turns: usize, max_cost: Option<f64>) -> (Arc<Scripted>, Option<String>, f64) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.sol"), "contract A {}\n").unwrap();
    let client = Arc::new(Scripted { tool_turns, cost: 0.3, seen: Mutex::new(vec![]) });
    let inv = ChatInvestigator::new(client.clone(), LoopConfig::default());
    let sink = |_| {};
    let out = inv
        .assess(AssessParams {
            project_root: dir.path().to_path_buf(),
            prompt: "rate the project".into(),
            config: Default::default(),
            cancel: CancelToken::new(),
            project_id: "p".into(),
            on_progress: &sink,
            tokens: TokenMeter::new(),
            max_cost_usd: max_cost,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.text, "the answer");
    (client, out.limit, out.meta.cost_usd.unwrap())
}

#[tokio::test]
async fn the_pass_runs_its_tool_turns_with_the_prompt_as_given() {
    let (client, limit, cost) = assess(2, None).await;
    let seen = client.seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert_eq!(seen[0].turns[0], Turn::user_text("rate the project"));
    assert!(seen[0].tools.iter().any(|t| t.name == "sol_entry_points"));
    assert_eq!(limit, None);
    assert!((cost - 0.9).abs() < 1e-9);
}

#[tokio::test]
async fn the_cost_limit_asks_for_the_answer() {
    let (client, limit, _) = assess(5, Some(0.5)).await;
    let seen = client.seen.lock().unwrap();
    assert_eq!(seen.len(), 3, "two tool turns reach $0.60, then the final ask");
    assert_eq!(seen[2].tool_choice, Some(ToolChoice::None));
    assert_eq!(limit.as_deref(), Some("cost budget"));
}
