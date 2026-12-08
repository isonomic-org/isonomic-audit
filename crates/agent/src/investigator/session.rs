// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! One batch's conversation with the model: the tool loop, its limits, and
//! the tool-less follow-ups (repair turns, the refusal check) that R1 runs
//! by resuming the same session.

use std::sync::Arc;
use std::time::Duration;

use isonomic_audit_core::registry::{
    AgentProgress, CancelToken, InvestigateError, ProgressKind, ProgressSink, Spend, TokenMeter,
};
use isonomic_audit_model::protocol::{Block, Conversation, Role, ToolChoice, Turn};
use isonomic_audit_model::{CallOptions, ModelClient, ModelError, Reply};
use serde_json::Value;

use crate::prompt::{FINAL_ANSWER_TEMPLATE, MALFORMED_TOOL_TEMPLATE, fill};
use crate::tools::{TOOL_NAMES, ToolBox};

/// Why the tool loop stopped before the model gave its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exhausted {
    Turns,
    Tokens,
    Cost,
    MalformedCalls,
}

impl Exhausted {
    pub fn phrase(self) -> &'static str {
        match self {
            Exhausted::Turns => "turn limit",
            Exhausted::Tokens => "token budget",
            Exhausted::Cost => "cost budget",
            Exhausted::MalformedCalls => "limit on malformed tool calls",
        }
    }
}

/// The warning, given once, when a cost limit is set and the API reports
/// no price.
pub const COST_UNKNOWN: &str = "The model API reports no price, so the cost limit cannot be enforced; the token and duration limits still apply";

pub struct Session<'a> {
    client: &'a dyn ModelClient,
    tools: Arc<ToolBox>,
    pub conv: Conversation,
    opts: CallOptions,
    progress: ProgressSink<'a>,
    pub turns: u32,
    pub tool_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cached_tokens: u64,
    pub cost_usd: Option<f64>,
    pub api_ms: u64,
    /// The run-wide count every response is added to as it arrives; its
    /// token and cost limits stop the tool turns too.
    pub meter: TokenMeter,
    /// The tool turns stop once the session has cost this much.
    pub max_cost_usd: Option<f64>,
    /// The limit that stopped the tool turns, if one did.
    pub exhausted: Option<Exhausted>,
    /// Where each reply's use is also added, when set.
    pub spend: Option<Spend>,
    /// The cost limit cannot be enforced: a reply came with no price.
    cost_unknown_warned: bool,
}

fn map_err(e: ModelError) -> InvestigateError {
    match e {
        ModelError::Quota(q) => InvestigateError::QuotaExhausted(q.message),
        ModelError::Cancelled => InvestigateError::Cancelled,
        other => InvestigateError::Failed(other.to_string()),
    }
}

impl<'a> Session<'a> {
    pub fn new(
        client: &'a dyn ModelClient,
        tools: Arc<ToolBox>,
        prompt: String,
        timeout: Duration,
        cancel: CancelToken,
        progress: ProgressSink<'a>,
    ) -> Self {
        let conv = Conversation {
            turns: vec![Turn::user_text(prompt)],
            tools: tools.specs(),
            ..Default::default()
        };
        Session {
            client,
            tools,
            conv,
            opts: CallOptions { timeout, cancel: Some(cancel) },
            progress,
            turns: 0,
            tool_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            cached_tokens: 0,
            cost_usd: None,
            api_ms: 0,
            meter: TokenMeter::new(),
            max_cost_usd: None,
            exhausted: None,
            spend: None,
            cost_unknown_warned: false,
        }
    }

    pub fn tokens(&self) -> u64 {
        self.input_tokens + self.output_tokens
    }

    fn emit(&self, kind: ProgressKind, message: String, candidate_file: Option<String>) {
        (self.progress)(AgentProgress { kind, message, candidate_file });
    }

    async fn send(&mut self) -> Result<Reply, ModelError> {
        if self.opts.cancel.as_ref().is_some_and(CancelToken::is_cancelled) {
            return Err(ModelError::Cancelled);
        }
        let reply = self.client.send(&self.conv, &self.opts).await?;
        self.turns += 1;
        self.input_tokens += reply.usage.input_tokens.unwrap_or(0);
        self.output_tokens += reply.usage.output_tokens.unwrap_or(0);
        self.meter.add_reply(reply.usage.input_tokens, reply.usage.output_tokens, reply.cost_usd);
        self.cached_tokens += reply.usage.cached_input_tokens.unwrap_or(0);
        if let Some(c) = reply.cost_usd {
            *self.cost_usd.get_or_insert(0.0) += c;
        }
        if let Some(s) = &self.spend {
            s.add(
                reply.usage.input_tokens.unwrap_or(0),
                reply.usage.output_tokens.unwrap_or(0),
                reply.cost_usd,
            );
        }
        let cost_limited = self.max_cost_usd.is_some() || self.meter.has_cost_limit();
        if cost_limited && reply.cost_usd.is_none() && !self.cost_unknown_warned {
            self.cost_unknown_warned = true;
            self.emit(ProgressKind::Error, COST_UNKNOWN.to_owned(), None);
        }
        self.api_ms += reply.duration_ms;
        for t in reply.conversation.turns.iter().filter(|t| t.role == Role::Assistant) {
            self.conv.turns.push(Turn { id: None, ..t.clone() });
        }
        Ok(reply)
    }

    /// Runs tool turns until the model answers or a limit is reached; on a
    /// limit it asks once for the final answer. Returns the answer's text.
    pub async fn run(
        &mut self,
        max_turns: u32,
        max_tokens: Option<u64>,
    ) -> Result<String, InvestigateError> {
        let mut malformed_streak = 0;
        loop {
            let reply = self.send().await.map_err(map_err)?;
            let uses: Vec<(String, String, Value)> = last_assistant(&self.conv)
                .flat_map(|t| t.blocks.iter())
                .filter_map(|b| match b {
                    Block::ToolUse { id, name, input } => {
                        Some((id.clone(), name.clone(), input.clone()))
                    }
                    _ => None,
                })
                .collect();
            if uses.is_empty() {
                let elapsed = self.api_ms / 1000;
                self.emit(
                    ProgressKind::Thinking,
                    format!("Turn {} ({elapsed}s, {} tool calls)", self.turns, self.tool_calls),
                    None,
                );
                return Ok(reply.text());
            }
            let mut blocks = Vec::new();
            let mut malformed = false;
            for (id, name, input) in uses {
                self.tool_calls += 1;
                let (text, is_error) = match malformed_reason(&name, &input) {
                    Some(reason) => {
                        malformed = true;
                        (fill(MALFORMED_TOOL_TEMPLATE, &[("{{reason}}", &reason)]), true)
                    }
                    None => {
                        let target = target_of(&input);
                        self.emit(
                            ProgressKind::ToolUse,
                            if target.is_empty() {
                                name.clone()
                            } else {
                                format!("{name}: {target}")
                            },
                            (!target.is_empty()).then(|| target.clone()),
                        );
                        let tools = Arc::clone(&self.tools);
                        let out = tokio::task::spawn_blocking(move || tools.call(&name, &input))
                            .await
                            .map_err(|e| {
                                InvestigateError::Failed(format!("tool task failed: {e}"))
                            })?;
                        (out.text, out.is_error)
                    }
                };
                blocks.push(Block::ToolResult {
                    call_id: id,
                    content: vec![Block::text(text)],
                    is_error,
                });
            }
            malformed_streak = if malformed { malformed_streak + 1 } else { 0 };
            let limit = if malformed_streak >= 2 {
                Some(Exhausted::MalformedCalls)
            } else if self.turns >= max_turns {
                Some(Exhausted::Turns)
            } else if max_tokens.is_some_and(|m| self.tokens() >= m) || self.meter.exhausted() {
                Some(Exhausted::Tokens)
            } else if self.max_cost_usd.is_some_and(|m| self.cost_usd.unwrap_or(0.0) >= m)
                || self.meter.cost_exhausted()
            {
                Some(Exhausted::Cost)
            } else {
                None
            };
            if let Some(limit) = limit {
                self.exhausted = Some(limit);
                blocks.push(Block::text(fill(
                    FINAL_ANSWER_TEMPLATE,
                    &[("{{limit}}", limit.phrase())],
                )));
                self.conv.turns.push(Turn { id: None, role: Role::User, blocks });
                self.emit(
                    ProgressKind::Thinking,
                    format!("Reached the {}; asking for the final answer", limit.phrase()),
                    None,
                );
                self.conv.tool_choice = Some(ToolChoice::None);
                let reply = self.send().await.map_err(map_err)?;
                self.conv.tool_choice = None;
                return Ok(reply.text());
            }
            self.conv.turns.push(Turn { id: None, role: Role::User, blocks });
        }
    }

    /// A tool-less follow-up in the same conversation. `None` when the
    /// call fails, as R1's resumed follow-ups return `undefined`; a quota
    /// stop is the exception and stops the run.
    pub async fn follow_up(&mut self, prompt: &str) -> Result<Option<String>, InvestigateError> {
        self.conv.turns.push(Turn::user_text(prompt));
        self.conv.tool_choice = Some(ToolChoice::None);
        let out = self.send().await;
        self.conv.tool_choice = None;
        match out {
            Ok(r) => Ok(Some(r.text())),
            Err(ModelError::Quota(q)) => Err(InvestigateError::QuotaExhausted(q.message)),
            Err(ModelError::Cancelled) => Err(InvestigateError::Cancelled),
            Err(_) => Ok(None),
        }
    }
}

fn last_assistant(conv: &Conversation) -> impl Iterator<Item = &Turn> {
    conv.turns.last().filter(|t| t.role == Role::Assistant).into_iter()
}

/// Why a call cannot be run, before it reaches the tool: an unknown name
/// or arguments that are not a JSON object.
fn malformed_reason(name: &str, input: &Value) -> Option<String> {
    if !TOOL_NAMES.contains(&name) {
        let shown: String = name.chars().take(64).collect();
        return Some(format!("there is no tool named {shown:?}"));
    }
    if !input.is_object() {
        return Some("its arguments are not a JSON object".to_owned());
    }
    None
}

/// R1's progress label: the path or pattern, last three segments.
fn target_of(input: &Value) -> String {
    let t = ["path", "pattern", "glob"].iter().find_map(|k| input.get(*k).and_then(Value::as_str));
    match t {
        Some(t) => {
            let parts: Vec<&str> = t.split('/').collect();
            parts[parts.len().saturating_sub(3)..].join("/")
        }
        None => String::new(),
    }
}
