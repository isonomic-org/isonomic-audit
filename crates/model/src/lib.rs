// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The model client. One trait, [`ModelClient`], and three ways to reach a
//! model, chosen by `ai.mode`:
//!
//! - `isonomic`: the Isonomic AI API, after attestation verifies;
//! - `local`: a loopback endpoint speaking the same format, for development;
//! - `replay`: recorded exchanges, for tests and CI.
//!
//! Requests and replies are [`isonomic_model_protocol`] conversations; this
//! crate adds HTTP, retries, budgets and error classification only. The API's
//! shape is assumed (the spec's A1 to A4) and every assumption lives here.

mod attest;
mod build;
mod error;
mod http;
mod replay;

use std::time::Duration;

use async_trait::async_trait;
use isonomic_audit_core::registry::CancelToken;
pub use isonomic_model_protocol as protocol;
use isonomic_model_protocol::{Conversation, Usage};

pub use attest::{AttestationReport, Attestor, NotYetAvailable, Unverified};
pub use build::{ClientConfig, TRUSTED_HOST_ENV, build_client, check_key_endpoint};
pub use error::{ModelError, QuotaExhausted, classify_quota, is_transient};
pub use http::{ApiKey, HttpClient, RetryPolicy, is_loopback};
pub use replay::{Exchange, RecordedResponse, ReplayClient};

/// What a client says about its model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelDescription {
    pub name: String,
    /// The context window in tokens, when the API or config reports one.
    pub context_tokens: Option<u64>,
    pub tool_calls: bool,
}

/// Per-call settings.
#[derive(Clone, Debug)]
pub struct CallOptions {
    /// Wall-clock limit for one attempt.
    pub timeout: Duration,
    /// Cancels the call (for example when another batch hit the quota).
    pub cancel: Option<CancelToken>,
}

impl Default for CallOptions {
    fn default() -> Self {
        CallOptions { timeout: Duration::from_secs(600), cancel: None }
    }
}

/// A model's reply.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    /// The reply as a conversation: one assistant turn, with the model,
    /// usage and stop reason.
    pub conversation: Conversation,
    pub usage: Usage,
    /// Filled only when the API reports a price.
    pub cost_usd: Option<f64>,
    pub duration_ms: u64,
}

impl Reply {
    /// The assistant turn's text blocks, joined.
    pub fn text(&self) -> String {
        use isonomic_model_protocol::{Block, Role};
        let mut out = String::new();
        for t in self.conversation.turns.iter().filter(|t| t.role == Role::Assistant) {
            for b in &t.blocks {
                if let Block::Text { text } = b {
                    out.push_str(text);
                }
            }
        }
        out
    }
}

#[async_trait]
pub trait ModelClient: Send + Sync {
    async fn send(&self, conv: &Conversation, opts: &CallOptions) -> Result<Reply, ModelError>;
    fn describe(&self) -> ModelDescription;
}
