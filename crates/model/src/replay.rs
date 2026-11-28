// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Replay mode: recorded exchanges, for tests and CI. A request is matched
//! by its emitted wire form; an unrecorded request fails, so a test cannot
//! drift silently from what it recorded.

use std::path::Path;
use std::sync::Mutex;

use async_trait::async_trait;
use isonomic_model_protocol::{Chat, Conversation, EmitOptions, Limits, WireClient};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::error::{ModelError, classify_quota};
use crate::{CallOptions, ModelClient, ModelDescription, Reply};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecordedResponse {
    pub status: u16,
    pub body: Value,
}

/// One request and the response it got.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Exchange {
    /// The chat-format request, as emitted.
    pub request: Value,
    pub response: RecordedResponse,
}

pub struct ReplayClient {
    exchanges: Mutex<Vec<(Exchange, bool)>>,
    description: ModelDescription,
}

impl ReplayClient {
    pub fn new(exchanges: Vec<Exchange>, description: ModelDescription) -> ReplayClient {
        ReplayClient {
            exchanges: Mutex::new(exchanges.into_iter().map(|e| (e, false)).collect()),
            description,
        }
    }

    /// A JSON array of [`Exchange`]s.
    pub fn from_file(
        path: &Path,
        description: ModelDescription,
    ) -> Result<ReplayClient, ModelError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ModelError::Config(format!("{}: {e}", path.display())))?;
        let exchanges: Vec<Exchange> = serde_json::from_str(&text)
            .map_err(|e| ModelError::Config(format!("{}: {e}", path.display())))?;
        Ok(ReplayClient::new(exchanges, description))
    }

    /// The request a conversation becomes, as replay matches it.
    pub fn request_of(conv: &Conversation, model: &str) -> Result<Value, ModelError> {
        let model = (!model.is_empty()).then_some(model);
        let emit = EmitOptions { default_model: model, ..EmitOptions::default() };
        let (request, _) =
            Chat::emit(conv, &emit).map_err(|e| ModelError::Protocol(e.to_string()))?;
        serde_json::to_value(request).map_err(|e| ModelError::Protocol(e.to_string()))
    }

    /// Exchanges not yet used.
    pub fn unused(&self) -> usize {
        self.exchanges.lock().expect("replay lock").iter().filter(|(_, used)| !used).count()
    }
}

#[async_trait]
impl ModelClient for ReplayClient {
    async fn send(&self, conv: &Conversation, _opts: &CallOptions) -> Result<Reply, ModelError> {
        let request = ReplayClient::request_of(conv, &self.description.name)?;
        self.respond(&request)
    }

    fn describe(&self) -> ModelDescription {
        self.description.clone()
    }
}

impl ReplayClient {
    fn respond(&self, request: &Value) -> Result<Reply, ModelError> {
        let response = {
            let mut ex = self.exchanges.lock().expect("replay lock");
            match ex.iter_mut().find(|(e, used)| !*used && e.request == *request) {
                Some((e, used)) => {
                    *used = true;
                    e.response.clone()
                }
                None => {
                    let digest = Sha256::digest(request.to_string().as_bytes());
                    let hex: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
                    return Err(ModelError::Unrecorded(hex));
                }
            }
        };
        let body =
            serde_json::to_vec(&response.body).map_err(|e| ModelError::Protocol(e.to_string()))?;
        if !(200..300).contains(&response.status) {
            let error = Chat::decode_error(Some(response.status), &body);
            if let Some(q) = classify_quota(
                Some(response.status),
                &format!("{} {}", error.message, response.body),
            ) {
                return Err(ModelError::Quota(q));
            }
            return Err(ModelError::Api { status: response.status, error });
        }
        let (conversation, _) = Chat::parse_body(&body, &Limits::default())
            .map_err(|e| ModelError::Protocol(e.to_string()))?;
        let usage = conversation.usage.unwrap_or_default();
        Ok(Reply { conversation, usage, cost_usd: None, duration_ms: 0 })
    }
}
