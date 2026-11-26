// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A client from the `[ai]` table.

use std::path::PathBuf;
use std::sync::Arc;

use isonomic_audit_core::config::{AiConfig, AiMode, Attestation};

use crate::attest::{Attestor, NotYetAvailable, Unverified};
use crate::error::ModelError;
use crate::http::{ApiKey, HttpClient, RetryPolicy};
use crate::replay::ReplayClient;
use crate::{ModelClient, ModelDescription};

/// What building a client needs beyond `[ai]`.
#[derive(Clone, Debug, Default)]
pub struct ClientConfig {
    /// Overrides `ai.model` (the `--model` flag).
    pub model: Option<String>,
    /// The recorded exchanges for replay mode.
    pub replay_file: Option<PathBuf>,
    /// The context window, when config sets one (assumption A4).
    pub context_tokens: Option<u64>,
}

/// Builds the client `ai.mode` selects. The key is read from the variable
/// `ai.apiKeyEnv` names, only in isonomic mode, and only held in memory.
pub fn build_client(
    ai: &AiConfig,
    extra: &ClientConfig,
) -> Result<Arc<dyn ModelClient>, ModelError> {
    let name = extra.model.clone().unwrap_or_else(|| ai.model.clone());
    let description =
        ModelDescription { name, context_tokens: extra.context_tokens, tool_calls: true };
    Ok(match ai.mode {
        AiMode::Isonomic => {
            let key =
                std::env::var(&ai.api_key_env).ok().filter(|k| !k.is_empty()).ok_or_else(|| {
                    ModelError::Config(format!(
                        "the environment variable {} is not set",
                        ai.api_key_env
                    ))
                })?;
            let attestor: Arc<dyn Attestor> = match ai.attestation {
                Attestation::Required => Arc::new(NotYetAvailable),
                Attestation::Off => Arc::new(Unverified),
            };
            Arc::new(HttpClient::new(
                &ai.base_url,
                Some(ApiKey::new(key)),
                description,
                attestor,
                RetryPolicy::default(),
                false,
            )?)
        }
        AiMode::Local => Arc::new(HttpClient::new(
            &ai.base_url,
            None,
            description,
            Arc::new(Unverified),
            RetryPolicy::default(),
            true,
        )?),
        AiMode::Replay => {
            let path = extra.replay_file.as_ref().ok_or_else(|| {
                ModelError::Config("replay mode needs a file of recorded exchanges".into())
            })?;
            Arc::new(ReplayClient::from_file(path, description)?)
        }
    })
}
