// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The HTTP client behind the `isonomic` and `local` modes: the chat format
//! (assumption A1) at `<base>/v1/chat/completions`, a bearer key from the
//! environment (A2), retries with R1's backoff.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use isonomic_model_protocol::{Chat, Conversation, EmitOptions, Limits, WireClient};
use tokio::sync::Mutex;

use crate::attest::Attestor;
use crate::error::{ModelError, classify_quota};
use crate::{CallOptions, ModelClient, ModelDescription, Reply};

/// A key held in memory only. Its `Debug` never shows it.
#[derive(Clone)]
pub struct ApiKey(String);

impl ApiKey {
    pub fn new(key: String) -> ApiKey {
        ApiKey(key)
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey([redacted])")
    }
}

/// Retries for transient failures. R1 waits `2000 * 2^(n-1)` ms plus up to
/// a second of jitter before attempt `n + 1`.
#[derive(Clone, Debug)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base: Duration,
    pub jitter: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            max_attempts: 3,
            base: Duration::from_millis(2000),
            jitter: Duration::from_millis(1000),
        }
    }
}

impl RetryPolicy {
    fn delay(&self, attempt: u32) -> Duration {
        let exp = self.base.saturating_mul(2u32.saturating_pow(attempt.saturating_sub(1)));
        let jitter = if self.jitter.is_zero() {
            Duration::ZERO
        } else {
            self.jitter.mul_f64(rand::random::<f64>())
        };
        exp + jitter
    }
}

/// Whether `url`'s host is a loopback address or `localhost`.
pub fn is_loopback(url: &str) -> bool {
    let Ok(u) = reqwest::Url::parse(url) else { return false };
    let Some(host) = u.host_str() else { return false };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub struct HttpClient {
    http: reqwest::Client,
    endpoint: String,
    key: Option<ApiKey>,
    description: ModelDescription,
    attestor: Arc<dyn Attestor>,
    attested: Mutex<bool>,
    retry: RetryPolicy,
    limits: Limits,
}

impl fmt::Debug for HttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpClient")
            .field("endpoint", &self.endpoint)
            .field("model", &self.description.name)
            .field("key", &self.key.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

impl HttpClient {
    /// `base_url` without the `/v1/...` path. `loopback_only` is the local
    /// mode's rule: any other host is refused before anything is sent.
    pub fn new(
        base_url: &str,
        key: Option<ApiKey>,
        description: ModelDescription,
        attestor: Arc<dyn Attestor>,
        retry: RetryPolicy,
        loopback_only: bool,
    ) -> Result<HttpClient, ModelError> {
        if reqwest::Url::parse(base_url).is_err() {
            return Err(ModelError::Config(format!("ai.baseUrl is not a URL: {base_url}")));
        }
        if loopback_only && !is_loopback(base_url) {
            return Err(ModelError::Config(format!(
                "local mode only talks to a loopback address; {base_url} is not one"
            )));
        }
        let loopback = is_loopback(base_url);
        if !loopback && !base_url.to_ascii_lowercase().starts_with("https://") {
            return Err(ModelError::Config(format!(
                "ai.baseUrl must use https unless it is a loopback address; {base_url} does not"
            )));
        }
        let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
        if loopback {
            // A proxy named in the environment would otherwise receive
            // requests meant for this machine.
            builder = builder.no_proxy();
        }
        let http = builder.build().map_err(|e| ModelError::Config(e.to_string()))?;
        let endpoint = format!("{}/v1/chat/completions", base_url.trim_end_matches('/'));
        Ok(HttpClient {
            http,
            endpoint,
            key,
            description,
            attestor,
            attested: Mutex::new(false),
            retry,
            limits: Limits::default(),
        })
    }

    fn body(&self, conv: &Conversation) -> Result<Vec<u8>, ModelError> {
        let model = (!self.description.name.is_empty()).then_some(self.description.name.as_str());
        let emit = EmitOptions { default_model: model, ..EmitOptions::default() };
        let (request, _diags) =
            Chat::emit(conv, &emit).map_err(|e| ModelError::Protocol(e.to_string()))?;
        serde_json::to_vec(&request).map_err(|e| ModelError::Protocol(e.to_string()))
    }

    async fn ensure_attested(&self) -> Result<(), ModelError> {
        let mut done = self.attested.lock().await;
        if !*done {
            self.attestor.verify(&self.endpoint).await.map_err(ModelError::Attestation)?;
            *done = true;
        }
        Ok(())
    }

    async fn attempt(&self, body: &[u8], timeout: Duration) -> Result<Conversation, ModelError> {
        let mut req = self
            .http
            .post(&self.endpoint)
            .header("content-type", "application/json")
            .timeout(timeout)
            .body(body.to_vec());
        if let Some(k) = &self.key {
            req = req.bearer_auth(&k.0);
        }
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                ModelError::Timeout(timeout.as_secs())
            } else {
                ModelError::Transport(redact(&e))
            }
        })?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await.map_err(|e| {
            if e.is_timeout() {
                ModelError::Timeout(timeout.as_secs())
            } else {
                ModelError::Transport(redact(&e))
            }
        })?;
        if !(200..300).contains(&status) {
            let error = Chat::decode_error(Some(status), &bytes);
            let raw = String::from_utf8_lossy(&bytes);
            if let Some(q) = classify_quota(Some(status), &format!("{} {raw}", error.message)) {
                return Err(ModelError::Quota(q));
            }
            return Err(ModelError::Api { status, error });
        }
        let (conv, _diags) = Chat::parse_body(&bytes, &self.limits)
            .map_err(|e| ModelError::Protocol(e.to_string()))?;
        Ok(conv)
    }
}

/// A transport error's text without its URL's query (never holds the key,
/// which travels in a header, but keep it short and stable).
fn redact(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    if let Some(u) = e.url() {
        s = s.replace(u.as_str(), u.path());
    }
    s
}

#[async_trait]
impl ModelClient for HttpClient {
    async fn send(&self, conv: &Conversation, opts: &CallOptions) -> Result<Reply, ModelError> {
        self.ensure_attested().await?;
        let body = self.body(conv)?;
        let started = Instant::now();
        let mut attempt = 1;
        loop {
            let call = self.attempt(&body, opts.timeout);
            let result = match &opts.cancel {
                Some(c) => tokio::select! {
                    r = call => r,
                    () = c.cancelled() => Err(ModelError::Cancelled),
                },
                None => call.await,
            };
            match result {
                Ok(conversation) => {
                    let usage = conversation.usage.unwrap_or_default();
                    let duration_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    return Ok(Reply { conversation, usage, cost_usd: None, duration_ms });
                }
                Err(e) if e.is_transient() && attempt < self.retry.max_attempts => {
                    tracing::warn!(attempt, error = %e, "transient model error, retrying");
                    let wait = self.retry.delay(attempt);
                    match &opts.cancel {
                        Some(c) => tokio::select! {
                            () = tokio::time::sleep(wait) => {},
                            () = c.cancelled() => return Err(ModelError::Cancelled),
                        },
                        None => tokio::time::sleep(wait).await,
                    }
                    attempt += 1;
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn describe(&self) -> ModelDescription {
        self.description.clone()
    }
}
