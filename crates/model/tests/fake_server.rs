// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! The HTTP client against the fake server: replies, tool calls, retries,
//! timeouts, quota, cancel, the loopback rule, attestation, and the key
//! never showing in errors or debug output.

use std::sync::Arc;
use std::time::Duration;

use isonomic_audit_core::registry::CancelToken;
use isonomic_audit_model::protocol::{Block, Conversation, Turn};
use isonomic_audit_model::{
    ApiKey, Attestor, CallOptions, Exchange, HttpClient, ModelClient, ModelDescription, ModelError,
    NotYetAvailable, RecordedResponse, ReplayClient, RetryPolicy, Unverified, is_loopback,
};
use isonomic_audit_testkit::fake_server::{FakeServer, Step};
use serde_json::json;

fn desc() -> ModelDescription {
    ModelDescription { name: "open-model".into(), context_tokens: Some(32_000), tool_calls: true }
}

fn fast() -> RetryPolicy {
    RetryPolicy { max_attempts: 3, base: Duration::from_millis(5), jitter: Duration::ZERO }
}

fn client(base: &str, attestor: Arc<dyn Attestor>, key: Option<&str>) -> HttpClient {
    HttpClient::new(base, key.map(|k| ApiKey::new(k.into())), desc(), attestor, fast(), false)
        .unwrap()
}

fn hello() -> Conversation {
    Conversation {
        system: vec!["sys".into()],
        turns: vec![Turn::user_text("hi")],
        ..Default::default()
    }
}

#[tokio::test]
async fn text_reply_and_request_shape() {
    let s = FakeServer::start(vec![Step::text("hello back")]).await;
    let c = client(&s.base_url, Arc::new(Unverified), Some("sk-secret-123"));
    let r = c.send(&hello(), &CallOptions::default()).await.unwrap();
    assert_eq!(r.text(), "hello back");
    assert_eq!(r.usage.input_tokens, Some(100));
    assert_eq!(r.usage.output_tokens, Some(20));
    let req = &s.requests()[0];
    assert_eq!(req["model"], "open-model");
    assert_eq!(req["messages"][0]["role"], "system");
    assert!(!format!("{c:?}").contains("sk-secret-123"));
}

#[tokio::test]
async fn tool_calls_decode() {
    let s =
        FakeServer::start(vec![Step::tools(&[("c1", "read_file", json!({"path": "src/a.ts"}))])])
            .await;
    let c = client(&s.base_url, Arc::new(Unverified), None);
    let r = c.send(&hello(), &CallOptions::default()).await.unwrap();
    let blocks = &r.conversation.turns[0].blocks;
    assert!(blocks.iter().any(|b| matches!(b, Block::ToolUse { name, input, .. }
        if name == "read_file" && input["path"] == "src/a.ts")));
}

#[tokio::test]
async fn transient_errors_retry_then_succeed() {
    let s = FakeServer::start(vec![
        Step::error(503, "overloaded", "try later"),
        Step::error(429, "rate_limit", "slow down"),
        Step::text("ok"),
    ])
    .await;
    let c = client(&s.base_url, Arc::new(Unverified), None);
    assert_eq!(c.send(&hello(), &CallOptions::default()).await.unwrap().text(), "ok");
    assert_eq!(s.requests().len(), 3);
}

#[tokio::test]
async fn retries_are_bounded() {
    let s = FakeServer::start(vec![Step::error(500, "server", "boom"); 5]).await;
    let c = client(&s.base_url, Arc::new(Unverified), None);
    let e = c.send(&hello(), &CallOptions::default()).await.unwrap_err();
    assert!(matches!(e, ModelError::Api { status: 500, .. }), "{e}");
    assert_eq!(s.requests().len(), 3);
}

#[tokio::test]
async fn quota_stops_without_retry() {
    let s = FakeServer::start(vec![Step::quota(), Step::text("never")]).await;
    let c = client(&s.base_url, Arc::new(Unverified), Some("sk-secret-123"));
    let e = c.send(&hello(), &CallOptions::default()).await.unwrap_err();
    assert!(matches!(e, ModelError::Quota(_)), "{e}");
    assert_eq!(s.requests().len(), 1);
    assert!(!e.to_string().contains("sk-secret-123"));
    // A 429 carrying a quota body is a quota stop too.
    let s = FakeServer::start(vec![Step::error(429, "insufficient_quota", "out")]).await;
    let c = client(&s.base_url, Arc::new(Unverified), None);
    assert!(matches!(c.send(&hello(), &CallOptions::default()).await, Err(ModelError::Quota(_))));
}

#[tokio::test]
async fn timeouts_retry_then_fail() {
    let slow = Step::delay(Duration::from_millis(400), Step::text("late"));
    let s = FakeServer::start(vec![slow.clone(), slow.clone(), slow]).await;
    let c = client(&s.base_url, Arc::new(Unverified), None);
    let opts = CallOptions { timeout: Duration::from_millis(50), cancel: None };
    let e = c.send(&hello(), &opts).await.unwrap_err();
    assert!(matches!(e, ModelError::Timeout(_)), "{e}");
}

#[tokio::test]
async fn cancel_stops_a_call() {
    let s = FakeServer::start(vec![Step::delay(Duration::from_secs(5), Step::text("late"))]).await;
    let c = client(&s.base_url, Arc::new(Unverified), None);
    let token = CancelToken::new();
    let t = token.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        t.cancel();
    });
    let opts = CallOptions { timeout: Duration::from_secs(30), cancel: Some(token) };
    assert!(matches!(c.send(&hello(), &opts).await, Err(ModelError::Cancelled)));
}

#[tokio::test]
async fn attestation_failure_blocks_the_first_request() {
    let s = FakeServer::start(vec![Step::text("never")]).await;
    let c = client(&s.base_url, Arc::new(NotYetAvailable), Some("k"));
    let e = c.send(&hello(), &CallOptions::default()).await.unwrap_err();
    assert!(matches!(e, ModelError::Attestation(_)), "{e}");
    assert!(s.requests().is_empty(), "nothing was sent");
}

#[test]
fn local_refuses_non_loopback() {
    for (url, ok) in [
        ("http://127.0.0.1:8080", true),
        ("http://localhost:1234", true),
        ("http://[::1]:9000", true),
        ("https://api.isonomic.com", false),
        ("http://10.0.0.5:8080", false),
        ("http://127.0.0.1.example.com", false),
        ("not a url", false),
    ] {
        assert_eq!(is_loopback(url), ok, "{url}");
        let built = HttpClient::new(url, None, desc(), Arc::new(Unverified), fast(), true);
        assert_eq!(built.is_ok(), ok, "{url}");
    }
}

/// Hosted mode sends the key and source: never in clear text off-machine.
#[test]
fn hosted_mode_needs_https_off_loopback() {
    for (url, ok) in [
        ("https://api.isonomic.com", true),
        ("HTTPS://api.isonomic.com", true),
        ("http://127.0.0.1:8080", true),
        ("http://api.isonomic.com", false),
        ("http://10.0.0.5:8080", false),
    ] {
        let built = HttpClient::new(url, None, desc(), Arc::new(Unverified), fast(), false);
        assert_eq!(built.is_ok(), ok, "{url}");
    }
}

#[tokio::test]
async fn replay_matches_and_refuses_unrecorded() {
    let request = ReplayClient::request_of(&hello(), "open-model").unwrap();
    let body = json!({"id": "x", "object": "chat.completion", "created": 0, "model": "open-model",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "recorded"}, "finish_reason": "stop"}]});
    let c = ReplayClient::new(
        vec![Exchange { request, response: RecordedResponse { status: 200, body } }],
        desc(),
    );
    assert_eq!(c.send(&hello(), &CallOptions::default()).await.unwrap().text(), "recorded");
    assert_eq!(c.unused(), 0);
    assert!(matches!(
        c.send(&hello(), &CallOptions::default()).await,
        Err(ModelError::Unrecorded(_))
    ));
}
