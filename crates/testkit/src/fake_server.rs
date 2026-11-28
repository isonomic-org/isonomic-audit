// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! A loopback HTTP server speaking the chat format, scripted per test.
//!
//! Each request to `POST /v1/chat/completions` takes the next [`Step`]:
//! a final answer, tool calls, malformed JSON, an error status (quota,
//! rate limit, server error) or a slow reply. Every request body is kept
//! for assertions. One request per connection; no keep-alive.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the server does with one request.
#[derive(Clone, Debug)]
pub enum Step {
    /// A reply body with status 200.
    Json(Value),
    /// Any status and raw body.
    Raw { status: u16, body: String },
    /// Wait, then do the inner step.
    Delay(Duration, Box<Step>),
}

impl Step {
    /// A final text answer.
    pub fn text(text: &str) -> Step {
        Step::Json(completion(json!({"role": "assistant", "content": text}), "stop"))
    }

    /// Tool calls, as `(id, name, arguments)`; `arguments` is sent as the
    /// JSON string the chat format uses.
    pub fn tools(calls: &[(&str, &str, Value)]) -> Step {
        let calls: Vec<Value> = calls
            .iter()
            .map(|(id, name, args)| {
                json!({"id": id, "type": "function", "function": {"name": name, "arguments": args.to_string()}})
            })
            .collect();
        Step::Json(completion(
            json!({"role": "assistant", "content": null, "tool_calls": calls}),
            "tool_calls",
        ))
    }

    /// A tool call whose arguments are not JSON.
    pub fn malformed_tool(id: &str, name: &str, raw_args: &str) -> Step {
        let call = json!({"id": id, "type": "function", "function": {"name": name, "arguments": raw_args}});
        Step::Json(completion(
            json!({"role": "assistant", "content": null, "tool_calls": [call]}),
            "tool_calls",
        ))
    }

    /// An error in the chat format's error shape.
    pub fn error(status: u16, kind: &str, message: &str) -> Step {
        Step::Raw { status, body: json!({"error": {"type": kind, "message": message}}).to_string() }
    }

    /// The balance is empty.
    pub fn quota() -> Step {
        Step::error(402, "insufficient_quota", "You exceeded your current quota")
    }

    pub fn delay(d: Duration, then: Step) -> Step {
        Step::Delay(d, Box::new(then))
    }
}

fn completion(message: Value, finish: &str) -> Value {
    json!({
        "id": "chatcmpl-fake",
        "object": "chat.completion",
        "created": 0,
        "model": "fake-model",
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}
    })
}

#[derive(Default)]
struct State {
    script: VecDeque<Step>,
    requests: Vec<Value>,
    other_paths: Vec<String>,
}

/// A running server. Dropping it stops accepting.
pub struct FakeServer {
    pub base_url: String,
    state: Arc<Mutex<State>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeServer {
    /// Starts on `127.0.0.1` with a free port.
    pub async fn start(script: Vec<Step>) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let state = Arc::new(Mutex::new(State { script: script.into(), ..State::default() }));
        let s = state.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = s.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, s).await;
                });
            }
        });
        FakeServer { base_url: format!("http://{addr}"), state, task }
    }

    /// Adds steps to the end of the script.
    pub fn push(&self, steps: Vec<Step>) {
        self.state.lock().expect("state").script.extend(steps);
    }

    /// Every chat request body received, in order.
    pub fn requests(&self) -> Vec<Value> {
        self.state.lock().expect("state").requests.clone()
    }

    /// Steps not yet used.
    pub fn remaining(&self) -> usize {
        self.state.lock().expect("state").script.len()
    }

    /// Requests to any other method and path.
    pub fn other_paths(&self) -> Vec<String> {
        self.state.lock().expect("state").other_paths.clone()
    }
}

async fn serve(mut stream: TcpStream, state: Arc<Mutex<State>>) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let request_line = head.lines().next().unwrap_or_default().to_owned();
    let length = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    while buf.len() < header_end + length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = &buf[header_end..(header_end + length).min(buf.len())];
    let mut parts = request_line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let step = {
        let mut st = state.lock().expect("state");
        if method == "POST" && path == "/v1/chat/completions" {
            st.requests.push(serde_json::from_slice(body).unwrap_or(Value::Null));
            st.script.pop_front()
        } else {
            st.other_paths.push(format!("{method} {path}"));
            None
        }
    };
    let mut step = step.unwrap_or_else(|| {
        Step::error(500, "script_exhausted", "the fake server has no step left")
    });
    while let Step::Delay(d, inner) = step {
        tokio::time::sleep(d).await;
        step = *inner;
    }
    let (status, body) = match step {
        Step::Json(v) => (200, v.to_string()),
        Step::Raw { status, body } => (status, body),
        Step::Delay(..) => unreachable!("delays are unwrapped above"),
    };
    let resp = format!(
        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}
