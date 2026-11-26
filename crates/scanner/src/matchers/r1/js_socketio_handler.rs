// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-socketio-handler.ts`.
// generated

use crate::prelude::*;

pub struct JsSocketioHandler;

impl Matcher for JsSocketioHandler {
    fn slug(&self) -> &str {
        "js-socketio-handler"
    }

    fn description(&self) -> &str {
        "Socket.IO event handlers — entry-point surface (gated on socketio)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["socketio"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "io.on('connection', (socket) => { console.log('hi') })",
            "io.on(\"connection\", socket => {})",
            "socket.on('chat:message', (msg) => broadcast(msg))",
            "socket.on(\"disconnect\", () => {})",
            "io.use((socket, next) => next())",
            "const token = socket.handshake.auth.token",
            "const ua = socket.handshake.headers[\"user-agent\"]",
            "const room = socket.handshake.query.room",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-socketio-handler",
            &[
                (
                    jre!(r#"\bio\.on\s*\(\s*['"]connection['"]"#),
                    "io.on('connection', ...) — connection entry",
                ),
                (jre!(r#"\bsocket\.on\s*\(\s*['"][^'"]+['"]"#), "socket.on('event', handler)"),
                (jre!(r"\bio\.use\s*\("), "io.use(authMiddleware) — auth gate"),
                (
                    jre!(r"\bsocket\.handshake\.(?:auth|headers|query)\b"),
                    "handshake.auth/headers/query (untrusted input)",
                ),
            ],
            content,
        )
    }
}
