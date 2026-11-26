// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/streaming-endpoint.ts`.

use crate::prelude::*;

pub struct StreamingEndpoint;

impl Matcher for StreamingEndpoint {
    fn slug(&self) -> &str {
        "streaming-endpoint"
    }

    fn description(&self) -> &str {
        "AI streaming endpoints — auth bypass, prompt injection, state leakage risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/route.{ts,tsx,js,jsx}", "**/api/**/*.{ts,tsx,js,jsx}", "**/app/**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const result = streamText({ model, messages });",
            "const stream = streamObject({ model, schema, prompt });",
            "const out = await generateText({ model, prompt });",
            "return new StreamingTextResponse(stream);",
            "const stream = new ReadableStream({ start(c) { c.enqueue(\"hi\"); } });",
            "const tx = new TransformStream();",
            "const res = await openai.chat.completions.create({ model: \"gpt-4\", stream: true });",
            "const r = await client.chat.completions.create({ model, messages, stream: true });",
            "fetch(\"/api/chat\", { method: \"POST\" });",
            "app.post(\"/api/completion\", handler);",
            "await fetch(\"/api/generate\", { method: \"POST\" });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
