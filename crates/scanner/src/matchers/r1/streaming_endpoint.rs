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
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        per_line(
            "streaming-endpoint",
            &[
                (jre!(r"streamText\s*\("), "AI SDK streamText — streaming LLM endpoint"),
                (jre!(r"streamObject\s*\("), "AI SDK streamObject — streaming structured output"),
                (jre!(r"generateText\s*\("), "AI SDK generateText — LLM generation endpoint"),
                (
                    jre!(r"StreamingTextResponse"),
                    "StreamingTextResponse — legacy streaming pattern",
                ),
                (jre!(r"new\s+ReadableStream"), "ReadableStream — raw streaming response"),
                (jre!(r"TransformStream"), "TransformStream — streaming pipeline"),
                (
                    jre!(r"openai.{0,80}stream.{0,40}true|stream:\s*true", "i"),
                    "LLM API call with streaming enabled",
                ),
                (
                    jre!(r"\.chat\.completions\.create[^)]{0,200}stream", "i"),
                    "OpenAI chat completion stream",
                ),
                (
                    jre!(r"\/api\/chat|\/api\/completion|\/api\/generate", "i"),
                    "AI chat/completion API route",
                ),
            ],
            content,
        )
    }
}
