// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/prompt-leaks-system-prompt.ts`.

use crate::prelude::*;

pub struct PromptLeaksSystemPrompt;

impl Matcher for PromptLeaksSystemPrompt {
    fn slug(&self) -> &str {
        "prompt-leaks-system-prompt"
    }

    fn description(&self) -> &str {
        "System prompt embeds env-var secrets / API tokens — verify nothing leaks via traces or model output"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "await streamText({\n  system: `You are an agent. API key: ${process.env.OPENAI_API_KEY}`,\n  prompt: \"hi\",\n});",
            "await generateText({\n  instructions: `Auth token is ${process.env.GITHUB_TOKEN}`,\n});",
            "const config = {\n  messages: [\n    { role: \"system\", content: `Your secret: ${process.env.SLACK_SIGNING_SECRET}` },\n  ],\n};",
            "await generateText({\n  system: `Bearer: ${process.env.AUTH_TOKEN}`,\n});",
            "await streamText({\n  system: `Password: ${process.env.DB_PASSWORD}`,\n});",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const HAS_LLM =       /\b(?:streamText|g
        let _ = (content, file_path);
        Vec::new()
    }
}
