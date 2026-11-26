// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/agentic-untrusted-prompt-input.ts`.

use crate::prelude::*;

pub struct AgenticUntrustedPromptInput;

impl Matcher for AgenticUntrustedPromptInput {
    fn slug(&self) -> &str {
        "agentic-untrusted-prompt-input"
    }

    fn description(&self) -> &str {
        "Prompts built from external/untrusted variables — indirect prompt-injection sink"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "await streamText({\n  model,\n  prompt: `Summarize: ${notes}`,\n});",
            "await generateText({\n  system: `You are an assistant.`,\n  prompt: `Read this email: ${emailBody}`,\n});",
            "await generateObject({\n  messages: [\n    { role: \"user\", content: `${transcript}` },\n  ],\n  schema,\n});",
            "await openai.chat.completions.create({\n  messages: [{ role: \"system\", content: `Context: ${scraped}` }],\n});",
            "await anthropic.messages.create({\n  system: `Use this KB:\n${kbDocs}`,\n  messages: [],\n});",
            "import { streamText } from \"@ai-sdk/openai\";\nawait streamText({\n  prompt: `Notes from CRM: ${leadNotes}`,\n  model,\n});",
            "await generateText({\n  input: `Web research: ${webpage}`,\n  model,\n});",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const LLM_HINT =       /\b(?:streamText|
        let _ = (content, file_path);
        Vec::new()
    }
}
