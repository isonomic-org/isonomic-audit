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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let llm = jre!(
            r"\b(?:streamText|generateText|generateObject|streamObject|messages\s*:\s*\[|anthropic\.|openai\.|gateway\(|getGatewayModelString|claude_agent|ClaudeAgent|claude-agent|@ai-sdk\/|ai\/sdk)\b"
        );
        if !llm.is_match(content) {
            return Vec::new();
        }
        let untrusted = jre!(
            r"\b(?:notes|description|body|content|text|summary|email|emailBody|transcript|scraped|fetched|webpage|web_research|attachment|document|kb_?[A-Z]?[a-z]+|salesforce[A-Z][a-z]+|sfdc[A-Z][a-z]+|snowflake[A-Z][a-z]+|bigquery[A-Z][a-z]+|leadNotes|accountNotes|opportunityNotes|messageHistory|slackHistory|exaResult|perplexity[A-Z]?|crawlResult|browserbaseResult|crawled|recon[A-Z][a-z]+)\b"
        );
        let key_str =
            jre!(r#"\b(?:system|user|prompt|content|messages|input|instructions)\s*:\s*[`'"]"#);
        let key_arr =
            jre!(r"\b(?:system|user|prompt|content|messages|input|instructions)\s*:\s*\[");
        let interp = jre!(r"\$\{([^}]+)\}");
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !key_str.is_match(line) && !key_arr.is_match(line) {
                continue;
            }
            for j in i..(i + 30).min(lines.len()) {
                let Some(c) = interp.captures(lines[j]) else { continue };
                let expr = &c[1];
                if untrusted.is_match(expr) {
                    let shown: String = expr.chars().take(80).collect();
                    out.push(CandidateMatch::new(
                        "agentic-untrusted-prompt-input",
                        &[line_no(j)],
                        span(&lines, i.saturating_sub(2), j + 3),
                        &format!("prompt interpolates untrusted: {shown}"),
                    ));
                    break;
                }
            }
        }
        out
    }
}
