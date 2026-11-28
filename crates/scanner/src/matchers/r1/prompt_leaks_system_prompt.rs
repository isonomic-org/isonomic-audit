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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let llm = jre!(
            r#"\b(?:streamText|generateText|generateObject|messages\s*:\s*\[|system\s*:\s*[`"']|instructions\s*:\s*[`"'])"#
        );
        if !llm.is_match(content) {
            return Vec::new();
        }
        let env = jre!(
            r"process\.env\.[A-Z_][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASS|CREDS|CREDENTIAL|API_KEY|BYPASS|AUTH)\b"
        );
        let hardcoded = jre!(
            r"(?:sk-[A-Za-z0-9]{20,}|vck_[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|xoxb-[A-Za-z0-9-]+|xoxp-[A-Za-z0-9-]+|AIza[A-Za-z0-9_-]{30,}|AKIA[0-9A-Z]{16})"
        );
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let opener = jre!(r#"\b(?:system|instructions|prompt)\s*:\s*[`"']"#).is_match(line)
                || jre!(r#"\brole\s*:\s*["']system["']"#).is_match(line);
            if !opener {
                continue;
            }
            for j in i..(i + 50).min(lines.len()) {
                let label = if let Some(m) = env.find(lines[j]) {
                    format!("system prompt references {}", m.as_str())
                } else if hardcoded.is_match(lines[j]) {
                    "system prompt contains hardcoded secret-shaped string".to_string()
                } else {
                    continue;
                };
                out.push(CandidateMatch::new(
                    "prompt-leaks-system-prompt",
                    &[line_no(j)],
                    span(&lines, i.saturating_sub(1), j + 3),
                    &label,
                ));
                break;
            }
        }
        out
    }
}
