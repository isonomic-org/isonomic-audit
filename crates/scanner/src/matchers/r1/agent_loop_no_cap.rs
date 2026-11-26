// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/agent-loop-no-cap.ts`.

use crate::prelude::*;

pub struct AgentLoopNoCap;

impl Matcher for AgentLoopNoCap {
    fn slug(&self) -> &str {
        "agent-loop-no-cap"
    }

    fn description(&self) -> &str {
        "Agent / LLM call without maxSteps / maxTurns / stopWhen — DoS + cost-burn risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "import { streamText } from \"ai\";\nconst result = streamText({\n  model: openai(\"gpt-4\"),\n  prompt: \"hi\",\n});",
            "import { generateText } from \"ai\";\nawait generateText({ model, prompt: \"hi\" });",
            "import { generateObject } from \"ai\";\nawait generateObject({ model, schema, prompt });",
            "import { streamObject } from \"ai\";\nawait streamObject({ model, schema, prompt });",
            "import { query } from \"@anthropic-ai/claude-agent-sdk\";\nawait query({ prompt: \"hi\" });",
            "import { Codex } from \"@openai/codex-sdk\";\nawait claude.query({ prompt: \"hi\" });",
            "import { openai } from \"@ai-sdk/openai\";\nawait generateText({ model: openai(\"gpt-4\"), prompt: \"hi\" });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let sdk = jre!(
            r#"\bfrom\s+["']ai["']|\bfrom\s+["']@ai-sdk\/[^"']*["']|\bfrom\s+["']@anthropic-ai\/claude-agent-sdk["']|\bfrom\s+["']@openai\/codex-sdk["']"#
        );
        if !sdk.is_match(content) {
            return Vec::new();
        }
        let cap = jre!(
            r"\bmaxSteps\s*:\s*\d|\bmaxTurns\s*:\s*\d|\bstopWhen\s*:|\bsignal\s*:|\babortSignal\s*:|\btimeout\s*:\s*\d"
        );
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let call = jre!(r"\b(?:streamText|generateText|generateObject|streamObject)\s*\(")
                .is_match(line)
                || jre!(r"\bawait\s+query\s*\(").is_match(line)
                || jre!(r"\bclaude\.\s*query\s*\(").is_match(line);
            if !call || cap.is_match(&span(&lines, i, i + 30)) {
                continue;
            }
            out.push(hit_win(
                "agent-loop-no-cap",
                &lines,
                i,
                1,
                6,
                "agent/LLM call without maxSteps/maxTurns/stopWhen/signal",
            ));
        }
        out
    }
}
