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
        // PORT-PENDING: statement const HAS_AI_SDK =       /\bfrom\s+["']a
        let _ = (content, file_path);
        Vec::new()
    }
}
