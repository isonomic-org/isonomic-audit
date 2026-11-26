// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/agent-tool-definition.ts`.

use crate::prelude::*;

pub struct AgentToolDefinition;

impl Matcher for AgentToolDefinition {
    fn slug(&self) -> &str {
        "agent-tool-definition"
    }

    fn description(&self) -> &str {
        "AI agent tool definitions — prompt injection attack surface (code execution, API access)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/tools/**/*.{ts,tsx,js,jsx}",
            "**/agent/**/*.{ts,tsx,js,jsx}",
            "**/agents/**/*.{ts,tsx,js,jsx}",
            "**/*tool*.{ts,tsx,js,jsx}",
            "**/*agent*.{ts,tsx,js,jsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const myTool = tool({\n  description: \"do thing\",\n  parameters: z.object({}),\n  execute: async () => ({}),\n});",
            "const t = createTool({ name: \"x\", execute: async () => ({}) });",
            "const t = defineTool({ name: \"x\" });",
            "import { exec } from \"child_process\";\nexec(userInput);",
            "eval(userInput);",
            "import fs from \"fs\";\nfs.writeFile(path, data, () => {});",
            "await fetch(url);",
            "import { sandbox } from \"sandbox\";\nawait sandbox.runCode(code);",
            "import { DynamicTool } from \"langchain/tools\";\nconst t = new DynamicTool({ name: \"x\" });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
