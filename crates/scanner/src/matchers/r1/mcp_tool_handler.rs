// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/mcp-tool-handler.ts`.

use crate::prelude::*;

pub struct McpToolHandler;

impl Matcher for McpToolHandler {
    fn slug(&self) -> &str {
        "mcp-tool-handler"
    }

    fn description(&self) -> &str {
        "MCP server tool handlers — verify per-tool authz + input validation"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["mcp"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "import { McpServer } from \"@modelcontextprotocol/sdk/server/index.js\";\nserver.tool(\"read_file\", schema, async (args) => ({}));",
            "import { McpServer } from \"@modelcontextprotocol/sdk/server/index.js\";\nregisterTool(server, { name: \"exec\" });",
            "import { CallToolRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\nserver.setRequestHandler(CallToolRequestSchema, async (req) => ({}));",
            "import { ListToolsRequestSchema } from \"@modelcontextprotocol/sdk/types.js\";\nserver.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [] }));",
            "import { McpServer } from \"@modelcontextprotocol/sdk/server/index.js\";\nconst server = new McpServer({ name: \"x\", version: \"1\" });",
            "import { McpAgent } from \"@modelcontextprotocol/sdk/server/index.js\";\nconst agent = new McpAgent({ name: \"x\" });",
            "import { McpServer } from \"@modelcontextprotocol/sdk/server/index.js\";\nserver.resource(\"memo\", uri, async () => ({}));",
            "import { McpServer } from \"@modelcontextprotocol/sdk/server/index.js\";\nserver.prompt(\"greet\", schema, async (args) => ({}));",
            "import { McpServer } from \"@modelcontextprotocol/sdk/server/index.js\";\nregisterResource(server, { uri: \"x\" });",
            "import { McpServer } from \"@modelcontextprotocol/sdk/server/index.js\";\nregisterPrompt(server, { name: \"x\" });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const HAS_MCP = /\bfrom\s+["']@modelcont
        let _ = (content, file_path);
        Vec::new()
    }
}
