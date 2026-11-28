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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        if !jre!(r#"\bfrom\s+["']@modelcontextprotocol\/sdk[^"']*["']|\bMcpServer\b|\bMcpAgent\b"#)
            .is_match(content)
        {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"\bserver\.\s*tool\s*\("), "MCP tool registration: server.tool(...)"),
            (jre!(r"\bregisterTool\s*\("), "MCP registerTool(...)"),
            (jre!(r"setRequestHandler\s*\(\s*CallToolRequestSchema"), "MCP CallTool handler"),
            (
                jre!(r"setRequestHandler\s*\(\s*ListToolsRequestSchema"),
                "MCP ListTools handler — verify scope to authenticated client",
            ),
            (jre!(r"\bnew McpServer\s*\("), "MCP server construction site"),
            (jre!(r"\bnew McpAgent\s*\("), "MCP agent construction site"),
            (
                jre!(r"\bregisterResource\s*\(|\bserver\.\s*resource\s*\("),
                "MCP resource registration",
            ),
            (jre!(r"\bregisterPrompt\s*\(|\bserver\.\s*prompt\s*\("), "MCP prompt registration"),
        ];
        first_per_line("mcp-tool-handler", &patterns, content, 1, 5)
    }
}
