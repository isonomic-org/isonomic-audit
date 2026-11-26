// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-edge-sandbox.ts`.

use crate::prelude::*;

pub struct JsNextjsEdgeSandbox;

impl Matcher for JsNextjsEdgeSandbox {
    fn slug(&self) -> &str {
        "framework-edge-sandbox"
    }

    fn description(&self) -> &str {
        "Edge runtime sandbox + global shims (Buffer/process/fetch leak risk)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["nextjs"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "const fn = new Function('a', 'return a + 1');",
            "const result = eval(userCode);",
            "await context.evaluate(moduleSource);",
            "const script = new vm.Script(code);",
            "vm.runInNewContext(code, sandbox);",
            "vm.runInContext(code, ctx);",
            "const ctx = vm.createContext({});",
            "globalThis.Buffer = Buffer;",
            "self.process = process;",
            "globalThis.fetch = fetch;",
            "// edge-runtime polyfill setup",
            "const bindings = createBindings(env);",
            "const wrapper = buildSandboxFunction(source);",
            "const buf = Buffer as any;",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        let by_path = jre!(r"(?:^|\/)server\/web\/sandbox\/|(?:^|\/)server\/web\/(?:web-runtime|spec-extension|spec-compliant)\/|(?:^|\/)server\/(?:next-base-server|web-server)\.[tj]sx?$|(?:^|\/)server\/web\/edge-route-module-wrapper\.[tj]sx?$").is_match(file_path);
        // R1 labels each hint by the first 40 characters of its source.
        const HINTS: [&str; 8] = [
            r"\bnew\s+Function\s*\(",
            r"\beval\s*\(",
            r"\bcontext\.evaluate\s*\(",
            r"\bvm\.(?:Script|runInNewContext|runInContext|createContext)\s*\(",
            r"\b(?:globalThis|self)\.(?:Buffer|process|require|fetch)\s*=",
            r"\bedge-?runtime\b",
            r"\bcreateBindings\s*\(|\bbuildSandboxFunction\s*\(",
            r"\bBuffer\s*as\s*any\b",
        ];
        let res = [
            jre!(HINTS[0]),
            jre!(HINTS[1]),
            jre!(HINTS[2]),
            jre!(HINTS[3]),
            jre!(HINTS[4]),
            jre!(HINTS[5], "i"),
            jre!(HINTS[6]),
            jre!(HINTS[7]),
        ];
        let labels: Vec<String> = HINTS.iter().map(|s| s.chars().take(40).collect()).collect();
        let patterns: Vec<(&regex::Regex, &str)> =
            res.iter().zip(&labels).map(|(r, l)| (*r, l.as_str())).collect();
        let found = labeled_lines("framework-edge-sandbox", &patterns, content, 3);
        if found.is_empty() && by_path {
            return vec![CandidateMatch::new(
                "framework-edge-sandbox",
                &[1],
                span(&lines(content), 0, 5),
                "edge sandbox file (path)",
            )];
        }
        found
    }
}
