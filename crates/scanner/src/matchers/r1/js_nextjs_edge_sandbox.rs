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
        // PORT-PENDING: statement const PATH_HINT =       /(?:^|\/)server\
        let _ = (content, file_path);
        Vec::new()
    }
}
