// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nextjs-fw-server-action.ts`.

use crate::prelude::*;

pub struct JsNextjsFwServerAction;

impl Matcher for JsNextjsFwServerAction {
    fn slug(&self) -> &str {
        "framework-server-action"
    }

    fn description(&self) -> &str {
        "Server Action dispatcher / encoder / decoder code in the framework"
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
            "const result = decodeReply(body, manifest);",
            "const args = await decodeAction(formData, serverModuleMap);",
            "const state = decodeFormState(rawState, formData);",
            "const stream = encodeReply(value);",
            "const action = parseAction(request);",
            "const fn = getActionFromManifest(actionId, manifest);",
            "await callServer(actionId, args);",
            "const id = parseActionId(headers.get('next-action'));",
            "registerServerReference(actionFn, actionId, null);",
            "const header = req.headers['__Next-Action'];",
            "const id = req.headers.get('next-action-id');",
            "if (action.id === actionId) { /* dispatch */ }",
            "import actionManifest from './actions.json'",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const PATH_HINT =       /(?:^|\/)action-
        let _ = (content, file_path);
        Vec::new()
    }
}
