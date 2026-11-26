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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
        {
            return Vec::new();
        }
        let by_path = jre!(
            r"(?:^|\/)action-(?:handler|async-storage|encryption|utils|errors)\.[tj]sx?$|(?:^|\/)server-actions?\.[tj]sx?$|(?:^|\/)decodeAction\.|(?:^|\/)decodeReply\."
        )
        .is_match(file_path);
        // R1 labels each hint by the first 40 characters of its source.
        const HINTS: [&str; 4] = [
            r"\b(?:decodeReply|decodeAction|decodeFormState|encodeReply|parseAction|getActionFromManifest|callServer|parseActionId|registerServerReference)\s*\(",
            r"\b__Next[-_]Action\b",
            r#"\b['"]next-action(?:-id|-redirect)?['"]"#,
            r"\baction\.id\s*===|actionManifest\b|actions\.json\b",
        ];
        let res = [jre!(HINTS[0]), jre!(HINTS[1]), jre!(HINTS[2]), jre!(HINTS[3])];
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut labels: Vec<String> = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            let Some(k) = res.iter().position(|re| re.is_match(line)) else { continue };
            let label: String = HINTS[k].chars().take(40).collect();
            if !labels.contains(&label) {
                labels.push(label);
            }
            hit_lines.push(line_no(i));
            first.get_or_insert_with(|| around(&lines, i, 2, 4));
        }
        match first {
            Some(snippet) => {
                let label = labels.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
                vec![CandidateMatch::new("framework-server-action", &hit_lines, snippet, &label)]
            }
            None if by_path => vec![CandidateMatch::new(
                "framework-server-action",
                &[1],
                span(&lines, 0, 5),
                "action handler file (path)",
            )],
            None => Vec::new(),
        }
    }
}
