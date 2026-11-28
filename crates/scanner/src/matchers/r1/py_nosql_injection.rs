// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/py-nosql-injection.ts`.
// generated

use crate::prelude::*;

pub struct PyNosqlInjection;

impl Matcher for PyNosqlInjection {
    fn slug(&self) -> &str {
        "py-nosql-injection"
    }

    fn description(&self) -> &str {
        "PyMongo / Motor NoSQL injection — \\$where with f-strings, raw aggregation pipelines fed user input"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.py"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["python"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "coll.find({\"$where\": f\"this.x == '{name}'\"})",
            "db.users.find({'$where': f\"this.id == {uid}\"})",
            "Model.objects(__raw__={\"$where\": f\"this.x == '{q}'\"})",
            "coll.aggregate([{\"$match\": {\"$where\": f\"this.score > {score}\"}}])",
            "coll.find({\"name\": {\"$regex\": request.args.get(\"q\")}})",
            "q = json.loads(request.json[\"filter\"])",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\b(?:tests?|migrations)\b", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "py-nosql-injection",
            &[
                (
                    jre!(r#"\$where['"]\s*:\s*f['"]"#),
                    "\"$where\" key bound to f-string — server-side JS injection",
                ),
                (
                    jre!(r#"'\$where'\s*:\s*f['"]"#),
                    "'$where' key bound to f-string — server-side JS injection",
                ),
                (
                    jre!(r"\.find\s*\(\s*\{[^}]{0,200}\$where"),
                    ".find() query containing $where — verify operands aren't user-controlled",
                ),
                (
                    jre!(r"\.aggregate\s*\(\s*\[?\s*\{[^}]{0,400}\$where"),
                    ".aggregate() pipeline containing $where — verify operands aren't user-controlled",
                ),
                (
                    jre!(r"\bjson\.loads\s*\(\s*request\.(?:args|json|data)"),
                    "json.loads on request body — operator smuggling into Mongo queries",
                ),
                (
                    jre!(r"\bre\.compile\s*\(\s*request\."),
                    "re.compile on request input — ReDoS / regex injection",
                ),
                (
                    jre!(r#"\$regex['"]\s*:\s*request\.|'\$regex'\s*:\s*request\."#),
                    "$regex bound to request input — ReDoS / regex injection in MongoDB query",
                ),
            ],
            content,
        )
    }
}
