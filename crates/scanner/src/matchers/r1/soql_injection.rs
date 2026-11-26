// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/soql-injection.ts`.

use crate::prelude::*;

pub struct SoqlInjection;

impl Matcher for SoqlInjection {
    fn slug(&self) -> &str {
        "soql-injection"
    }

    fn description(&self) -> &str {
        "Salesforce SOQL built with template/string interpolation"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &["apex", "salesforce"],
            sentinel_files: &[],
            sentinel_contains: None,
        };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "import jsforce from \"jsforce\";\nawait conn.query(`SELECT Id FROM Account WHERE Name = '${name}'`);",
            "import jsforce from \"jsforce\";\nawait conn.queryAll(`SELECT Id FROM Lead WHERE Email = '${email}'`);",
            "import jsforce from \"jsforce\";\nawait conn.query(\"SELECT Id FROM Account WHERE Id = \" + id);",
            "import { Connection } from \"@jsforce/jsforce-node\";\nawait sf.query(`SELECT Id FROM Account WHERE Id = '${id}'`);",
            "import jsforce from \"jsforce\";\nawait tooling.query(`SELECT Id FROM ApexClass WHERE Name = '${name}'`);",
            "import { something } from \"@salesforce/api\";\nconst soql = `SELECT Id FROM Account WHERE Name = '${name}'`;",
            "import jsforce from \"jsforce\";\nawait sfConn.queryMore(`SELECT Id FROM Lead WHERE Status = '${status}'`);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let has_sf = jre!(
            r#"\bfrom\s+["'](?:jsforce[^"']*|@jsforce\/[^"']*|@salesforce\/[^"']*)["']|\b(?:sf|salesforce|conn|sfConn)\.\s*query(?:All)?\s*\("#
        );
        if !has_sf.is_match(content) {
            return Vec::new();
        }
        let patterns = [
            (
                jre!(
                    r"\b(?:sf|salesforce|conn|sfConn|tooling)\.\s*query(?:All|More)?\s*\(\s*`[^`]*\$\{"
                ),
                "SOQL via template literal — possible SOQL injection",
            ),
            (
                jre!(
                    r#"\b(?:sf|salesforce|conn|sfConn|tooling)\.\s*query(?:All|More)?\s*\(\s*["'][^"']*["']\s*\+"#
                ),
                "SOQL via string concat — possible SOQL injection",
            ),
            (
                jre!(r"`(?:[^`]*?\bSELECT\s+[^`]*?\bFROM\s+[A-Za-z_][A-Za-z0-9_]*[^`]*?)\$\{", "i"),
                "SOQL-shaped template literal with interpolation",
            ),
        ];
        first_per_line("soql-injection", &patterns, content, 1, 3)
    }
}
