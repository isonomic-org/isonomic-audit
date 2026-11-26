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
        // PORT-PENDING: statement const HAS_SF =       /\bfrom\s+["'](?:js
        let _ = (content, file_path);
        Vec::new()
    }
}
