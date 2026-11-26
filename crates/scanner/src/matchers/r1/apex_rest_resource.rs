// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/apex-rest-resource.ts`.
// generated

use crate::prelude::*;

pub struct ApexRestResource;

impl Matcher for ApexRestResource {
    fn slug(&self) -> &str {
        "apex-rest-resource"
    }

    fn description(&self) -> &str {
        "Salesforce Apex REST resources and class sharing (gated on Apex)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.cls"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["apex"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "@RestResource(urlMapping='/Account/*')\nglobal with sharing class AccountResource {}",
            "@RestResource(urlMapping = '/v1/users/*')\nglobal class UserResource {}",
            "@HttpGet\nglobal static Account doGet() { return null; }",
            "@HttpPost\nglobal static String doPost(String name) { return name; }",
            "@HttpPut\nglobal static void doPut() {}",
            "@HttpPatch\nglobal static void doPatch() {}",
            "@HttpDelete\nglobal static void doDelete() {}",
            "@HttpHead\nglobal static void doHead() {}",
            "public without sharing class AdminOps {}",
            "global with sharing class SafeOps {}",
            "@AuraEnabled(cacheable=true)\npublic static List<Account> getAccounts() { return null; }",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\/(test|tests)\/", "i").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "apex-rest-resource",
            &[
                (
                    jre!(r"@RestResource\s*\(\s*urlMapping\s*=\s*'[^']+'\s*\)"),
                    "@RestResource declaration",
                ),
                (jre!(r"@Http(?:Get|Post|Put|Patch|Delete|Head)\b"), "@HttpVerb method"),
                (
                    jre!(r"\bwithout\s+sharing\b"),
                    "without sharing — bypasses record-level security (REVIEW)",
                ),
                (jre!(r"\bwith\s+sharing\b"), "with sharing — record security applied"),
                (jre!(r"\bAuraEnabled\s*\("), "@AuraEnabled — exposed to Lightning"),
            ],
            content,
        )
    }
}
