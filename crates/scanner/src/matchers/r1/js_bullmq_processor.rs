// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-bullmq-processor.ts`.
// generated

use crate::prelude::*;

pub struct JsBullmqProcessor;

impl Matcher for JsBullmqProcessor {
    fn slug(&self) -> &str {
        "js-bullmq-processor"
    }

    fn description(&self) -> &str {
        "BullMQ workers and queue processors — background-job auth-gap surface (gated on bullmq)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Noisy
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,js,mjs,cjs}"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["bullmq"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "const worker = new Worker('emails', async (job) => {});",
            "new Worker(\"payments\", processPayment, { connection })",
            "const queue = new Queue('emails', { connection })",
            "new Queue(\"notifications\")",
            "queue.process(async (job) => { return doWork(job) })",
            "const { userId, payload } = job.data;",
            "console.log(job.data.email)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"node_modules").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-bullmq-processor",
            &[
                (jre!(r#"new\s+Worker\s*\(\s*['"][^'"]+['"]\s*,"#), "new Worker('queue', handler)"),
                (jre!(r#"new\s+Queue\s*\(\s*['"][^'"]+['"]"#), "new Queue() declaration"),
                (
                    jre!(r"\.process\s*\(\s*async\s*\(\s*job\b"),
                    "queue.process(async job => ...) handler body",
                ),
                (jre!(r"\bjob\.data\b"), "job.data — payload trust boundary"),
            ],
            content,
        )
    }
}
