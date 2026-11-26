// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/sensitive-data-in-traces.ts`.

use crate::prelude::*;

pub struct SensitiveDataInTraces;

impl Matcher for SensitiveDataInTraces {
    fn slug(&self) -> &str {
        "sensitive-data-in-traces"
    }

    fn description(&self) -> &str {
        "Sensitive data sent to tracing/observability — check for PII, secrets, tokens"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "// handles password reset\nconst password = req.body.password;\naddTagsToCurrentSpan({ user: req.body });",
            "// payment processing\nconst card = req.body.creditCard;\ntracer.trace(\"charge\", () => stripe.charge(card));",
            "// holds secret token from env\nconst token = req.body.token;\nspan.setTag(\"payload\", req.body);",
            "// stores apiKey in trace\nconst apiKey = req.headers[\"x-api-key\"];\nSentry.captureException(new Error(\"oops\"));",
            "// invoice handler\nconst invoice = req.body;\nSentry.setContext(\"billing\", invoice);",
            "// log credential issues\nconst credential = req.body.credential;\nSentry.setExtra(\"credential\", credential);",
            "// store secret\nconst secret = process.env.MY_SECRET;\nspan.setAttribute(\"secret\", secret);",
            "// payment handler tracing\nconst payment = req.body.payment;\nspan.addEvent(\"payment.received\", payment);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
