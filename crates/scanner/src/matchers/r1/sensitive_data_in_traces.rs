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
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"addTagsToCurrentSpan\s*\("), "Datadog span tags"),
            (jre!(r"tracer\.trace\s*\("), "Datadog tracer"),
            (jre!(r"span\.setTag\s*\("), "Datadog span tag"),
            (jre!(r"Sentry\.captureException\s*\("), "Sentry exception capture"),
            (jre!(r"Sentry\.setContext\s*\("), "Sentry context"),
            (jre!(r"Sentry\.setExtra\s*\("), "Sentry extra data"),
            (jre!(r"span\.setAttribute\s*\("), "OTel span attribute"),
            (jre!(r"span\.addEvent\s*\("), "OTel span event"),
        ];
        let sensitive = jre!(
            r"password|secret|token|apiKey|api_key|credential|private.?key|client.?secret|access.?token",
            "i"
        )
        .is_match(content)
            || jre!(r"payment|billing|invoice|stripe|credit.?card", "i").is_match(content)
            || jre!(r"req\.body|request\.body|rawReqData|requestPayload", "i").is_match(content);
        if !sensitive {
            return Vec::new();
        }
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if let Some((_, label)) = patterns.iter().find(|(re, _)| re.is_match(line)) {
                let label =
                    format!("{label} in file with sensitive data — check what's being traced");
                out.push(hit("sensitive-data-in-traces", &lines, i, &label));
            }
        }
        out
    }
}
