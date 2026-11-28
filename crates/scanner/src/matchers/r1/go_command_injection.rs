// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-command-injection.ts`.
// generated

use crate::prelude::*;

pub struct GoCommandInjection;

impl Matcher for GoCommandInjection {
    fn slug(&self) -> &str {
        "go-command-injection"
    }

    fn description(&self) -> &str {
        "Go exec.Command with potentially dynamic arguments"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.go"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["go"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "cmd := exec.Command(\"sh\", \"-c\", userInput)",
            "out, err := exec.Command(\"ls\", dir).Output()",
            "cmd := exec.CommandContext(ctx, \"git\", \"clone\", repoURL)",
            "err := syscall.Exec(\"/bin/sh\", args, env)",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.go$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "go-command-injection",
            &[
                (jre!(r"exec\.Command\s*\("), "exec.Command"),
                (jre!(r"exec\.CommandContext\s*\("), "exec.CommandContext"),
                (jre!(r"syscall\.Exec\s*\("), "syscall.Exec"),
            ],
            content,
        )
    }
}
