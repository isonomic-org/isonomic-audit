// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dockerfile-run-as-root.ts`.

use crate::prelude::*;

pub struct DockerfileRunAsRoot;

impl Matcher for DockerfileRunAsRoot {
    fn slug(&self) -> &str {
        "dockerfile-run-as-root"
    }

    fn description(&self) -> &str {
        "Final Dockerfile stage runs as root (no USER directive, or USER root)"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/Dockerfile", "**/Dockerfile.*", "**/*.Dockerfile"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["docker"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "FROM node:20\nWORKDIR /app\nCOPY . .\nCMD [\"node\", \"index.js\"]",
            "FROM ubuntu:22.04\nRUN apt-get update\nUSER root\nCMD [\"bash\"]",
            "FROM python:3.11\nUSER 0\nCMD [\"python\", \"app.py\"]",
            "FROM alpine\nFROM debian:bookworm\nCOPY --from=0 /bin/app /bin/app\nCMD [\"/bin/app\"]",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
