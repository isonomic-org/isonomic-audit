// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dockerfile-curl-pipe-unverified.ts`.

use crate::prelude::*;

pub struct DockerfileCurlPipeUnverified;

impl Matcher for DockerfileCurlPipeUnverified {
    fn slug(&self) -> &str {
        "dockerfile-curl-pipe-unverified"
    }

    fn description(&self) -> &str {
        "RUN curl|wget piped to shell/tar without checksum verification"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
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
            "RUN curl -fsSL https://example.com/install.sh | sh",
            "RUN curl -L https://get.docker.com/ | bash",
            "RUN wget -qO- https://example.com/install | sh",
            "RUN curl -L https://example.com/release.tar.gz | tar -xz",
            "RUN wget -O- https://example.com/file.zip | unzip -",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
