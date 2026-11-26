// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/go-embed-asset.ts`.

use crate::prelude::*;

pub struct GoEmbedAsset;

impl Matcher for GoEmbedAsset {
    fn slug(&self) -> &str {
        "go-embed-asset"
    }

    fn description(&self) -> &str {
        "Go //go:embed directive (binary assets bundled into the program)"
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
            "//go:embed kernel.bin\nvar kernelImage []byte",
            "//go:embed rootfs.tar.gz\nvar rootfs []byte",
            "//go:embed assets/*\nvar assets embed.FS",
            "//go:embed templates/index.html\nvar indexHTML []byte",
            "//go:embed config.yaml\nvar configBytes []byte",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
