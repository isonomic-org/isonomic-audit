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
        if jre!(r"_test\.go$").is_match(file_path) || jre!(r"(?:^|\/)gen\/").is_match(file_path) {
            return Vec::new();
        }
        let embed = jre!(r"^\s*\/\/go:embed\s+(.+?)\s*$");
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut labels: Vec<String> = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            let Some(c) = embed.captures(line) else { continue };
            hit_lines.push(line_no(i));
            let label: String = c[1].chars().take(60).collect();
            if !labels.contains(&label) {
                labels.push(label);
            }
            first.get_or_insert_with(|| around(&lines, i, 2, 4));
        }
        match first {
            Some(snippet) => {
                let label = labels.iter().take(3).cloned().collect::<Vec<_>>().join(" | ");
                vec![CandidateMatch::new("go-embed-asset", &hit_lines, snippet, &label)]
            }
            None => Vec::new(),
        }
    }

}
