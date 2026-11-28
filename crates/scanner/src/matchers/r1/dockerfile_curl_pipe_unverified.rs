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

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let lines = lines(content);
        // Coalesce `RUN ... \` continuation lines into logical statements.
        let mut statements: Vec<(usize, String)> = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            if !jre!(r"^\s*RUN\b", "i").is_match(lines[i]) {
                i += 1;
                continue;
            }
            let start = i;
            let mut text = lines[i].to_string();
            while text.trim_end_matches(is_js_space).ends_with('\\') && i + 1 < lines.len() {
                i += 1;
                text.push('\n');
                text.push_str(lines[i]);
            }
            statements.push((start, text));
            i += 1;
        }
        let pipe = jre!(r"\b(curl|wget)\b[^|\n]*\|\s*(?:sh|bash|zsh|tar\b|gunzip\b|unzip\b)", "i");
        let verify = jre!(
            r"(sha256sum|sha1sum|shasum|gpg\s+--?verify|cosign\s+verify|minisign|openssl\s+dgst)",
            "i"
        );
        let mut hit_lines = Vec::new();
        let mut first = None;
        for (start, text) in &statements {
            if !pipe.is_match(text) || verify.is_match(text) {
                continue;
            }
            hit_lines.push(line_no(*start));
            let n = text.split('\n').count();
            first.get_or_insert_with(|| span(&lines, start.saturating_sub(1), start + n + 1));
        }
        match first {
            Some(snippet) => vec![CandidateMatch::new(
                "dockerfile-curl-pipe-unverified",
                &hit_lines,
                snippet,
                "curl|wget | sh/tar with no checksum check",
            )],
            None => Vec::new(),
        }
    }
}
