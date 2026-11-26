// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/dockerfile-from-mutable-tag.ts`.

use crate::prelude::*;

pub struct DockerfileFromMutableTag;

impl Matcher for DockerfileFromMutableTag {
    fn slug(&self) -> &str {
        "dockerfile-from-mutable-tag"
    }

    fn description(&self) -> &str {
        "FROM line uses a mutable tag (no @sha256 digest pin)"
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
            "FROM node:20",
            "FROM python:3.11-slim",
            "FROM ubuntu:22.04",
            "FROM alpine",
            "FROM debian:bookworm AS builder",
            "FROM --platform=linux/amd64 golang:1.21",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let from = jre!(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+\S+)?\s*$", "i");
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut first = None;
        for (i, line) in lines.iter().enumerate() {
            let Some(c) = from.captures(line) else { continue };
            let image = &c[1];
            if image.starts_with('$') || image == "scratch" || image.contains("@sha256:") {
                continue;
            }
            hit_lines.push(line_no(i));
            first.get_or_insert_with(|| around(&lines, i, 1, 2));
        }
        match first {
            Some(snippet) => vec![CandidateMatch::new(
                "dockerfile-from-mutable-tag",
                &hit_lines,
                snippet,
                "FROM without @sha256 digest",
            )],
            None => Vec::new(),
        }
    }

}
