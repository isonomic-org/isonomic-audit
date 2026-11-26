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

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const lines = content.split("\n");
        let _ = (content, file_path);
        Vec::new()
    }
}
