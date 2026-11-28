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

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let lines = lines(content);
        let from = jre!(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", "i");
        let mut last = None;
        for (i, line) in lines.iter().enumerate() {
            if let Some(c) = from.captures(line) {
                last = Some((i, c.get(1).map_or("", |m| m.as_str())));
            }
        }
        let Some((stage, base)) = last else { return Vec::new() };
        if base == "scratch"
            && !lines[stage + 1..]
                .iter()
                .any(|l| jre!(r"^\s*(CMD|ENTRYPOINT|RUN)\b", "i").is_match(l))
        {
            return Vec::new();
        }
        let user = jre!(r"^\s*USER\s+(\S+)", "i");
        let last_user = lines[stage + 1..]
            .iter()
            .rev()
            .find_map(|l| user.captures(l).and_then(|c| c.get(1)).map(|m| m.as_str()));
        let label = match last_user {
            None => "Final stage has no USER directive".to_string(),
            Some(u) if jre!(r"^(root|0)(:|\s|$)").is_match(u) => {
                format!("Final stage ends with USER {u}")
            }
            Some(_) => return Vec::new(),
        };
        vec![CandidateMatch::new(
            "dockerfile-run-as-root",
            &[line_no(stage)],
            span(&lines, stage, stage + 3),
            &label,
        )]
    }
}
