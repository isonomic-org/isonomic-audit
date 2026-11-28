// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-module-unpinned.ts`.

use crate::prelude::*;

pub struct TfModuleUnpinned;

impl Matcher for TfModuleUnpinned {
    fn slug(&self) -> &str {
        "tf-module-unpinned"
    }

    fn description(&self) -> &str {
        "Terraform module references a remote git/github source without a commit-SHA pin"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.tf"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["terraform"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "module \"vpc\" {\n  source = \"github.com/terraform-aws-modules/terraform-aws-vpc\"\n}",
            "module \"k8s\" {\n  source = \"git::https://github.com/some-org/k8s-module.git\"\n}",
            "module \"iam\" {\n  source = \"git::ssh://git@github.com/org/iam.git?ref=main\"\n}",
            "module \"registry\" {\n  source = \"terraform-aws-modules/eks/aws\"\n}",
            "module \"external\" {\n  source = \"https://example.com/modules/foo.tar.gz\"\n}",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let lines = lines(content);
        let mut hit_lines = Vec::new();
        let mut labels: Vec<&str> = Vec::new();
        let mut first = None;
        let mut in_module = false;
        let mut module_start = 0;
        let mut source = String::new();
        let mut has_version = false;
        let mut depth = 0i32;
        for (i, line) in lines.iter().enumerate() {
            if !in_module && jre!(r#"^\s*module\s+"[^"]+"\s*\{"#).is_match(line) {
                in_module = true;
                module_start = i;
                source.clear();
                has_version = false;
                depth = 0;
            }
            if !in_module {
                continue;
            }
            for ch in line.chars() {
                if ch == '{' {
                    depth += 1;
                } else if ch == '}' {
                    depth -= 1;
                }
            }
            if let Some(c) = jre!(r#"\bsource\s*=\s*"([^"]+)""#).captures(line)
                && source.is_empty()
            {
                source = c[1].to_string();
            }
            if jre!(r#"\bversion\s*=\s*"[^"]+""#).is_match(line) {
                has_version = true;
            }
            if depth > 0 {
                continue;
            }
            let src = source.as_str();
            let local = src.starts_with("./") || src.starts_with("../") || src.starts_with('/');
            let remote = jre!(r"^(?:git::|github\.com\/|bitbucket\.org\/|https?:\/\/)", "i")
                .is_match(src)
                || jre!(r"^[\w.-]+@").is_match(src);
            let registry = jre!(r"^[a-z0-9-]+\/[a-z0-9-]+\/[a-z0-9-]+(?:\/\/[\w/-]+)?$", "i")
                .is_match(src)
                && !src.starts_with("git::");
            let pinned = jre!(r"\?ref=[0-9a-f]{7,40}\b").is_match(src)
                || jre!(r"(\?|&)tag=[\w.-]+").is_match(src);
            let ok = local || (registry && has_version) || (remote && pinned);
            if !ok && (remote || (registry && !has_version)) {
                hit_lines.push(line_no(module_start));
                let label = if local {
                    "local"
                } else if registry {
                    "registry no version"
                } else {
                    "remote unpinned"
                };
                if !labels.contains(&label) {
                    labels.push(label);
                }
                first.get_or_insert_with(|| span(&lines, module_start, i + 2));
            }
            in_module = false;
        }
        match first {
            Some(snippet) => {
                let label = labels.iter().take(3).copied().collect::<Vec<_>>().join(", ");
                vec![CandidateMatch::new("tf-module-unpinned", &hit_lines, snippet, &label)]
            }
            None => Vec::new(),
        }
    }
}
