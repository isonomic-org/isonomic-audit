// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/tf-public-ingress.ts`.

use crate::prelude::*;

pub struct TfPublicIngress;

impl Matcher for TfPublicIngress {
    fn slug(&self) -> &str {
        "tf-public-ingress"
    }

    fn description(&self) -> &str {
        "Terraform security-group / NACL / EKS ingress allowing 0.0.0.0/0 on non-HTTPS ports"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.tf", "**/*.tf.json", "**/*.hcl"]
    }

    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate =
            MatcherGate { tech: &["terraform"], sentinel_files: &[], sentinel_contains: None };
        Some(&GATE)
    }
    fn examples(&self) -> &[&str] {
        &[
            "ingress {\n  from_port = 22\n  to_port = 22\n  protocol = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}",
            "ingress {\n  from_port = 3306\n  to_port = 3306\n  protocol = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}",
            "resource \"aws_security_group_rule\" \"open\" {\n  type = \"ingress\"\n  from_port = 5432\n  to_port = 5432\n  cidr_blocks = [\"0.0.0.0/0\"]\n}",
            "vpc_config {\n  endpoint_public_access = true\n  subnet_ids = var.subnets\n}",
        ]
    }

    fn matches(&self, content: &str, _file_path: &str) -> Vec<CandidateMatch> {
        let lines = lines(content);
        let sensitive_ports = jre!(
            r"\b(?:from_port|to_port|port)\s*=\s*(?:22|3389|5432|3306|6379|27017|9200|9300|11211|5601|8086|9092|2049|445|1433|5984|9300|9000|8080|3000|5000|8000|9090|9443|6443|10250|2375|2376|2377|7000|7001|9999|11210|13316)\b"
        );
        let block_start = jre!(
            r#"^\s*(?:ingress|egress)\s*\{|resource\s+"aws_(?:security_group_rule|network_acl_rule)""#
        );
        // Accumulate brace-balanced blocks (at most 40 lines each). As in R1,
        // a line is joined with "\n" only once the first `{` has been seen.
        let mut blocks: Vec<(usize, String)> = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            if !block_start.is_match(lines[i]) {
                i += 1;
                continue;
            }
            let start = i;
            let mut depth = 0i32;
            let mut started = false;
            let mut text = String::new();
            'outer: for (j, line) in
                lines.iter().enumerate().take((start + 40).min(lines.len())).skip(start)
            {
                if started {
                    text.push('\n');
                }
                text.push_str(line);
                for ch in line.chars() {
                    if ch == '{' {
                        depth += 1;
                        started = true;
                    } else if ch == '}' {
                        depth -= 1;
                        if started && depth == 0 {
                            i = j;
                            break 'outer;
                        }
                    }
                }
            }
            blocks.push((start, text));
            i += 1;
        }
        let mut hit_lines = Vec::new();
        let mut labels: Vec<&str> = Vec::new();
        let mut first = None;
        let mut add = |line: usize, label: &'static str, snippet: &dyn Fn() -> String| {
            hit_lines.push(line_no(line));
            if !labels.contains(&label) {
                labels.push(label);
            }
            if first.is_none() {
                first = Some(snippet());
            }
        };
        for (start, text) in &blocks {
            if !jre!(r#"\b(?:cidr_blocks|cidr_block)\s*=\s*\[?\s*['"]0\.0\.0\.0\/0['"]|::\/0"#)
                .is_match(text)
            {
                continue;
            }
            let sensitive = sensitive_ports.is_match(text);
            let only_web = jre!(r"\bfrom_port\s*=\s*(?:80|443)\b").is_match(text)
                && jre!(r"\bto_port\s*=\s*(?:80|443)\b").is_match(text)
                && !sensitive;
            if only_web {
                continue;
            }
            let n = text.split('\n').count();
            add(*start, "0.0.0.0/0 ingress on non-web port", &|| {
                span(&lines, start.saturating_sub(1), start + n + 1)
            });
        }
        for (j, line) in lines.iter().enumerate() {
            if jre!(r"\bendpoint_public_access\s*=\s*true").is_match(line)
                && !jre!(r"\bendpoint_public_access_cidrs\b").is_match(&around(&lines, j, 8, 9))
            {
                add(j, "EKS public endpoint without CIDR allow-list", &|| around(&lines, j, 2, 4));
            }
        }
        match first {
            Some(snippet) => {
                let label = labels.iter().take(3).copied().collect::<Vec<_>>().join(", ");
                vec![CandidateMatch::new("tf-public-ingress", &hit_lines, snippet, &label)]
            }
            None => Vec::new(),
        }
    }
}
