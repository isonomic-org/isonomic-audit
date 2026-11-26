// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/cache-key-scope.ts`.

use crate::prelude::*;

pub struct CacheKeyScope;

impl Matcher for CacheKeyScope {
    fn slug(&self) -> &str {
        "cache-key-scope"
    }

    fn description(&self) -> &str {
        "Cache keys that may lack user/team scoping — cross-tenant risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const cached = await redis.get(`feature:${name}`);",
            "await redis.set(`config:${name}`, value);",
            "await redis.hget(`map:${k}`, field);",
            "await redis.hset(`map:${k}`, field, value);",
            "await redis.setex(`token:${name}`, 60, value);",
            "await redis.get(\"global-counter\");",
            "await redis.set(\"singleton\", value);",
            "await cache.get(`feature:${flag}`);",
            "await cache.set(`feature:${flag}`, value);",
            "cache.has(`flag:${name}`);",
            "cache.get(\"global-counter\");",
            "cache.set(\"singleton\", payload);",
            "const cacheKey = `feature:${name}`;",
            "const cache_key = `feature:${name}`;",
            "await store.get(`feature:flag:${id}`);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"redis\.(get|set|hget|hset|setex)\s*\(\s*`"), "Redis template key"),
            (jre!(r#"redis\.(get|set|hget|hset|setex)\s*\(\s*['"]"#), "Redis string key"),
            (jre!(r"cache\.(get|set|has)\s*\(\s*`"), "cache template key"),
            (jre!(r#"cache\.(get|set|has)\s*\(\s*['"]"#), "cache string key"),
            (jre!(r"cacheKey\s*=\s*`"), "cacheKey template literal"),
            (jre!(r"cache_key\s*=\s*`"), "cache_key template literal"),
            (jre!(r"\.get\s*\(\s*`[^`]*:"), "KV get with colon-separated key"),
        ];
        let scope = jre!(
            r"userId|user_id|teamId|team_id|ownerId|owner_id|auth\.|session\.|projectId|project_id",
            "i"
        );
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if let Some((_, label)) = patterns.iter().find(|(re, _)| re.is_match(line))
                && !scope.is_match(&around(&lines, i, 1, 2))
            {
                let label = format!("{label} — no user/team scoping visible in key construction");
                out.push(hit("cache-key-scope", &lines, i, &label));
            }
        }
        out
    }
}
