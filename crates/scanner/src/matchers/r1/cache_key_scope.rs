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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
