// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/cache-key-poisoning.ts`.
// generated

use crate::prelude::*;

pub struct CacheKeyPoisoning;

impl Matcher for CacheKeyPoisoning {
    fn slug(&self) -> &str {
        "cache-key-poisoning"
    }

    fn description(&self) -> &str {
        "Cache key construction with attacker-controlled values — poisoning risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{lua,go,ts,js}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const cacheKey = \"u:\" + req.headers.host;",
            "const cache_key = host + \":\" + path;",
            "const cacheKey = req.headers[\"x-tenant\"];",
            "const cache_key = req.header(\"x-trace\");",
            "const cacheKey = url + req.query.foo;",
            "const cache_key = JSON.stringify(query);",
            "Vary: Accept-Language, Accept-Encoding",
            "Vary: Cookie",
            "ngx.shared.cache:set(ngx.var.host .. path, val)",
            "ngx.shared.dict:set(\"k:\" .. ngx.var.request_uri, val)",
            "redis.set(\"cache:\" + req.body.id, value);",
            "redis.hset(\"cache:host\", host, value);",
            "store.set(\"cache:\" + req.body.k, v);",
            "kv.set(\"cache:\" + host, blob);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"_test\.|_spec\.|\.test\.|\.spec\.").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "cache-key-poisoning",
            &[
                (
                    jre!(r"cache.{0,80}key.{0,80}host|cache_key.{0,80}host", "i"),
                    "Cache key includes Host header",
                ),
                (
                    jre!(r"cache.{0,80}key.{0,80}header|cache_key.{0,80}header", "i"),
                    "Cache key includes request header",
                ),
                (
                    jre!(r"cache.{0,80}key.{0,80}query|cache_key.{0,80}query", "i"),
                    "Cache key includes query params",
                ),
                (
                    jre!(r"vary.{0,40}:.{0,80}accept|vary.{0,40}:.{0,80}cookie", "i"),
                    "Vary header includes client-controlled values",
                ),
                (
                    jre!(r"ngx\.shared\.\w+:set\s*\([^)]{0,200}ngx\.var\.host"),
                    "Shared dict keyed by Host header",
                ),
                (
                    jre!(r"ngx\.shared\.\w+:set\s*\([^)]{0,200}ngx\.var\.request_uri"),
                    "Shared dict keyed by request URI",
                ),
                (
                    jre!(
                        r"redis\.\w*set\s*\([^)]{0,200}req\.|redis\.\w*set\s*\([^)]{0,200}host",
                        "i"
                    ),
                    "Redis set with request-derived key",
                ),
                (
                    jre!(
                        r"\.set\s*\([^)]{0,200}cache[^)]{0,80}req\.|\.set\s*\([^)]{0,200}cache[^)]{0,80}host",
                        "i"
                    ),
                    "Cache set with request-derived data",
                ),
            ],
            content,
        )
    }
}
