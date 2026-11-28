// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/non-atomic-read-delete.ts`.

use crate::prelude::*;

pub struct NonAtomicReadDelete;

impl Matcher for NonAtomicReadDelete {
    fn slug(&self) -> &str {
        "non-atomic-read-delete"
    }

    fn description(&self) -> &str {
        "Non-atomic read-then-delete/update — TOCTOU race conditions"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "const cached = await redis.get(key);\nif (!cached) return null;\nawait redis.del(key);",
            "const value = await redis.hget(bucket, field);\nawait redis.hdel(bucket, field);",
            "const session = await redis.hgetall(`session:${id}`);\nawait redis.set(`session:${id}`, \"expired\");",
            "const row = await db.findFirst({ where: { id } });\nawait db.deleteMany({ where: { id: row.id } });",
            "const r = await client.findUnique({ where: { id } });\nawait client.destroy(r.id);",
            "// SELECT something\nconst r = await query(\"SELECT * FROM tokens WHERE id = $1\", [id]);\nawait query(\"DELETE FROM tokens WHERE id = $1\", [id]);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        const SLUG: &str = "non-atomic-read-delete";
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if jre!(r"redis\.(get|hget|hgetall)\s*\(").is_match(line)
                && jre!(r"redis\.(del|hdel|set|hset|expire)\s*\(").is_match(&span(
                    &lines,
                    i,
                    i + 10,
                ))
                && !jre!(r"\.multi\s*\(|\.pipeline\s*\(|\.transaction\s*\(|WATCH")
                    .is_match(&around(&lines, i, 5, 15))
            {
                out.push(hit_win(
                    SLUG,
                    &lines,
                    i,
                    1,
                    5,
                    "Redis get-then-delete/set without transaction — TOCTOU race",
                ));
            }
            if jre!(r"\b(SELECT|findFirst|findUnique|findOne)\b", "i").is_match(line)
                && jre!(r"\b(DELETE|UPDATE|destroy|remove|deleteMany)\b", "i").is_match(&span(
                    &lines,
                    i,
                    i + 15,
                ))
                && !jre!(r"\$transaction\s*\(|BEGIN|SERIALIZABLE|\.transaction\s*\(")
                    .is_match(&around(&lines, i, 5, 20))
            {
                out.push(hit_win(
                    SLUG,
                    &lines,
                    i,
                    1,
                    5,
                    "Read-then-modify without transaction — potential TOCTOU race",
                ));
            }
        }
        out
    }
}
