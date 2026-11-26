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
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
