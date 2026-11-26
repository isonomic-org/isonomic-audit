// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/missing-await.ts`.

use crate::prelude::*;

pub struct MissingAwait;

impl Matcher for MissingAwait {
    fn slug(&self) -> &str {
        "missing-await"
    }

    fn description(&self) -> &str {
        "Async calls that may be missing await — race conditions, lost errors"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "withMutex(() => doStuff());",
            "withUserMutex(() => updateUser(id));",
            "withLock(key, () => criticalSection());",
            "withDistributedLock(key, fn);",
            "withTransaction(async (tx) => {\n  await tx.user.update({ id });\n});",
            "withDbTransaction(fn);",
            "redis.get(\"key\");",
            "redis.set(key, value);",
            "prisma.user.findUnique({ where: { id } });",
            "prisma.session.delete({ where: { id } });",
            "db.users.findOne({ id });",
            "db.posts.update({ id });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const matches: CandidateMatch[] = [];
        let _ = (content, file_path);
        Vec::new()
    }
}
