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
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        // R1 writes each as `(?<!await\s)(?<!return\s)<body>`.
        let patterns = [
            (jre!(r"with\w*Mutex\s*\("), "mutex without await"),
            (jre!(r"with\w*Lock\s*\("), "lock without await"),
            (jre!(r"with\w*Transaction\s*\("), "transaction without await"),
            (jre!(r"redis\.\w+\s*\("), "redis call without await"),
            (jre!(r"prisma\.\w+\.\w+\s*\("), "prisma call without await"),
            (jre!(r"db\.\w+\.\w+\s*\("), "db call without await"),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, raw) in lines.iter().enumerate() {
            let line = js_trim(raw);
            if line.starts_with("//") || line.starts_with('*') {
                continue;
            }
            if let Some((_, label)) = patterns.iter().find(|(re, _)| not_awaited(re, line)) {
                out.push(hit("missing-await", &lines, i, label));
            }
        }
        out
    }

}

/// Whether `re` matches `line` at a position not preceded by `await\s` or
/// `return\s` (R1's two negative look-behinds).
fn not_awaited(re: &regex::Regex, line: &str) -> bool {
    let mut from = 0;
    while let Some(m) = re.find_at(line, from) {
        let before = &line[..m.start()];
        let guarded = before
            .chars()
            .next_back()
            .filter(|&c| is_js_space(c))
            .map(|c| &before[..before.len() - c.len_utf8()])
            .is_some_and(|b| b.ends_with("await") || b.ends_with("return"));
        if !guarded {
            return true;
        }
        from = m.start() + line[m.start()..].chars().next().map_or(1, char::len_utf8);
    }
    false
}
