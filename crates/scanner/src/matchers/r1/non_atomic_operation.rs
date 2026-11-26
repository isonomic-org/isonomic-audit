// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/non-atomic-operation.ts`.

use crate::prelude::*;

pub struct NonAtomicOperation;

impl Matcher for NonAtomicOperation {
    fn slug(&self) -> &str {
        "non-atomic-operation"
    }

    fn description(&self) -> &str {
        "Read-then-write without transaction/lock — TOCTOU race condition risk"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "async function transfer(id) {\n  const account = await db.account.findById(id);\n  if (account.balance < 100) return;\n  await db.account.update({ id, balance: account.balance - 100 });\n}",
            "const user = await prisma.user.findUnique({ where: { id } });\nif (!user) throw new Error(\"missing\");\nawait prisma.user.delete({ where: { id } });",
            "const item = await repo.findOne({ id });\nawait repo.save({ ...item, count: item.count + 1 });",
            "const row = await store.findFirst({ where: { key } });\nconst next = row.value + 1;\nawait store.update({ where: { key }, data: { value: next } });",
            "const order = await orders.findUnique({ where: { id } });\nawait orders.modify({ id: order.id });",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.", "i").is_match(file_path) {
            return Vec::new();
        }
        let has_read_write = jre!(r"findById|getById|findOne|findUnique|findFirst")
            .is_match(content)
            && jre!(r"update|delete|remove|modify|save|create").is_match(content);
        if !has_read_write {
            return Vec::new();
        }
        if jre!(r"transaction\s*\(|\.transact\(|BEGIN|COMMIT|withLock|mutex|atomicUpdate")
            .is_match(content)
        {
            return Vec::new();
        }
        let reads = [
            jre!(r"await.*find(ById|One|Unique|First)\s*\("),
            jre!(r"await.*get\w+By(Id|Uid)\s*\("),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            if !reads.iter().any(|p| p.is_match(line)) {
                continue;
            }
            let window = span(&lines, i + 1, i + 15);
            if jre!(r"await.*(update|delete|remove|modify|save)\s*\(").is_match(&window) {
                out.push(hit_win(
                    "non-atomic-operation",
                    &lines,
                    i,
                    1,
                    5,
                    "Read-then-write without transaction — verify atomicity",
                ));
            }
        }
        out
    }
}
