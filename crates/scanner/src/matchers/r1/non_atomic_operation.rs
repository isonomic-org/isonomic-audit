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
        // PORT-PENDING: statement const hasReadWrite =       /findById|get
        let _ = (content, file_path);
        Vec::new()
    }
}
