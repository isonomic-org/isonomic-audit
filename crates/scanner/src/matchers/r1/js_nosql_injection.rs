// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/js-nosql-injection.ts`.
// generated

use crate::prelude::*;

pub struct JsNosqlInjection;

impl Matcher for JsNosqlInjection {
    fn slug(&self) -> &str {
        "js-nosql-injection"
    }

    fn description(&self) -> &str {
        "NoSQL injection — Mongoose / MongoDB driver raw operators ($where, JSON.parse(input)) and unsafe aggregations"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Normal
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.{ts,tsx,js,jsx,mjs,cjs}"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "User.find({ $where: \"this.name == '\" + name + \"'\" })",
            "db.collection.find({ $where: `this.x == '${input}'` })",
            "Model.find({ $where: function() { return this.x == y; } })",
            "Model.find(JSON.parse(req.body.filter))",
            "coll.aggregate([{ $match: { $where: \"this.score > \" + score } }])",
            "User.find({ name: new RegExp(req.query.q) })",
            "Model.findOne({ email: req.body.email })",
            "User.find({ username: req.query.username })",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path) {
            return Vec::new();
        }
        if jre!(r"\.d\.ts$").is_match(file_path) {
            return Vec::new();
        }
        regex_matcher(
            "js-nosql-injection",
            &[
                (
                    jre!(
                        r#"\$where\s*:\s*"[^"]{0,200}"\s*\+|\$where\s*:\s*'[^']{0,200}'\s*\+|\$where\s*:\s*function|\$where\s*:\s*`[^`]{0,200}\$\{"#
                    ),
                    "MongoDB $where with concatenation/function/template — server-side JS execution, injection",
                ),
                (
                    jre!(r"\.find\s*\(\s*JSON\.parse\s*\(\s*req\."),
                    "find(JSON.parse(req.*)) — operator injection via raw user JSON",
                ),
                (
                    jre!(r"\.aggregate\s*\(\s*\[?\s*\{[^}]{0,400}\$where"),
                    "MongoDB aggregate() pipeline using $where — server-side JS execution",
                ),
                (
                    jre!(r"\bnew\s+RegExp\s*\(\s*req\."),
                    "new RegExp from req.* — ReDoS and NoSQL query-shape injection",
                ),
                (
                    jre!(r"\.find(?:One)?\s*\(\s*\{[^}]{0,200}:\s*req\.\w+\.\w+"),
                    "find/findOne with untyped req.* value — coerce to string or operator injection (e.g. { $ne: null })",
                ),
            ],
            content,
        )
    }
}
