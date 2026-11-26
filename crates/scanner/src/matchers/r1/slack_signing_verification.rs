// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/slack-signing-verification.ts`.

use crate::prelude::*;

pub struct SlackSigningVerification;

impl Matcher for SlackSigningVerification {
    fn slug(&self) -> &str {
        "slack-signing-verification"
    }

    fn description(&self) -> &str {
        "Slack request handlers — verify HMAC signing + replay protection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &["**/*.ts", "**/*.tsx", "**/*.js", "**/*.mjs"]
    }

    fn examples(&self) -> &[&str] {
        &[
            "import { App } from \"@slack/bolt\";\nexport async function POST(req: Request) {\n  return new Response(\"ok\");\n}",
            "import { App } from \"@slack/bolt\";\nconst app = new App({ signingSecret: process.env.SLACK_SIGNING_SECRET });",
            "import { App } from \"@slack/bolt\";\napp.command(\"/hello\", async ({ ack }) => { await ack(); });",
            "import { App } from \"@slack/bolt\";\napp.action(\"button_click\", async ({ ack }) => { await ack(); });",
            "import { App } from \"@slack/bolt\";\napp.event(\"message\", async ({ event }) => {});",
            "import { App } from \"@slack/bolt\";\napp.view(\"modal_submit\", async ({ ack }) => { await ack(); });",
            "import { App } from \"@slack/bolt\";\napp.shortcut(\"global_shortcut\", async ({ ack }) => { await ack(); });",
            "import { AwsLambdaReceiver } from \"@slack/bolt\";\nconst receiver = new AwsLambdaReceiver({ signingSecret: \"x\" });",
            "import { verifySlackRequest } from \"@slack/web-api\";\nverifySlackRequest({ body, signingSecret });",
            "import { createHmac } from \"crypto\";\nconst SLACK_SIGNING_SECRET = process.env.SLACK_SIGNING_SECRET;\nconst hmac = crypto.createHmac(\"sha256\", slackSecret);",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        // PORT-PENDING: statement const HAS_SLACK =       /\bfrom\s+["'](?
        let _ = (content, file_path);
        Vec::new()
    }
}
