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
        if jre!(r"\.(test|spec)\.(ts|tsx|js|jsx|mjs|cjs)$").is_match(file_path)
            || jre!(r"\.d\.ts$").is_match(file_path)
            || jre!(r"node_modules").is_match(file_path)
        {
            return Vec::new();
        }
        let has_slack = jre!(
            r#"\bfrom\s+["'](?:@slack\/(?:bolt|web-api|events-api|interactive-messages|oauth)|slack-bolt)["']|\bSlackRequestVerifier\b|\bverifySlackRequest\b|\bslack_signing_secret\b|\bSLACK_SIGNING_SECRET\b"#
        );
        let path_hint = jre!(
            r"(?:^|\/)(?:slack|bolt)(?:[-_./]|$)|\/slack-events|\/slack-actions|\/slack-commands|\/slack-interactivity",
            "i"
        );
        if !has_slack.is_match(content) && !path_hint.is_match(file_path) {
            return Vec::new();
        }
        let patterns = [
            (
                jre!(r"\bexport\s+(?:async\s+)?function\s+(?:POST|GET|handle)\b"),
                "Slack-context HTTP handler",
            ),
            (
                jre!(r"\bnew\s+App\s*\(\s*\{[^}]*signingSecret\s*:", "m"),
                "Slack Bolt App construction",
            ),
            (jre!(r"\bapp\.\s*command\s*\("), "Slack Bolt slash-command handler"),
            (jre!(r"\bapp\.\s*action\s*\("), "Slack Bolt action handler"),
            (jre!(r"\bapp\.\s*event\s*\("), "Slack Bolt event handler"),
            (jre!(r"\bapp\.\s*view\s*\("), "Slack Bolt view (modal) handler"),
            (jre!(r"\bapp\.\s*shortcut\s*\("), "Slack Bolt shortcut handler"),
            (
                jre!(r"\bawsLambdaReceiver\b|\bExpressReceiver\b|\bAwsLambdaReceiver\b"),
                "Slack Bolt receiver wiring",
            ),
            (jre!(r"\bverifySlackRequest\s*\("), "Manual Slack signature verification"),
            (
                jre!(r#"\bcrypto\.\s*createHmac\s*\(\s*["']sha256["'].*?(?:slack|signing)"#, "i"),
                "Slack HMAC-SHA256 verification",
            ),
        ];
        first_per_line("slack-signing-verification", &patterns, content, 1, 6)
    }
}
