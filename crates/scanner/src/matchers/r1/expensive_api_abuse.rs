// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 `packages/scanner/src/matchers/expensive-api-abuse.ts`.

use crate::prelude::*;

pub struct ExpensiveApiAbuse;

impl Matcher for ExpensiveApiAbuse {
    fn slug(&self) -> &str {
        "expensive-api-abuse"
    }

    fn description(&self) -> &str {
        "Endpoints calling expensive APIs (LLM, AI, paid services) that may lack abuse protection"
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::Precise
    }

    fn file_patterns(&self) -> &[&str] {
        &[
            "**/app/api/**/route.{ts,tsx}",
            "**/app/**/route.{ts,tsx}",
            "**/pages/api/**/*.{ts,tsx}",
            "**/routes/**/*.{ts,tsx}",
            "**/server/**/*.{ts,tsx}",
            "**/actions/**/*.{ts,tsx}",
            "**/actions.{ts,tsx}",
            "**/*.{ts,tsx}",
        ]
    }

    fn examples(&self) -> &[&str] {
        &[
            "export async function POST(req: Request) {\n  const { text } = await generateText({ model, prompt: \"hi\" });\n  return Response.json({ text });\n}",
            "export async function POST(req: Request) {\n  const result = streamText({ model, messages: [] });\n  return result.toAIStreamResponse();\n}",
            "export async function POST() {\n  const out = await generateObject({ model, schema, prompt: \"x\" });\n  return Response.json(out);\n}",
            "export const POST = async () => {\n  const stream = streamObject({ model, schema, prompt: \"y\" });\n  return new Response(stream.textStream);\n};",
            "export async function POST() {\n  const v = await embed({ model, value: \"hello\" });\n  return Response.json(v);\n}",
            "export async function POST() {\n  const vs = await embedMany({ model, values: [\"a\", \"b\"] });\n  return Response.json(vs);\n}",
            "\"use server\";\nexport async function ask(prompt: string) {\n  return openai.chat.completions.create({ model: \"gpt-4\", messages: [] });\n}",
            "export async function POST() {\n  return openai.completions.create({ model: \"gpt-3.5\", prompt: \"x\" });\n}",
            "export async function POST() {\n  return openai.embeddings.create({ model: \"text-embed\", input: \"x\" });\n}",
            "export async function POST() {\n  return openai.images.generate({ prompt: \"x\" });\n}",
            "export async function POST() {\n  return anthropic.messages.create({ model: \"claude\", messages: [] });\n}",
            "export async function POST() {\n  return anthropic.completions.create({ model: \"claude\", prompt: \"x\" });\n}",
            "export async function POST() {\n  await fetch(\"https://ai-gateway.vercel.sh/v1/chat\", { method: \"POST\" });\n  return new Response(\"ok\");\n}",
            "export async function POST() {\n  await fetch(\"https://api.openai.com/v1/chat/completions\", { method: \"POST\" });\n  return new Response(\"ok\");\n}",
            "export async function POST() {\n  await fetch(\"https://api.openai.com/v1/completions\", { method: \"POST\" });\n  return new Response(\"ok\");\n}",
            "export async function POST() {\n  await fetch(\"https://api.openai.com/v1/embeddings\", { method: \"POST\" });\n  return new Response(\"ok\");\n}",
            "export async function POST() {\n  await fetch(\"https://api.openai.com/v1/images/generations\", { method: \"POST\" });\n  return new Response(\"ok\");\n}",
            "\"use server\";\nexport async function notify() {\n  await sendgrid.send({ to: \"x@x.com\", subject: \"hi\" });\n}",
            "\"use server\";\nexport async function notify() {\n  await resend.emails.send({ to: \"x@x.com\" });\n}",
            "\"use server\";\nexport async function send() {\n  await twilio.messages.create({ to: \"+1\", body: \"hi\" });\n}",
            "\"use server\";\nexport async function pay() {\n  await stripe.charges.create({ amount: 100, currency: \"usd\" });\n}",
        ]
    }

    fn matches(&self, content: &str, file_path: &str) -> Vec<CandidateMatch> {
        if jre!(r"\.(test|spec|mock|stub)\.", "i").is_match(file_path)
            || jre!(r"node_modules|\.next|dist\/").is_match(file_path)
        {
            return Vec::new();
        }
        let is_route = jre!(r"export\s+(async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b")
            .is_match(content)
            || jre!(r"export\s+(const|let)\s+(GET|POST|PUT|PATCH|DELETE)\s*=").is_match(content)
            || jre!(r"export\s+default\s+(async\s+)?function").is_match(content);
        let is_action = jre!(r#"['"]use server['"]"#).is_match(content);
        if !is_route && !is_action {
            return Vec::new();
        }
        let patterns = [
            (jre!(r"\bgenerateText\s*\("), "AI SDK generateText"),
            (jre!(r"\bstreamText\s*\("), "AI SDK streamText"),
            (jre!(r"\bgenerateObject\s*\("), "AI SDK generateObject"),
            (jre!(r"\bstreamObject\s*\("), "AI SDK streamObject"),
            (jre!(r"\bembed\s*\("), "AI SDK embed"),
            (jre!(r"\bembedMany\s*\("), "AI SDK embedMany"),
            (jre!(r"openai\.chat\.completions\.create"), "OpenAI chat completion"),
            (jre!(r"openai\.completions\.create"), "OpenAI completion"),
            (jre!(r"openai\.embeddings\.create"), "OpenAI embedding"),
            (jre!(r"openai\.images\.generate"), "OpenAI image generation"),
            (jre!(r"anthropic\.messages\.create"), "Anthropic messages"),
            (jre!(r"anthropic\.completions\.create"), "Anthropic completion"),
            (jre!(r"ai-gateway\.vercel\.sh"), "Vercel AI Gateway"),
            (jre!(r"\/v1\/chat\/completions"), "Chat completions API"),
            (jre!(r"\/v1\/completions"), "Completions API"),
            (jre!(r"\/v1\/embeddings"), "Embeddings API"),
            (jre!(r"\/v1\/images\/generations"), "Image generation API"),
            (jre!(r"\bsendgrid\b.*\.send\b", "i"), "SendGrid email"),
            (jre!(r"\bresend\b.*\.send\b", "i"), "Resend email"),
            (jre!(r"\btwilio\b.*\.create\b", "i"), "Twilio SMS"),
            (jre!(r"\bstripe\b.*\.create\b", "i"), "Stripe API"),
        ];
        let lines = lines(content);
        let mut out = Vec::new();
        for (re, label) in patterns {
            if let Some(i) = lines.iter().position(|l| re.is_match(l)) {
                out.push(hit(
                    "expensive-api-abuse",
                    &lines,
                    i,
                    &format!(
                        "Expensive API call: {label} — check for abuse protection (auth, rate limit, captcha)"
                    ),
                ));
            }
        }
        out
    }
}
