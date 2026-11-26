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
        // PORT-PENDING: statement const isRouteHandler =       /export\s+(
        let _ = (content, file_path);
        Vec::new()
    }
}
