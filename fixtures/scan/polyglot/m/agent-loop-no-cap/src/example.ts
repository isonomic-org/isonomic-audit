import { streamText } from "ai";
const result = streamText({
  model: openai("gpt-4"),
  prompt: "hi",
});
import { generateText } from "ai";
await generateText({ model, prompt: "hi" });
import { generateObject } from "ai";
await generateObject({ model, schema, prompt });
import { streamObject } from "ai";
await streamObject({ model, schema, prompt });
import { query } from "@anthropic-ai/claude-agent-sdk";
await query({ prompt: "hi" });
import { Codex } from "@openai/codex-sdk";
await claude.query({ prompt: "hi" });
import { openai } from "@ai-sdk/openai";
await generateText({ model: openai("gpt-4"), prompt: "hi" });