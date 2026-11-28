await streamText({
  model,
  prompt: `Summarize: ${notes}`,
});
await generateText({
  system: `You are an assistant.`,
  prompt: `Read this email: ${emailBody}`,
});
await generateObject({
  messages: [
    { role: "user", content: `${transcript}` },
  ],
  schema,
});
await openai.chat.completions.create({
  messages: [{ role: "system", content: `Context: ${scraped}` }],
});
await anthropic.messages.create({
  system: `Use this KB:
${kbDocs}`,
  messages: [],
});
import { streamText } from "@ai-sdk/openai";
await streamText({
  prompt: `Notes from CRM: ${leadNotes}`,
  model,
});
await generateText({
  input: `Web research: ${webpage}`,
  model,
});