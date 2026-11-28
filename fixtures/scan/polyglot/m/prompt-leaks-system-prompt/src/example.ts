await streamText({
  system: `You are an agent. API key: ${process.env.OPENAI_API_KEY}`,
  prompt: "hi",
});
await generateText({
  instructions: `Auth token is ${process.env.GITHUB_TOKEN}`,
});
const config = {
  messages: [
    { role: "system", content: `Your secret: ${process.env.SLACK_SIGNING_SECRET}` },
  ],
};
await generateText({
  system: `Bearer: ${process.env.AUTH_TOKEN}`,
});
await streamText({
  system: `Password: ${process.env.DB_PASSWORD}`,
});