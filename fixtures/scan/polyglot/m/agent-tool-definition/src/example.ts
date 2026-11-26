const myTool = tool({
  description: "do thing",
  parameters: z.object({}),
  execute: async () => ({}),
});
const t = createTool({ name: "x", execute: async () => ({}) });
const t = defineTool({ name: "x" });
import { exec } from "child_process";
exec(userInput);
eval(userInput);
import fs from "fs";
fs.writeFile(path, data, () => {});
await fetch(url);
import { sandbox } from "sandbox";
await sandbox.runCode(code);
import { DynamicTool } from "langchain/tools";
const t = new DynamicTool({ name: "x" });