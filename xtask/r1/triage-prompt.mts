// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Extracts R1's triage prompt at the pin and its parity cases.
// Usage: tsx triage-prompt.mts <R1 checkout> <prompts dir> <samples dir>
//
// R1 builds the prompt inline in triage(), next to the model call, so the
// two template expressions (the findings list and the prompt) are taken
// from the source at the pin and evaluated as written.
//
// <prompts dir>/triage.md receives the prompt as a template with
// {{project_info}} and {{findings}}; <samples dir>/triage.json receives
// inputs and the exact prompts R1 builds for them, checked by
// crates/agent/tests/triage.rs.
import fs from "node:fs";
import path from "node:path";

const [r1, promptsDir, samplesDir] = process.argv.slice(2).map((a) => path.resolve(a));
const src = fs.readFileSync(`${r1}/packages/processor/src/triage.ts`, "utf-8");
const between = (from: string, to: string) => {
  const i = src.indexOf(from);
  if (i < 0 || src.indexOf(from, i + 1) >= 0) throw new Error(`marker not found once: ${from}`);
  const j = src.indexOf(to, i + from.length);
  if (j < 0) throw new Error(`end marker not found: ${to}`);
  return src.slice(i + from.length, j);
};
const listExpr = between("const findingsList = ", ";\n\n    const prompt");
const promptExpr = between("const prompt = ", ";\n\n    try {");
const list = new Function("batch", `return ${listExpr};`) as (b: unknown[]) => string;
const prompt = new Function("projectInfo", "findingsList", `return ${promptExpr};`) as (
  i: string,
  f: string,
) => string;

const once = (text: string, from: string, to: string) => {
  if (text.split(from).length !== 2) throw new Error(`marker not found once: ${JSON.stringify(from)}`);
  return text.replace(from, to);
};
const MARK = "\u0001FINDINGS";
let t = once(prompt("", MARK), MARK, "{{findings}}");
t = once(t, "remediation.\n\n\n\n## Findings", "remediation.\n\n{{project_info}}\n\n## Findings");
fs.writeFileSync(`${promptsDir}/triage.md`, t);

const item = (filePath: string, title: string, extra: Record<string, unknown> = {}) => ({
  record: { filePath },
  finding: {
    severity: "MEDIUM", vulnSlug: "xss", title, description: `About ${title}.`,
    lineNumbers: [4, 9], recommendation: "Escape it.", confidence: "medium", ...extra,
  },
});
const long = "Ünïcode context, repeated. ".repeat(100);
const scenarios = [
  { name: "one", projectInfo: "", batch: [item("src/a.ts", "Reflected XSS")] },
  { name: "two-with-info", projectInfo: "A payments service.\n",
    batch: [item("src/a.ts", "First"), item("lib/b.ts", "Second", { lineNumbers: [1], confidence: "high" })] },
  { name: "long-info", projectInfo: long, batch: [item("src/a.ts", "Only")] },
];
const cases = scenarios.map((s) => ({ ...s, prompt: prompt(s.projectInfo, list(s.batch)) }));
fs.mkdirSync(samplesDir, { recursive: true });
fs.writeFileSync(`${samplesDir}/triage.json`, `${JSON.stringify(cases, null, 2)}\n`);
console.log(`triage prompt: ${cases.length} cases`);
