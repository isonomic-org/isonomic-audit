// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Extracts R1's revalidation prompt data at the pin and its parity cases.
// Usage: tsx revalidate-prompts.mts <R1 checkout> <prompts dir> <samples dir>
//
// <prompts dir>/revalidate/ receives:
//   revalidate.md        the revalidation prompt as a template;
//   json-repair.md, json-repair-ids.md   the JSON repair follow-up;
//   id-repair.md, id-repair-unknown.md, id-repair-near-miss.md   the
//                        id-repair follow-up and its optional blocks.
// <samples dir> receives one <case>.json per case: inputs and the exact prompts R1
// builds for them, checked by crates/agent/tests/revalidate_prompt.rs.
import fs from "node:fs";
import path from "node:path";

const [r1, promptsDir, samplesDir] = process.argv.slice(2).map((a) => path.resolve(a));
const src = `${r1}/packages/processor/src`;
const shared = await import(`${src}/agents/shared.ts`);
const { ensureFindingIds } = await import(`${r1}/packages/core/src/index.ts`);

const out = `${promptsDir}/revalidate`;
fs.mkdirSync(out, { recursive: true });
fs.mkdirSync(samplesDir, { recursive: true });
const once = (text: string, from: string, to: string) => {
  if (text.split(from).length !== 2) throw new Error(`marker not found once: ${JSON.stringify(from)}`);
  return text.replace(from, to);
};
const write = (name: string, s: string) => fs.writeFileSync(`${out}/${name}`, s);
const NOWHERE = "/nonexistent/isonomic-audit-revalidate-root";

// The main prompt: built with nothing, then cut at the empty slots.
const empty: string = shared.buildRevalidatePrompt({
  batch: [], projectRoot: NOWHERE, projectInfo: "", force: false,
}).prompt;
let t = once(empty, "alone.\n\n\n\n\n\n## Investigation", "alone.\n\n{{project_info}}\n\n{{files}}\n\n## Investigation");
t = once(t, "below:\n\n\n\n**Copy", "below:\n\n{{expected}}\n\n**Copy");
write("revalidate.md", t);

// JSON repair, with and without the id list.
const E = { findingId: "\u0001I", filePath: "\u0001P", title: "\u0001T", alias: "\u0001A" };
const j0: string = shared.buildRevalidateJsonRepairPrompt([]);
const j1: string = shared.buildRevalidateJsonRepairPrompt([E]);
write("json-repair.md", once(j0, "```\n\n`verdict`", "```\n{{id_list}}\n`verdict`"));
const at = j0.indexOf("```\n\n`verdict`") + 4;
const idList = j1.slice(at, j1.length - (j0.length - at));
write("json-repair-ids.md", once(idList, `- ${E.alias} — "${E.title}"`, "{{ids}}"));

// Id repair: the loop's follow-up receives the prompt. Two expected
// findings, so one stray verdict is not matched as the unique remainder.
const E2 = { findingId: "\u0001J", filePath: "\u0001Q", title: "\u0001S", alias: "\u0001B" };
const capture = async (verdicts: unknown[], expected: unknown[] = [E, E2]): Promise<string> => {
  let seen = "";
  const gen = shared.runRevalidateIdRepairLoop({
    expected, verdicts, initialRawText: "", agentLabel: "x", maxRepairs: 1,
    followUp: async (p: string) => { seen = p; return undefined; },
  });
  for (let r = await gen.next(); !r.done; r = await gen.next()) {}
  return seen;
};
const plain = await capture([]);
let idr = once(plain, "and 0 verdict(s)", "and {{applied}} verdict(s)");
idr = once(idr, `- ${E.alias} — ${E.filePath} — "${E.title}"\n- ${E2.alias} — ${E2.filePath} — "${E2.title}"\n\n`, "{{missing}}\n{{unknown_block}}{{near_miss_block}}\n");
write("id-repair.md", idr);
const V = { findingId: "\u0001U", verdict: "uncertain", reasoning: "\u0001R" };
const withV = await capture([V]);
const startUnknown = plain.indexOf(`"${E2.title}"\n`) + E2.title.length + 3;
const blocks = withV.slice(startUnknown, withV.length - (plain.length - startUnknown));
const nearAt = blocks.indexOf("\nThese verdicts");
const unknown = blocks.slice(0, nearAt);
const near = blocks.slice(nearAt);
write("id-repair-unknown.md", once(unknown, `- ${JSON.stringify(V.findingId)}`, "{{identifiers}}"));
const vjson = JSON.stringify([{ findingId: V.findingId, title: undefined, verdict: V.verdict, adjustedSeverity: undefined, duplicateOf: undefined, reasoning: V.reasoning }], null, 2);
write("id-repair-near-miss.md", once(near, vjson, "{{verdicts}}"));

// Parity cases.
const rec = (filePath: string, findings: any[]) => {
  const r: any = {
    filePath, projectId: "p", candidates: [], lastScannedAt: "", lastScannedRunId: "",
    fileHash: "", findings, analysisHistory: [], status: "analyzed",
  };
  ensureFindingIds(r);
  return r;
};
const f = (title: string, extra: any = {}) => ({
  severity: "HIGH", vulnSlug: "sql-injection", title, description: `About ${title}.`,
  lineNumbers: [3, 7], recommendation: "Bind parameters.", confidence: "medium", ...extra,
});
const scenarios = [
  { name: "one-file", projectInfo: "", force: false,
    batch: [rec("src/a.ts", [f("SQL built from input")])] },
  { name: "two-files-info", projectInfo: "A payments service.\n", force: false,
    batch: [rec("src/a.ts", [f("First"), f("Second", { severity: "MEDIUM" })]), rec("lib/b.ts", [f("Third")])] },
  { name: "skips-revalidated", projectInfo: "", force: false,
    batch: [rec("src/a.ts", [f("Done", { revalidation: { verdict: "true-positive", reasoning: "r", revalidatedAt: "t", runId: "x", model: "m" } }), f("Open")])] },
  { name: "force", projectInfo: "", force: true,
    batch: [rec("src/a.ts", [f("Done", { revalidation: { verdict: "true-positive", reasoning: "r", revalidatedAt: "t", runId: "x", model: "m" } }), f("Open")])] },
];
const stray = [
  { findingId: "F1", verdict: "true-positive", reasoning: "ok" },
  { findingId: "F9", title: "Seond", verdict: "false-positive", reasoning: "no \"quote\"", adjustedSeverity: "LOW" },
  { title: "untitled guess", verdict: "duplicate", duplicateOf: "F1", reasoning: "same" },
];
const cases = [];
for (const s of scenarios) {
  const built = shared.buildRevalidatePrompt({ batch: s.batch, projectRoot: NOWHERE, projectInfo: s.projectInfo, force: s.force });
  cases.push({
    ...s, prompt: built.prompt, expected: built.expected,
    jsonRepair: shared.buildRevalidateJsonRepairPrompt(built.expected),
    idRepairVerdicts: stray,
    idRepair: await capture(stray, built.expected),
  });
}
fs.rmSync(`${samplesDir}/cases.json`, { force: true });
for (const c of cases) {
  // One file per case keeps each under the repo's 20 KB limit.
  fs.writeFileSync(`${samplesDir}/${c.name}.json`, `${JSON.stringify(c, null, 2)}\n`);
}
console.log(`revalidate prompts: ${cases.length} cases`);
