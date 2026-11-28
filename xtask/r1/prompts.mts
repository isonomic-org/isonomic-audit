// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Extracts R1's prompt data at the pin and the prompt-sample parity cases.
// Usage: tsx prompts.mts <R1 checkout> <prompts dir> <samples dir>
//
// <prompts dir> (crates/agent/prompts) receives:
//   core.md               R1's core prompt, exact;
//   highlights/r1-*.json  R1's tech highlights, in R1's order, chunked;
//   slug-notes/r1-*.json  R1's per-slug notes, chunked;
//   investigate.md        R1's investigate wrapper as a template, with
//                         wrapper-differences.json applied;
//   refusal.md            R1's refusal follow-up prompt, exact;
//   json-repair.md, field-repair.md  R1's repair follow-ups as templates.
// Hand-written files (highlights/isonomic.json, wrapper-differences.json)
// are read, never written.
//
// <samples dir> (crates/agent/tests/fixtures/prompt-samples) receives per
// scenario <name>.json (its inputs) and <name>.md (the full prompt R1
// builds, checked against the sample R1 commits).
import fs from "node:fs";
import path from "node:path";

const [r1, promptsDir, samplesDir] = process.argv.slice(2).map((a) => path.resolve(a));
const src = `${r1}/packages/processor/src`;
const { CORE_PROMPT } = await import(`${src}/prompt/core.ts`);
const { TECH_HIGHLIGHTS } = await import(`${src}/prompt/highlights.ts`);
const { noteForSlug } = await import(`${src}/prompt/slug-notes.ts`);
const { assemblePrompt } = await import(`${src}/prompt/assemble.ts`);
const { languagesForBatch } = await import(`${src}/prompt/file-language.ts`);
const shared = await import(`${src}/agents/shared.ts`);
const fx = await import(`${src}/__tests__/prompt-samples.fixtures.ts`);

const CHUNK = 14_000;
const write = (p: string, s: string) => {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, s);
};
const chunked = <T,>(items: T[], size: (t: T) => number): T[][] => {
  const out: T[][] = [[]];
  let n = 0;
  for (const it of items) {
    const s = size(it);
    if (n + s > CHUNK && out[out.length - 1].length > 0) {
      out.push([]);
      n = 0;
    }
    out[out.length - 1].push(it);
    n += s;
  }
  return out;
};
const clearGenerated = (dir: string) => {
  fs.mkdirSync(dir, { recursive: true });
  for (const f of fs.readdirSync(dir)) if (f.startsWith("r1-")) fs.rmSync(`${dir}/${f}`);
};
const num = (i: number) => String(i + 1).padStart(2, "0");

write(`${promptsDir}/core.md`, CORE_PROMPT);
write(`${promptsDir}/refusal.md`, shared.REFUSAL_FOLLOWUP_PROMPT);

clearGenerated(`${promptsDir}/highlights`);
chunked(TECH_HIGHLIGHTS as object[], (h) => JSON.stringify(h).length).forEach((c, i) =>
  write(`${promptsDir}/highlights/r1-${num(i)}.json`, `${JSON.stringify(c, null, 2)}\n`),
);

// slug-notes.ts keeps its table private; read the keys from the source
// and the values through noteForSlug.
const notesSrc = fs.readFileSync(`${src}/prompt/slug-notes.ts`, "utf8");
const keys = [...notesSrc.matchAll(/^\s{2}"?([a-z0-9][a-z0-9-]*)"?:\s/gm)].map((m) => m[1]);
const notes = keys.filter((k) => noteForSlug(k) !== undefined).map((k) => [k, noteForSlug(k)]);
if (new Set(keys).size !== keys.length || notes.length !== keys.length) {
  throw new Error(`slug-note keys did not read cleanly: ${keys.length} keys, ${notes.length} notes`);
}
clearGenerated(`${promptsDir}/slug-notes`);
chunked(notes, (n) => JSON.stringify(n).length).forEach((c, i) =>
  write(`${promptsDir}/slug-notes/r1-${num(i)}.json`, `${JSON.stringify(Object.fromEntries(c), null, 2)}\n`),
);

// The wrapper as a template: build it around markers, then cut them in.
const P = "\u0001PROMPT\u0001";
let wrapper: string = shared.buildInvestigatePrompt({ promptTemplate: P, projectInfo: "", batch: [] });
const head = `${P}\n\n## Target Files\n\n\n\n`;
if (!wrapper.startsWith(head)) throw new Error("wrapper shape changed");
wrapper = `{{prompt}}\n\n{{project_info}}## Target Files\n\n{{files}}\n\n${wrapper.slice(head.length)}`;
const diffs: [string, string][] = JSON.parse(
  fs.readFileSync(`${promptsDir}/wrapper-differences.json`, "utf8"),
).map((d: { r1: string; ours: string }) => [d.r1, d.ours]);
for (const [from, to] of diffs) {
  if (wrapper.split(from).length !== 2) throw new Error(`difference not found once: ${from}`);
  wrapper = wrapper.replace(from, to);
}
write(`${promptsDir}/investigate.md`, wrapper);

// Repair prompts as templates. The JSON repair lists the batch's files;
// the field repair takes a count and the rendered invalid findings (the
// per-finding layout stays in code, as in R1).
const F = "\u0001F\u0001";
const jsonRepair: string = shared.buildInvestigateJsonRepairPrompt([{ filePath: F }]);
const once = (text: string, from: string, to: string) => {
  if (text.split(from).length !== 2) throw new Error(`marker not found once: ${from}`);
  return text.replace(from, to);
};
write(`${promptsDir}/json-repair.md`, once(jsonRepair, `- ${F}`, "{{files}}"));
const one = [{ filePath: F, raw: F, issues: F }];
let fieldRepair: string = shared.buildInvestigateFieldRepairPrompt(one);
const rendered = `### Invalid finding 1 (filePath: ${JSON.stringify(F)})\n\nValidation errors: ${F}\n\nAs you emitted it:\n\`\`\`json\n${JSON.stringify(F, null, 2)}\n\`\`\``;
fieldRepair = once(fieldRepair, rendered, "{{findings}}");
fieldRepair = once(fieldRepair, "but 1 finding(s)", "but {{count}} finding(s)");
write(`${promptsDir}/field-repair.md`, fieldRepair);

// Parity cases.
fs.mkdirSync(samplesDir, { recursive: true });
for (const s of fx.PROMPT_SAMPLE_SCENARIOS) {
  const batch = fx.scenarioBatch(s);
  const batchSlugs = Array.from(new Set(batch.flatMap((r: any) => r.candidates.map((c: any) => c.vulnSlug))));
  const batchLanguages = languagesForBatch(batch.map((r: any) => r.filePath));
  const { prompt: assembled } = assemblePrompt({
    detectedTags: s.detectedTags,
    batchSlugs,
    batchLanguages,
    projectInfo: s.projectInfo,
    promptAppend: s.promptAppend,
  });
  const full: string = shared.buildInvestigatePrompt({ promptTemplate: assembled, projectInfo: "", batch });
  const committed = fs.readFileSync(`${r1}/prompt-samples/${s.name}.md`, "utf8");
  const body = committed.slice(committed.indexOf("-->\n\n") + 5);
  if (body !== `${full}\n`) throw new Error(`${s.name}: R1's committed sample differs from R1's output`);
  const input = {
    name: s.name,
    detectedTags: s.detectedTags,
    files: s.files,
    projectInfo: s.projectInfo ?? null,
    promptAppend: s.promptAppend ?? null,
  };
  write(`${samplesDir}/${s.name}.json`, `${JSON.stringify(input, null, 2)}\n`);
  write(`${samplesDir}/${s.name}.md`, full);
}
console.log(
  `prompts: ${TECH_HIGHLIGHTS.length} highlights, ${notes.length} slug notes, ` +
    `${diffs.length} wrapper differences; ${fx.PROMPT_SAMPLE_SCENARIOS.length} samples`,
);
