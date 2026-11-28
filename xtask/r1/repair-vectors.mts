// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Parity vectors for the tolerant JSON repair (R1-D1 at the version R1
// pins). Usage: tsx repair-vectors.mts <R1 checkout> <vectors dir>
//
// Reads <vectors dir>/repair-inputs.json: `hand` cases are run as they are
// and their outputs written verbatim; `bases` (ASCII) are mutated by a
// seeded generator that crates/agent/tests/repair_vectors.rs reproduces
// exactly, and the outputs are hashed in chunks of 100 cases.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { projectName } from "./notices.mts";

const [r1, dir] = process.argv.slice(2).map((a) => path.resolve(a));
const req = createRequire(`${r1}/packages/processor/package.json`);
const repairLib = projectName("R1-D1");
const repair = req(repairLib)[repairLib];
const input = JSON.parse(fs.readFileSync(`${dir}/repair-inputs.json`, "utf8"));

const run = (s: string): string => {
  try {
    return `OK:${repair(s)}`;
  } catch (e) {
    return `ERR:${(e as Error).message}`;
  }
};

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
}

const ALPHABET = "\"'{}[],:\n /*\\abc123`.-+eE";
export function mutate(bases: string[], seed: number): string {
  const next = rng(seed);
  let s = bases[next() % bases.length];
  const ops = 1 + (next() % 3);
  for (let k = 0; k < ops; k++) {
    const op = next() % 8;
    const p = next() % (s.length + 1);
    if (op === 0) s = s.slice(0, p);
    else if (op === 1) s = s.slice(0, p) + s.slice(p + 1);
    else if (op === 2) s = s.slice(0, p) + ALPHABET[next() % ALPHABET.length] + s.slice(p);
    else if (op === 3) s = s.split('"').join("'");
    else if (op === 4) s = `Confirmed:\n\`\`\`json\n${s}`;
    else if (op === 5) s = `${s}\n\`\`\`\nDone.`;
    else if (op === 6) {
      const q = next() % (s.length + 1);
      s = s.slice(0, q) + s.slice(p, p + 10) + s.slice(q);
    } else {
      const c = s.indexOf(",", p);
      if (c >= 0) s = s.slice(0, c) + s.slice(c + 1);
    }
  }
  return s;
}

const CASES = 20000;
const CHUNK = 100;
const chunks: string[] = [];
let h = crypto.createHash("sha256");
const dump = process.env.ISONOMIC_AUDIT_REPAIR_DUMP;
for (let i = 0; i < CASES; i++) {
  const s = mutate(input.bases, i);
  const r = run(s);
  if (dump !== undefined && Math.floor(i / CHUNK) === Number(dump)) {
    console.log(`case ${i}\nIN  ${JSON.stringify(s)}\nOUT ${JSON.stringify(r)}`);
  }
  h.update(`case ${i}\n${r}\n`);
  if ((i + 1) % CHUNK === 0) {
    chunks.push(h.digest("hex").slice(0, 16));
    h = crypto.createHash("sha256");
  }
}
const out = {
  hand: input.hand.map((s: string) => ({ input: s, result: run(s) })),
  fuzz: { cases: CASES, chunk: CHUNK, hashes: chunks },
};
fs.writeFileSync(`${dir}/repair.json`, `${JSON.stringify(out, null, 1)}\n`);
console.log(`repair vectors: ${out.hand.length} hand cases, ${CASES} generated`);
