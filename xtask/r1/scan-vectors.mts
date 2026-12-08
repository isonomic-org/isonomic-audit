// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Whole-scan parity vectors, computed by R1's scan() at the pin.
// Usage: tsx scan-vectors.mts <R1 checkout> <fixtures dir> <out dir> [<details dir>]
//        [--no-fixtures] [--extra=<absolute dir>]...
//
// Fixtures (rebuilt unless --no-fixtures):
//   vulnerable-app/  R1's own fixtures/vulnerable-app, copied;
//   polyglot/        for every R1 matcher, its examples joined by "\n" at
//                    m/<slug>/<samplePath>, with a package.json naming
//                    express and next so some gates open and others stay shut.
// Cases: each fixture scanned with the default selection, and polyglot
// once more with every slug named (gates honoured for all, as --matchers).
// Per case the vector keeps the summary and, per record, sha256 over
// JSON.stringify of its [slug, lines, snippet, pattern] tuples. The Rust
// test (crates/scanner/tests/scan_vectors.rs) scans the same directories.
// Each --extra adds a case over a directory outside the repo (for a local
// run over a real codebase; such vectors are not committed).
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2).filter((a) => !a.startsWith("--"));
const noFixtures = process.argv.includes("--no-fixtures");
const [r1, fixtures, out, details] = args.map((a) => path.resolve(a));
// R1 keeps its data under ./data by default: run it from a scratch directory.
const dataRoot = fs.mkdtempSync(path.join(os.tmpdir(), "scan-vectors-"));
process.chdir(dataRoot);

const { createDefaultRegistry } = await import(`${r1}/packages/scanner/src/matchers/index.ts`);
const { scan } = await import(`${r1}/packages/scanner/src/index.ts`);
const { loadAllFileRecords } = await import(`${r1}/packages/core/src/index.ts`);

const OVERRIDES: Record<string, string> = {
  "framework-untrusted-fetch": "packages/next/src/server/example.ts",
  "framework-image-optimizer": "packages/next/src/server/image-optimizer.ts",
  "framework-edge-sandbox": "packages/next/src/server/web/sandbox/example.ts",
  "framework-server-action": "packages/next/src/server/app-render/action-handler.ts",
  "cron-secret-check": "src/app/api/cron/route.ts",
};

// Same as matcher-vectors.mts (R1's matcher-examples.test.ts sampleFilePath).
function samplePath(m: { slug: string; filePatterns: string[] }): string {
  if (OVERRIDES[m.slug]) return OVERRIDES[m.slug];
  for (const p of m.filePatterns) {
    if (p.includes("+page.server")) return "src/routes/foo/+page.server.ts";
    if (p.includes("+server")) return "src/routes/api/+server.ts";
    if (p.includes("+layout.server")) return "src/routes/+layout.server.ts";
    if (p.endsWith("AndroidManifest.xml")) return "app/src/main/AndroidManifest.xml";
    if (p.endsWith("Info.plist")) return "ios/Info.plist";
    if (p.endsWith("function.json")) return "fn/function.json";
    if (p.endsWith("config/routes.rb")) return "config/routes.rb";
    if (p.includes("[[...") || p.includes("[...")) return "src/app/api/[[...rest]]/route.ts";
    if (p.includes("(payload)")) return "src/app/(payload)/api/route.ts";
    if (p.includes("graphql/route")) return "src/app/api/graphql/route.ts";
    if (p.includes("(protected)")) return "src/app/(protected)/api/foo/route.ts";
    if (p.includes("(dashboard)")) return "src/app/(dashboard)/api/foo/route.ts";
    if (p.includes("(auth)")) return "src/app/(auth)/api/foo/route.ts";
    if (p.includes("app/api/") && p.includes("route.")) return "src/app/api/foo/route.ts";
    if (p.includes("middleware.")) return "src/middleware.ts";
    if (p.includes("route.")) return "src/app/api/foo/route.ts";
    if (p.includes("app/") && p.includes("page.")) return "src/app/foo/page.tsx";
    if (p.includes("actions.")) return "src/app/actions.ts";
  }
  for (const p of m.filePatterns) {
    const braced = p.match(/\.\{([^}]+)\}/);
    if (braced) return `src/example.${braced[1].split(",")[0].trim()}`;
    const single = p.match(/\*\.([a-zA-Z0-9]+)$/);
    if (single) return `src/example.${single[1]}`;
  }
  return "src/example";
}

const all = createDefaultRegistry().getAll();
if (!noFixtures) {
  fs.rmSync(fixtures, { recursive: true, force: true });
  fs.cpSync(path.join(r1, "fixtures/vulnerable-app"), path.join(fixtures, "vulnerable-app"), {
    recursive: true,
  });
  const poly = path.join(fixtures, "polyglot");
  for (const m of all) {
    const file = path.join(poly, "m", m.slug, samplePath(m));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, (m.examples ?? []).join("\n"));
  }
  fs.writeFileSync(
    path.join(poly, "package.json"),
    JSON.stringify({ dependencies: { express: "^4", next: "15.5.29" } }, null, 2) + "\n",
  );
}

const cases: { name: string; dir: string; all: boolean }[] = [
  { name: "vulnerable-app", dir: "vulnerable-app", all: false },
  { name: "polyglot", dir: "polyglot", all: false },
  { name: "polyglot-all", dir: "polyglot", all: true },
];
for (const a of process.argv.filter((x) => x.startsWith("--extra="))) {
  const dir = path.resolve(a.slice("--extra=".length));
  cases.push({ name: `extra-${path.basename(dir)}`, dir, all: false });
}
const hash = (s: string) => crypto.createHash("sha256").update(s).digest("hex").slice(0, 32);
const vectors: Record<string, unknown> = {};
if (details) fs.mkdirSync(details, { recursive: true });
for (const c of cases) {
  const projectId = `parity-${c.name}`;
  const root = path.resolve(fixtures, c.dir);
  const result = await scan({
    projectId,
    root,
    matcherSlugs: c.all ? all.map((m: any) => m.slug) : undefined,
  });
  const records: Record<string, string> = {};
  const full: Record<string, unknown> = {};
  for (const r of loadAllFileRecords(projectId).sort((a: any, b: any) =>
    a.filePath < b.filePath ? -1 : a.filePath > b.filePath ? 1 : 0,
  )) {
    const tuples = r.candidates.map((x: any) => [x.vulnSlug, x.lineNumbers, x.snippet, x.matchedPattern]);
    records[r.filePath] = hash(JSON.stringify(tuples));
    full[r.filePath] = tuples;
  }
  vectors[c.name] = {
    dir: c.dir,
    all: c.all,
    tags: result.detected.tags,
    activeMatchers: result.activeMatchers,
    skippedMatchers: result.skippedMatchers,
    candidateCount: result.candidateCount,
    languageStats: result.languageStats,
    records,
  };
  if (details) fs.writeFileSync(path.join(details, `${c.name}.json`), JSON.stringify(full, null, 1));
}
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });
for (const [name, v] of Object.entries(vectors)) {
  fs.writeFileSync(path.join(out, `${name}.json`), JSON.stringify(v, null, 1) + "\n");
}
fs.rmSync(dataRoot, { recursive: true, force: true });
console.log(`${cases.length} cases`);
