// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Parity vectors for the built-in matchers, computed by R1 at the pin.
// Usage: tsx matcher-vectors.mts <R1 checkout> <out.json> [<details dir>]
//
// For every matcher M the corpus is, in order:
//   1. each matcher's examples joined by "\n", at samplePath(M);
//   2. each of M's own examples, at samplePath(M);
//   3. every example of every matcher joined by "\n", at each ALT path.
// Each run's candidates become [slug, lines, snippet, pattern] tuples; the
// vector is sha256 over JSON.stringify of the list of runs. The Rust test
// (crates/scanner/tests/matcher_vectors.rs) builds the same corpus.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const [r1, out, details] = process.argv.slice(2);
const { createDefaultRegistry } = await import(`${r1}/packages/scanner/src/matchers/index.ts`);

export const ALT = [
  "SAMPLE",
  "src/a.test.ts",
  "node_modules/x/index.js",
  "vendor/a.go",
  "src/app/api/foo/route.ts",
  "pkg/x_test.go",
  "tests/test_a.py",
  "src/main.rs",
];

const OVERRIDES: Record<string, string> = {
  "framework-untrusted-fetch": "packages/next/src/server/example.ts",
  "framework-image-optimizer": "packages/next/src/server/image-optimizer.ts",
  "framework-edge-sandbox": "packages/next/src/server/web/sandbox/example.ts",
  "framework-server-action": "packages/next/src/server/app-render/action-handler.ts",
  "cron-secret-check": "src/app/api/cron/route.ts",
};

// Port of R1's matcher-examples.test.ts sampleFilePath.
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
const joined = all.map((m: any) => (m.examples ?? []).join("\n"));
const mixed = joined.join("\n");
const vectors: Record<string, string> = {};
if (details) fs.mkdirSync(details, { recursive: true });
for (const m of all) {
  const sample = samplePath(m);
  const runs: [string, string][] = [];
  for (const doc of joined) runs.push([doc, sample]);
  for (const ex of m.examples ?? []) runs.push([ex, sample]);
  for (const alt of ALT) runs.push([mixed, alt === "SAMPLE" ? sample : alt]);
  const results = runs.map(([doc, p]) =>
    m.match(doc, p).map((c: any) => [c.vulnSlug, c.lineNumbers, c.snippet, c.matchedPattern]),
  );
  const text = JSON.stringify(results);
  vectors[m.slug] = crypto.createHash("sha256").update(text).digest("hex").slice(0, 32);
  if (details) fs.writeFileSync(path.join(details, `${m.slug}.json`), text);
}
fs.writeFileSync(out, JSON.stringify(vectors, null, 1) + "\n");
console.log(`${Object.keys(vectors).length} matchers`);
