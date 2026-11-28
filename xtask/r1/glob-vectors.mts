// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Computes glob vectors with R1's own matcher at the pin.
// Usage: tsx glob-vectors.mts <R1 checkout> <out dir>
// Writes glob-dot.json and glob-nodot.json: [pattern, hex bits per path].
import { writeFileSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { projectName } from "./notices.mts";

const [r1, out] = process.argv.slice(2);
const req = createRequire(`${r1}/packages/scanner/package.json`);
const globLib = projectName("R1-D2");
const match = req(globLib)[globLib];
const { createDefaultRegistry, IGNORE_DIRS } = await import(`${r1}/packages/scanner/src/index.ts`);

const patterns = new Set<string>();
for (const m of createDefaultRegistry().getAll()) {
  for (const p of m.filePatterns) patterns.add(p);
  for (const p of m.requires?.sentinelFiles ?? []) patterns.add(p);
}
// R1 ignores its own data directory; the port ignores ours in its place.
const own = `.${projectName("R1")}/`;
for (const p of IGNORE_DIRS) patterns.add(p.replace(own, ".isonomic-audit/"));
for (const p of [
  "*", ".*", "*.*", "?", "??.js", "a/**", "**", "**/*", "a/**/b", "**/a/**/b/**", "a/*/b",
  "[abc]", "[!a]x", "[^a]x", "[a-c]?", "[[:alpha:]]*", "x[", "\\*a", "a\\[b]", "@(a|b).js",
  "+(a|b).js", "?(a).js", "*(a|b)c", "a{b,c{d,e}}", "{a..c}", "{01..3}", "a{,b}", "{x}",
  ".env*", ".github/workflows/*.{yml,yaml}", "**/.github/**", "a//b", "*.[jt]s", "[.]x",
]) patterns.add(p);

const paths = [
  "a", "a/", "b.ts", ".b.ts", "a/b.ts", ".a/b.ts", "a/.b.ts", "x/y/z.tsx", "a.d.ts", "src/app.test.ts",
  "node_modules/x.js", "a/node_modules/b/c.js", "src/test", "src/test/", "test/x.py", "tests/a/b.rb",
  "README.md", "docs/a.mdx", "app/api/route.ts", "src/app/api/foo/route.ts", "app/(auth)/route.ts",
  "app/x/(protected)/y/route.tsx", "a/s/b.ts", "a/[...slug]/b.ts", "x/r]/route.ts", "a/(payload)/b.tsx",
  "src/routes/+page.server.ts", "src/+server.js", ".github/workflows/ci.yml", ".github/workflows/a.yaml",
  ".env", ".env.local", "a/.env", ".", "..", "a/./b", "b", "c", "ab", "x", "ax", "bx", "cx", "*a", "a[b]",
  "a.js", "b.js", "ab.js", "aabc", "c", "abd", "ace", "01", "1", "a.ts", "a.js", "Dockerfile",
  "composer.json", "artisan", "main.go", "x_test.go", "lib.rs", "target/debug/x.rs", "app.py",
  "config/routes.rb", "a.tf", "init.lua", "Main.java", "A.cs", "x.php", "dist/x.js", "build/a",
  "fixtures/a.json", "a/fixtures/b.ts", "content/docs/a.ts", "jest-setup.ts", ".turbo/x", "coverage/y",
  ".x", "..x", "x.", "app/api/[[...rest]]/route.ts", "deep/a/b/c/d.ts",
];

const hex = (bits: string) => {
  let h = "";
  for (let i = 0; i < bits.length; i += 4) h += parseInt(bits.slice(i, i + 4).padEnd(4, "0"), 2).toString(16);
  return h;
};
for (const dot of [false, true]) {
  const cases: [string, string][] = [];
  for (const p of patterns) {
    let bits = "";
    for (const f of paths) bits += match(f, p, { dot, nocomment: true, nonegate: true }) ? "1" : "0";
    cases.push([p, hex(bits)]);
  }
  const name = dot ? "glob-dot.json" : "glob-nodot.json";
  writeFileSync(path.join(out, name), JSON.stringify({ paths, cases }) + "\n");
}
