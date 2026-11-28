// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Runs R1's report, export and metrics commands at the pin over a fixed
// data directory and records what they write.
// Usage: tsx report-samples.mts <R1 checkout> <samples dir>
//
// <samples dir>/input is copied to a scratch data root; the clock is held
// at NOW. Outputs land in <samples dir>/expected: report.json, report.md,
// export.json (JSON on stdout), export-<case>.json for filter cases,
// md-dir/ (the md-dir tree), metrics.txt (stdout, colour codes kept).
// Checked by crates/report/tests/parity.rs.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const [r1, samples] = process.argv.slice(2).map((a) => path.resolve(a));
const NOW = Date.parse("2026-11-10T12:00:00.000Z");
const RealDate = Date;
class FixedDate extends RealDate {
  constructor(...a: unknown[]) {
    // @ts-ignore
    super(...(a.length ? a : [NOW]));
  }
  static now() {
    return NOW;
  }
}
// @ts-ignore
globalThis.Date = FixedDate;

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "r1-report-"));
const data = path.join(scratch, "data");
fs.cpSync(path.join(samples, "input"), data, { recursive: true });
// R1's CLI package: the one that holds the commands; its name prefixes the data-root variable.
const cli = fs
  .readdirSync(`${r1}/packages`)
  .find((d) => fs.existsSync(`${r1}/packages/${d}/src/commands/report.ts`));
if (!cli) throw new Error("R1's CLI package was not found");
process.env[`${cli.toUpperCase()}_DATA_ROOT`] = data;
process.chdir(scratch);

const out = path.join(samples, "expected");
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

async function capture(fn: () => unknown): Promise<{ stdout: string; log: string }> {
  let stdout = "";
  let log = "";
  const write = process.stdout.write.bind(process.stdout);
  const origLog = console.log;
  const origErr = console.error;
  // @ts-ignore
  process.stdout.write = (c: string) => ((stdout += c), true);
  console.log = (...a: unknown[]) => void (log += a.join(" ") + "\n");
  console.error = (...a: unknown[]) => void (log += a.join(" ") + "\n");
  try {
    await fn();
  } finally {
    process.stdout.write = write;
    console.log = origLog;
    console.error = origErr;
  }
  return { stdout, log };
}

const { reportCommand } = await import(`${r1}/packages/${cli}/src/commands/report.ts`);
const { exportCommand } = await import(`${r1}/packages/${cli}/src/commands/export.ts`);
const { metricsCommand } = await import(`${r1}/packages/${cli}/src/commands/metrics.ts`);

await capture(() => reportCommand({ projectId: "alpha" }));
fs.copyFileSync(path.join(data, "alpha/reports/report.json"), path.join(out, "report.json"));
fs.copyFileSync(path.join(data, "alpha/reports/report.md"), path.join(out, "report.md"));
await capture(() => reportCommand({ projectId: "alpha", runId: "run-2" }));
fs.copyFileSync(path.join(data, "alpha/reports/report-run-2.md"), path.join(out, "report-run-2.md"));

const cases: Record<string, Record<string, unknown>> = {
  all: {},
  "min-high": { minSeverity: "HIGH" },
  "include-resolved": { includeResolved: true },
  "true-positive": { onlyTruePositive: true },
  "only-slugs": { onlySlugs: "ssrf,xss", includeResolved: true },
  "require-owner": { requireOwner: true, projectId: "alpha,beta" },
  since: { since: "2026-11-04T00:00:00.000Z" },
  marker: { onlyMarker: "2" },
};
for (const [name, opts] of Object.entries(cases)) {
  const r = await capture(() => exportCommand({ format: "json", ...opts }));
  fs.writeFileSync(path.join(out, `export-${name}.json`), r.stdout);
}
const md = path.join(scratch, "md");
fs.mkdirSync(path.join(md, "LOW"), { recursive: true });
fs.writeFileSync(path.join(md, "LOW", "stale.md"), "old\n");
fs.writeFileSync(path.join(md, "keep.txt"), "not ours\n");
await capture(() => exportCommand({ format: "md-dir", out: md, includeResolved: true }));
fs.cpSync(md, path.join(out, "md-dir"), { recursive: true });

const m = await capture(() => metricsCommand({}));
fs.writeFileSync(path.join(out, "metrics.txt"), m.log);
const m2 = await capture(() => metricsCommand({ projectId: "alpha", minSeverity: "HIGH" }));
fs.writeFileSync(path.join(out, "metrics-alpha-high.txt"), m2.log);
fs.rmSync(scratch, { recursive: true, force: true });
console.log(`wrote ${out}`);
