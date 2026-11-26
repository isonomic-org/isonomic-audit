// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later
//
// Generates the Rust port of R1's built-in matchers at the pin.
// Usage: tsx gen-matchers.mts <R1 checkout> <out dir> [--force]
//
// Metadata (slug, description, tier, file patterns, gates, examples) is
// read from the live matcher objects, so it is exact. A matcher whose
// match() is only path or content guards followed by `return
// regexMatcher(...)` is translated whole. Any other matcher gets its
// metadata and a body that fails to compile until it is ported by hand.
// Existing files are kept unless --force is given; hand ports are never
// overwritten.
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const [r1, outDir, ...flags] = process.argv.slice(2);
const force = flags.includes("--force");
const req = createRequire(`${r1}/packages/scanner/package.json`);
const ts = createRequire(`${r1}/package.json`)("typescript");
const mdir = `${r1}/packages/scanner/src/matchers`;
const { createDefaultRegistry } = await import(`${mdir}/index.ts`);

const ordered = createDefaultRegistry().getAll();
const fileOf = new Map<object, string>();
for (const f of fs.readdirSync(mdir).sort()) {
  if (!f.endsWith(".ts") || f === "index.ts" || f === "utils.ts") continue;
  const mod = await import(`${mdir}/${f}`);
  for (const v of Object.values(mod)) if (v && typeof v === "object" && "slug" in v) fileOf.set(v, f);
}

const snake = (stem: string) => stem.replaceAll("-", "_");
const pascal = (stem: string) =>
  stem.split("-").map((p) => p.charAt(0).toUpperCase() + p.slice(1)).join("");

function rustStr(s: string): string {
  let o = '"';
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (ch === "\\") o += "\\\\";
    else if (ch === '"') o += '\\"';
    else if (ch === "\n") o += "\\n";
    else if (ch === "\r") o += "\\r";
    else if (ch === "\t") o += "\\t";
    else if (c < 0x20 || c === 0x7f) o += `\\u{${c.toString(16)}}`;
    else o += ch;
  }
  return o + '"';
}
function rawStr(s: string): string {
  let hashes = "";
  while (s.includes('"' + hashes)) hashes += "#";
  return `r${hashes}"${s}"${hashes}`;
}

class Manual extends Error {}

/** Evaluates module-level constant initialisers in order. */
function moduleConsts(sf: any): Map<string, any> {
  const env = new Map<string, any>();
  for (const st of sf.statements) {
    if (!ts.isVariableStatement(st)) continue;
    for (const d of st.declarationList.declarations) {
      if (!d.initializer || !ts.isIdentifier(d.name)) continue;
      const name = d.name.text;
      const text = d.initializer.getText(sf);
      if (/MatcherPlugin|match\s*\(/.test(st.getText(sf)) && ts.isObjectLiteralExpression(d.initializer)) continue;
      try {
        const keys = [...env.keys()];
        // biome-ignore lint: generator only
        const v = new Function(...keys, `return (${text});`)(...keys.map((k) => env.get(k)));
        env.set(name, v);
      } catch {
        // not a constant
      }
    }
  }
  return env;
}

function regexOf(node: any, sf: any, env: Map<string, any>): RegExp {
  if (ts.isRegularExpressionLiteral(node)) {
    const t = node.text;
    const i = t.lastIndexOf("/");
    return new RegExp(t.slice(1, i), t.slice(i + 1));
  }
  const keys = [...env.keys()];
  try {
    const v = new Function(...keys, `return (${node.getText(sf)});`)(...keys.map((k) => env.get(k)));
    if (v instanceof RegExp) return v;
  } catch {}
  throw new Manual(`regex ${node.getText(sf)}`);
}

function jre(re: RegExp): string {
  const f = re.flags.replace("g", "");
  return f ? `jre!(${rawStr(re.source)}, ${rustStr(f)})` : `jre!(${rawStr(re.source)})`;
}

function cond(node: any, sf: any, env: Map<string, any>, vars: Record<string, string>): string {
  if (ts.isParenthesizedExpression(node)) return `(${cond(node.expression, sf, env, vars)})`;
  if (ts.isPrefixUnaryExpression(node) && node.operator === ts.SyntaxKind.ExclamationToken)
    return `!${cond(node.operand, sf, env, vars)}`;
  if (ts.isBinaryExpression(node)) {
    const op = node.operatorToken.kind;
    const o = op === ts.SyntaxKind.AmpersandAmpersandToken ? "&&" : op === ts.SyntaxKind.BarBarToken ? "||" : null;
    if (!o) throw new Manual("binary");
    return `${cond(node.left, sf, env, vars)} ${o} ${cond(node.right, sf, env, vars)}`;
  }
  if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
    const name = node.expression.name.text;
    const target = node.expression.expression;
    const arg = node.arguments[0];
    const v = (n: any) => {
      if (ts.isIdentifier(n) && vars[n.text]) return vars[n.text];
      throw new Manual(`var ${n.getText(sf)}`);
    };
    if (name === "test" && node.arguments.length === 1) return `${jre(regexOf(target, sf, env))}.is_match(${v(arg)})`;
    if (["includes", "endsWith", "startsWith"].includes(name) && node.arguments.length === 1 && ts.isStringLiteral(arg)) {
      const m = name === "includes" ? "contains" : name === "endsWith" ? "ends_with" : "starts_with";
      return `${v(target)}.${m}(${rustStr(arg.text)})`;
    }
    if (name === "some" && ts.isArrayLiteralExpression(target) && node.arguments.length === 1) {
      const fn = arg;
      if (!ts.isArrowFunction(fn) || fn.parameters.length !== 1 || !ts.isCallExpression(fn.body)) throw new Manual("some");
      const p = fn.parameters[0].name.getText(sf);
      const body = fn.body;
      if (!ts.isPropertyAccessExpression(body.expression) || body.expression.name.text !== "test" ||
        body.expression.expression.getText(sf) !== p) throw new Manual("some body");
      const res = target.elements.map((e: any) => jre(regexOf(e, sf, env)));
      return `[${res.join(", ")}].iter().any(|re| re.is_match(${v(body.arguments[0])}))`;
    }
  }
  throw new Manual(`cond ${node.getText(sf)}`);
}

function translateBody(method: any, sf: any, env: Map<string, any>, slug: string): string {
  const params = method.parameters.map((p: any) => p.name.getText(sf));
  const vars: Record<string, string> = {};
  if (params[0]) vars[params[0]] = "content";
  if (params[1]) vars[params[1]] = "file_path";
  const out: string[] = [];
  const stmts = method.body.statements;
  for (let i = 0; i < stmts.length; i++) {
    const st = stmts[i];
    const last = i === stmts.length - 1;
    if (!last && ts.isIfStatement(st) && !st.elseStatement) {
      const then = ts.isBlock(st.thenStatement) && st.thenStatement.statements.length === 1
        ? st.thenStatement.statements[0] : st.thenStatement;
      if (!ts.isReturnStatement(then) || !then.expression || !ts.isArrayLiteralExpression(then.expression) ||
        then.expression.elements.length !== 0) throw new Manual("if");
      out.push(`        if ${cond(st.expression, sf, env, vars)} {\n            return Vec::new();\n        }`);
      continue;
    }
    if (last && ts.isReturnStatement(st) && st.expression && ts.isCallExpression(st.expression) &&
      st.expression.expression.getText(sf) === "regexMatcher") {
      const [s, pats, c] = st.expression.arguments;
      if (!ts.isStringLiteral(s) || s.text !== slug) throw new Manual("slug arg");
      if (!ts.isIdentifier(c) || vars[c.text] !== "content") throw new Manual("content arg");
      let arr = pats;
      if (ts.isIdentifier(arr)) {
        const decl = sf.statements.flatMap((x: any) => ts.isVariableStatement(x) ? x.declarationList.declarations : [])
          .find((d: any) => d.name.getText(sf) === arr.text);
        arr = decl?.initializer;
        while (arr && (ts.isAsExpression(arr) || ts.isSatisfiesExpression?.(arr))) arr = arr.expression;
      }
      if (!arr || !ts.isArrayLiteralExpression(arr)) throw new Manual("patterns");
      const items = arr.elements.map((e: any) => {
        if (!ts.isObjectLiteralExpression(e)) throw new Manual("pattern item");
        let re: RegExp | undefined;
        let label: string | undefined;
        for (const p of e.properties) {
          if (!ts.isPropertyAssignment(p)) throw new Manual("prop");
          const k = p.name.getText(sf);
          if (k === "regex") re = regexOf(p.initializer, sf, env);
          else if (k === "label") {
            const keys = [...env.keys()];
            label = new Function(...keys, `return (${p.initializer.getText(sf)});`)(...keys.map((k2) => env.get(k2)));
          } else throw new Manual(`key ${k}`);
        }
        if (!re || typeof label !== "string") throw new Manual("item");
        return `                (${jre(re)}, ${rustStr(label)}),`;
      });
      out.push(`        regex_matcher(\n            ${rustStr(slug)},\n            &[\n${items.join("\n")}\n            ],\n            content,\n        )`);
      continue;
    }
    throw new Manual(`statement ${st.getText(sf).slice(0, 40)}`);
  }
  return out.join("\n");
}

function findMatch(sf: any): any {
  let found: any;
  const visit = (n: any) => {
    if (ts.isMethodDeclaration(n) && n.name.getText(sf) === "match") found = n;
    else if (ts.isPropertyAssignment(n) && n.name.getText(sf) === "match" &&
      (ts.isArrowFunction(n.initializer) || ts.isFunctionExpression(n.initializer))) found = n.initializer;
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return found;
}

const tier: Record<string, string> = { precise: "Precise", normal: "Normal", noisy: "Noisy" };
const mods: string[] = [];
const report = { auto: [] as string[], manual: [] as string[] };
fs.mkdirSync(outDir, { recursive: true });
for (const m of ordered) {
  const file = fileOf.get(m);
  if (!file) throw new Error(`no file for ${m.slug}`);
  const stem = file.replace(/\.ts$/, "");
  const mod = snake(stem);
  mods.push(`${mod}::${pascal(stem)}`);
  const target = path.join(outDir, `${mod}.rs`);
  const src = fs.readFileSync(`${mdir}/${file}`, "utf-8");
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true);
  const env = moduleConsts(sf);
  let body: string;
  let kind = "auto";
  try {
    body = translateBody(findMatch(sf), sf, env, m.slug);
  } catch (e) {
    if (!(e instanceof Manual)) throw e;
    kind = "manual";
    body = `        // PORT-PENDING: ${(e as Error).message.replaceAll("\n", " ")}\n        let _ = (content, file_path);\n        Vec::new()`;
  }
  report[kind as "auto" | "manual"].push(stem);
  if (fs.existsSync(target) && !force) continue;
  if (fs.existsSync(target) && !fs.readFileSync(target, "utf-8").includes("// generated")) continue;
  const gate = m.requires
    ? `    fn requires(&self) -> Option<&MatcherGate> {
        static GATE: MatcherGate = MatcherGate {
            tech: &[${(m.requires.tech ?? []).map(rustStr).join(", ")}],
            sentinel_files: &[${(m.requires.sentinelFiles ?? []).map(rustStr).join(", ")}],
            sentinel_contains: ${m.requires.sentinelContains ? "Some(sentinel_contains)" : "None"},
        };
        Some(&GATE)
    }
`
    : "";
  const examples = (m.examples ?? []).map((e: string) => `            ${rustStr(e)},`).join("\n");
  const text = `// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! Port of R1 \`packages/scanner/src/matchers/${file}\`.${kind === "auto" ? "\n// generated" : ""}

use crate::prelude::*;

pub struct ${pascal(stem)};

impl Matcher for ${pascal(stem)} {
    fn slug(&self) -> &str {
        ${rustStr(m.slug)}
    }

    fn description(&self) -> &str {
        ${rustStr(m.description)}
    }

    fn noise_tier(&self) -> NoiseTier {
        NoiseTier::${tier[m.noiseTier ?? "normal"]}
    }

    fn file_patterns(&self) -> &[&str] {
        &[${m.filePatterns.map(rustStr).join(", ")}]
    }

${gate}    fn examples(&self) -> &[&str] {
        &[
${examples}
        ]
    }

    fn matches(&self, content: &str, ${body.includes("file_path") ? "file_path" : "_file_path"}: &str) -> Vec<CandidateMatch> {
${body}
    }
}
`;
  fs.writeFileSync(target, text);
}

const modRs = `// Copyright 2026 Anud Inc.
// SPDX-License-Identifier: GPL-3.0-or-later

//! R1's 198 built-in matchers, one module each, in R1's registration order.
// generated by xtask/r1/gen-matchers.mts

${mods.map((m) => `mod ${m.split("::")[0]};`).sort().join("\n")}

use std::sync::Arc;

use isonomic_audit_core::registry::Matcher;

/// Every R1 built-in, in registration order.
pub fn all() -> Vec<Arc<dyn Matcher>> {
    vec![
${mods.map((m) => `        Arc::new(${m}),`).join("\n")}
    ]
}
`;
fs.writeFileSync(path.join(outDir, "mod.rs"), modRs);
console.log(JSON.stringify({ auto: report.auto.length, manual: report.manual }, null, 1));
