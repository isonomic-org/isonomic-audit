# Parity

## Data directory (Milestone 0 gate)

`crates/core/tests/r1_data.rs` checks that a data directory written by R1 is
read and rewritten unchanged. Its fixtures come from R1's own data
directory at the pin:

```
pnpm install --frozen-lockfile --ignore-scripts   # in an R1 checkout at the pin
cargo xtask r1-data <R1 checkout>                  # rebuilds the committed fixtures
```

Three stages are kept for twelve records chosen to cover every field the
directory uses:

- `raw`: exactly as R1 wrote them, with names and people replaced by text
  substitution only;
- `rewritten`: after R1's core loaded and wrote every record once;
- `fixed`: after a second R1 pass, R1's fixed point.

The checks:

1. `fixed` is rewritten byte for byte.
2. Each `raw` record rewritten here has the same content as R1's rewrite,
   finding IDs included, and differs from its input by nothing but the IDs.
3. A second rewrite changes nothing.

Known difference: a whole number of 2^53 or more is written with a
different spelling from R1's (same value when read back). No record at the
pin holds one.

The same checks over all 262 records, unchanged:

```
cargo xtask r1-data <R1 checkout> --full
ISONOMIC_AUDIT_R1_DATA=$PWD/target/r1-data-full cargo test -p isonomic-audit-core --test r1_data
```

Allowed differences, each explained:

- R1 puts a backfilled `findingId` last in its finding and moves it first
  on the next pass. This crate puts it first at once. Both layouts are
  R1's.
- One record in R1's directory was last written by something other than R1
  (it escapes non-ASCII characters). It is held to the content check only.

## Scanner (Milestone 1 gate)

Three layers of vectors, each computed by R1's own code at the pin from an
R1 checkout with its packages installed. The tests need no R1 checkout.

1. **Globs** (`crates/scanner/tests/glob_vectors.rs`). Every pattern R1's
   scanner uses, plus edge cases, against a path table, with and without
   dot-file matching. Rebuild: `tsx xtask/r1/glob-vectors.mts <R1> crates/scanner/tests/vectors`.
2. **Matchers** (`crates/scanner/tests/matcher_vectors.rs`). Per matcher, a
   hash of its candidates over a corpus built from every matcher's
   examples at R1's sample paths and at eight other paths. All 198 match.
   Rebuild: `tsx xtask/r1/matcher-vectors.mts <R1> crates/scanner/tests/vectors/matchers.json`.
3. **Whole scans** (`crates/scanner/tests/scan_vectors.rs`). R1's `scan()`
   over the committed fixtures in `fixtures/scan/`: R1's own
   `vulnerable-app` fixture, and a polyglot tree holding every matcher's
   examples at its sample path. The polyglot tree is scanned twice, with
   the default selection (some gates open, most shut) and with every slug
   named. Each case checks detected tech, active and dormant matchers, the
   file count, the language table and every record's candidates.

```
cargo xtask scan-vectors <R1 checkout>      # rebuilds fixtures/scan and the vectors
```

The same check over any real codebase, not committed:

```
cargo xtask scan-vectors <R1 checkout> --extra=<dir>
ISONOMIC_AUDIT_SCAN_VECTORS=$PWD/target/scan-vectors/cases \
  cargo test -p isonomic-audit-scanner --test scan_vectors
```

Run over R1's own checkout at the pin (321 TypeScript files, 280 records)
on 26 Nov 2026: identical.

Allowed differences, none of which the fixtures exercise:

- The data directory ignored in every walk is `.isonomic-audit/data`, not
  R1's own.
- A symlinked directory is never entered, and a symlinked file is kept
  only when its target is inside the root. R1 follows the glob library's
  default.
- Regexes are run by a linear-time engine after translation from
  JavaScript syntax (`crates/scanner/src/jsre.rs`); a pattern the
  translator cannot express exactly is refused at build time, and none of
  the 198 is. Look-behind in R1's patterns is emulated in code, per
  matcher.

Other Milestone 1 checks: every example of every built-in fires; a tree
scanned twice keeps every candidate; every built-in over a pathological
input set stays inside its time budget; 2,000 files scan in under 15 s
(about 1 s in a release build).

## Prompts (Milestone 2 gate, first part)

`crates/agent/tests/prompt.rs` rebuilds the full investigate prompt for
each of R1's eleven committed prompt samples (core, tech highlights scoped
to the batch's languages, the polyglot fallback, slug notes, INFO.md,
promptAppend, the wrapper with the target files and the output contract)
and compares it byte for byte with the prompt R1 builds, after applying
the listed wrapper differences. All eleven match.

The prompt text is data: `crates/agent/prompts/core.md`, `refusal.md`,
`investigate.md`, `highlights/r1-*.json` and `slug-notes/r1-*.json` are
extracted from R1 at the pin; the cases in
`crates/agent/tests/fixtures/prompt-samples/` are R1's scenarios and the
prompts R1 builds from them, each checked against the sample R1 commits.

```
cargo xtask prompts <R1 checkout>
```

Wrapper differences (`crates/agent/prompts/wrapper-differences.json`):

| R1 | Ours | Why |
|---|---|---|
| using the Read tool | using the read_file tool | The agent's file reader is `read_file` |

Ours only: `highlights/isonomic.json` (Rust, GPUI, Solidity). None of R1's
scenarios carries those tags, so the samples are unaffected.

## Answer parsing (Milestone 2)

The tolerant JSON repair R1 runs on an answer strict parsing refuses is a
dependency of R1 (R1-D1 in `THIRD_PARTY_NOTICES.md`). It is ported line
for line on UTF-16 code units. `crates/agent/tests/repair_vectors.rs`
checks 36 hand cases verbatim and 20,000 seeded mutations of typical
answers by chunk hash against the original at the version R1 pins. All
match.

```
cargo xtask repair-vectors <R1 checkout>
```

R1's parser, field-repair and refusal tests are ported in
`crates/agent/tests/parse.rs`, with a fuzz test that no input panics.
Validation messages for invalid findings are ours, not the schema
library's; they name the same field.

## Revalidation prompts (Milestone 3)

`crates/agent/tests/revalidate_prompt.rs` rebuilds, for each of four
scenarios in `crates/agent/tests/fixtures/revalidate-samples/` (one file;
two files with INFO.md; a finding already revalidated; `--force`), the
revalidation prompt, the expected-finding list with aliases, the JSON
repair turn and the first id-repair turn, and compares each byte for byte
with what R1 builds at the pin. All four match. The text is extracted
into `crates/agent/prompts/revalidate/` by `cargo xtask prompts`.
`crates/agent/tests/reconcile.rs` ports R1's `reconcile.test.ts`.

## Triage prompt (Milestone 3)

R1 builds the triage prompt inline in `triage()`. `xtask/r1/triage-prompt.mts`
takes its two template expressions from the source at the pin, writes
`crates/agent/prompts/triage.md`, and evaluates them on three scenarios
(one finding; two with INFO.md; INFO.md over R1's 2,000-character cut).
`crates/agent/tests/triage.rs` matches all three byte for byte.

## Output (Milestone 3)

`cargo xtask report-samples <R1 checkout>` runs R1's `report`, `export`
and `metrics` at the pin, with the clock held, over a fixed data directory
of two projects (`crates/report/tests/fixtures/report-samples/input`:
every verdict, triage priorities, ownership with a team, on-call and
manager, wave markers, a GitHub URL, a pending file). It records
`report.json`, `report.md` (whole project and one run), eight export
filter cases as JSON, an md-dir tree swept of a stale file, and the
metrics tables with their colour codes. `crates/report/tests/parity.rs`
reproduces each of them exactly; JSON is compared as text as well as by
value. SARIF has no R1 counterpart and is checked for the 2.1.0 schema's
required members in `crates/report/tests/sarif.rs`.
