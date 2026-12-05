# Status

Newest first.

## 2026-12-05: Architecture review

- `docs/architecture-review.md`: a read-through of the workspace at
  `a69532f` with its structure, the invariants that hold (rules 2, 4, 5
  and 12), structural pressure points, a QA plan and issues ranked by
  severity. It belongs in the research repository's audit area, which was
  not reachable from the review host.
- Main issues: CI reads `audit.toml` from the pull request head, so
  `ai.baseUrl` and matcher excludes are steered by the audited change;
  no action is pinned to a SHA; a macOS leg on dispatch and schedule;
  budget and stop logic in three copies, with the cost limit not enforced
  inside a batch; no whole-prompt size budget; serial lens passes.
- Nine small, behaviour-preserving optimizations planned as one pull
  request each (section 6.1), and the larger work that needs its own
  design (section 6.2). Track B3 is not touched.
- No code change. The oldest B2 entries moved to `docs/status-earlier.md`
  to keep this file under the size limit.

## 2026-11-29: C5's threat profiles (issue #38)

- C5's eight protocol threat profiles (lending, DEX/AMM, vault,
  stablecoin, derivatives, liquid staking, bridge, governance) are tech
  highlights after the Solidity and L2 ones, ported by
  `xtask/c5/lenses.py` with four lines' outside names described.
- `[sol] profiles` names them, ranked, checked against
  `crates/core/data/threat-profiles.json`; otherwise they are detected
  from the names the run's Solidity declares (C1's syntax tree, in a
  worker process; tests, mocks, interfaces, imports and libraries left
  out; capped and jailed), two signals with one strong per type.
- Inside R1's section budget the profiles give way first: secondaries
  cut to their first checks, then dropped, then the primary, before R1's
  fallback. Analyses whose prompt carried them record `threatProfiles`.
- `PROMPT_VERSION` is `r1-895e0bc6.isonomic-9`.
- Tests: `crates/core/src/profiles.rs`, `crates/core/src/config.rs`,
  `crates/sol/tests/declared.rs` (each type, hybrid ranking, generic
  names, exclusions, parse failure, jail, caps),
  `crates/agent/tests/threat_profiles.rs` (placement, scoping, budget
  plans, fallback, snapshots in `tests/fixtures/threat-profiles/`),
  `crates/pipeline/tests/threat_profiles.rs`, `crates/cli/tests/process.rs`
  and `sol_entry_points_worker.rs` (the worker).
- Not done: C5's temporal and composability threats; types C5 has no
  profile for (NFT, token sale).

## 2026-11-29: L2 highlights from C9 and `[sol] chains` (issue #44)

- C9's multichain checklist becomes the L2 tech highlight: eight common
  bullets (block time and production, sequencer uptime for price reads,
  per-chain addresses and tokens, modified opcodes and precompiles,
  `PUSH0`, address aliasing, cross-chain messages, cheap gas) and two or
  three per chain family C9 tells apart. Ours, written from C9's text by
  `xtask/c9/highlights.py`, pinned by SHA-256; model-checked only.
- `[sol] chains` in `audit.toml` selects the notes, checked against the
  table in `crates/core/data/l2-chains.json` (an unknown name is a config
  error; `l2` for an unlisted L2). Without it, the chains the project's
  `foundry.toml` files name (endpoint and explorer key names, camelCase
  split, at the top and per profile; chain IDs and names; jailed, capped,
  a parse failure names nothing; at most 256 directories looked up).
  Only an L1, or nothing: no highlight.
- The highlight follows the Solidity one in Solidity batches only, inside
  R1's size cap and fallback; the analyses whose prompt carried it record
  `l2Chains` in `modelConfig`. `docs/solidity.md`, "L2 highlights".
- `PROMPT_VERSION` is `r1-895e0bc6.isonomic-8`.
- Tests: `crates/core/src/chains.rs`, `crates/core/src/config.rs`,
  `crates/sol/src/chains.rs` (foundry.toml keys, profiles, camelCase,
  nested projects, libraries, jail, caps),
  `crates/agent/tests/l2_highlight.rs` (selection, scoping, size cap
  and fallback, data against the catalogue, snapshots in
  `tests/fixtures/l2-highlights/`), `crates/pipeline/tests/l2_chains.rs`
  (config, `foundry.toml`, precedence, none, `l2Chains` only where the
  notes went, lens passes included), and the CLI from `audit.toml` to
  the prompt, standard and direct mode.

## 2026-11-29: Code-maturity readiness report (issue #46)

- `report --maturity` writes `reports/maturity.md` and `maturity.json`
  for a project tagged `solidity` (refused otherwise): C6's nine
  code-maturity categories, rating scale and rules (adapted by hand,
  `prompts/lenses/c6/code-maturity.md`), filled in from the store and one
  model pass. A document for the external auditors, never a gate.
- Deterministic: findings by severity, verdict and slug (each slug hinted
  to a category), runs, the last scan's matchers and analyzers, lenses
  run, entry points as `sol_entry_points` lists them (outside tests and
  `lib/`), test files, fuzz and invariant functions, CI workflows and
  documents.
- Model: one pass with the investigator's read-only tools rates each
  category with justification, evidence and gaps. Facts capped at 12 KiB
  in the prompt, the answer at 48 KiB; the answer is checked against the
  categories and the scale, keeping what is usable; an unusable one is
  dumped in the debug directory (at most 256 KiB, the only file written
  under the project's data) and the facts are still written. Budgets:
  tokens and cost wind the pass down to its final answer, duration and
  Ctrl-C stop it; a spent budget stops it before it starts. What the pass
  spent is reported however it ended; a cost limit the API cannot price
  is warned about and noted. Every value in the Markdown is escaped; the
  two documents are replaced together.
- Hand-run: refused when `CI` or `GITHUB_ACTIONS` is set, unless
  `--allow-ci`. Exit 1 only when the pass gave no usable answer; ratings
  never change the exit code.
- `PROMPT_VERSION` is `r1-895e0bc6.isonomic-7`.
- Tests: `crates/pipeline/tests/maturity.rs` (stub model: refusal,
  facts, rated, salvaged and refused answers, budgets, cancel, quota,
  prompt and report snapshots) and `crates/cli/tests/maturity.rs` (fake
  server: refusals, CI, tool turn, token budget, duration stop).

## 2026-11-29: Variant analysis after revalidation (issue #43)

- When `revalidate` confirms a finding of a hand-run audit (a full
  `process` run), one follow-up pass with the investigator's tools looks
  for the same root cause across the project's files of that language
  (C6's variant analysis, adapted by hand). Never for findings of a run
  over a diff or listed files, nor under a `process` run's ID; the CLI
  default is none when `CI` or `GITHUB_ACTIONS` is set, so the pull
  request job runs none.
- One pass per root cause (language and slug, plus title for `other`; no
  pass for a file of no known language), most severe first, at most
  `--max-variant-passes` (default 5); budgets, stop and cancel checked
  before each, cost in the run's totals; at most 10 findings a pass,
  identical ones merged. Variants are revalidated in the same run and
  never get a pass of their own; a resumed run does not repeat a pass.
  A store error in the phase is a warning, not a failed run.
  Provenance is in the analysis entries' `modelConfig` (`variantOf`,
  `variantOfFile`, `variantFindings`); no schema change.
- `PROMPT_VERSION` was `r1-895e0bc6.isonomic-6`.
- Tests: `crates/pipeline/tests/variants.rs` (stub model: hand-run gate,
  one pass per root cause, one level, cap, budget, quota, cancel, the
  variants revalidated, provenance) and the prompt snapshot.

## 2026-11-29: Context pass, units, spec-compliance and differential-review lenses (issue #42)

- Before the lens passes, each Solidity file that gets one has a context
  pass (C6's context building): one tool-less turn writing what each
  function assumes and guarantees, put ahead of every lens over the file.
  It is cached in `data/<id>/context/`, keyed by the file's SHA-256 and
  `PROMPT_VERSION`, so reruns over unchanged files reuse it.
- Three C6 lenses: `sol-units-decimals` (dimensional analysis), on every
  Solidity file; `sol-spec-compliance`, only when `audit.toml` lists
  `specDocs` (read through the root jail, capped); and
  `sol-differential-review`, only on changed contracts of a diff run,
  with a static, bounded blast radius (changed functions, call sites,
  tests) and what it misses. `docs/lenses.md` holds the lens rows.
- `PROMPT_VERSION` is `r1-895e0bc6.isonomic-5`.
- Tests: stub model runs for cache hit, miss and invalidation (edit and
  prompt version), context failures and quota, size cap, cancellation,
  spec-doc gating, the differential lens only in PR mode on the changed
  contract; prompt snapshots; the outline, diff parser and name search.

## 2026-11-29: Solidity slug catalogue with SC labels (issue #40)

- C7's 38 vulnerability classes are Solidity slugs (`sol-<class>`) with
  one-line notes in R1's slug-notes format, listed in every Solidity lens
  after the shared rules (`xtask/c7/slugs.py` writes and checks them).
  The architecture counts 39 classes; C7 has 38 at the pin.
- Each slug carries an SC label, SC01 to SC10 (identifiers only), shown
  in `report.md`, as an export label and in SARIF (rule tag and
  `scLabel`); `docs/slugs.md` gives the mapping and its reasons.
- `PROMPT_VERSION` is `r1-895e0bc6.isonomic-4`.
- Tests: the catalogue's shape and labels, every slug noted and labelled,
  no collision with R1's or the analyzer's slugs, the lens list, the docs
  table, and the label in the report, export and SARIF.

## 2026-11-29: Rust lenses, judges, key-material and token-integration lenses (issue #39)

- C6's fifteen Rust review clusters are built-in lenses (`rs-*`), with
  the zeroization and constant-time lenses for key material, on Rust
  files of crates tagged `rust-chain` only (`xtask/c6/lenses.py` writes
  and checks them). Gated clusters run only where the crate's code has
  what they need (unsafe, FFI, concurrency, async, packed layouts,
  filesystem).
- The token-integration lens runs on Solidity files that call ERC-20
  functions on another contract; the check is bounded (linear in the
  file) and crate facts are worked out off the async workers.
- Revalidation batches with Rust findings get C6's dedup and
  false-positive and severity judges mapped onto R1's verdicts.
- `PROMPT_VERSION` is `r1-895e0bc6.isonomic-3`. C6 is CC BY-SA 4.0; its
  notice and licence are in `THIRD_PARTY_NOTICES.md` and `licenses/`.
- Tests: lens selection by crate, capability and ERC-20 call, the lens
  prompt snapshots (long ones in parts), the Rust revalidation prompt.

## 2026-11-29: Solidity lenses, revalidation gates and sol_entry_points (issue #38, part 1)

- C5's twelve attack lenses with its shared rules are the built-in lens
  catalog, for Solidity files (`xtask/c5/lenses.py` writes and checks
  them). `PROMPT_VERSION` is `r1-895e0bc6.isonomic-2`.
- `sol_entry_points(path)`: the agent's eighth tool, C5's entry-point
  listing on C1's syntax tree, parsed in a process of its own.
- Revalidation batches with Solidity findings get C5's four gates and
  dedup rules mapped onto R1's verdicts.
- Tests: the entry-point listing against C5's output, the tool's jail,
  the worker, lens prompt snapshots, the Solidity revalidation prompt,
  and the hostile-contract lens pass (section 9).
- Left for a follow-up: C5's protocol threat profiles as tech highlights,
  which need protocol-type tags from tech detection.

## 2026-11-29: Track B5 started (lens mechanism, issue #37)

- Lenses in `process`: after the default pass, one pass per lens that
  applies to the file (project tech tag and file language), with the lens
  text appended to the prompt and the lens name in the entry's
  `modelConfig.lens`. Findings merge additively, so a lens adds findings
  and never removes one; same-issue findings with other titles are left
  to revalidation's duplicate verdict.
- `[process] lenses` and `process --lenses` (`none`, `changed`, `all`).
  Default: `changed` over a diff, `all` in a full run, `none` over listed
  files. `changed` is the direct-mode file list, so in direct mode it
  selects what `all` does.
- The built-in catalog (`crates/agent/prompts/lenses/catalog.json`) is
  empty; the Solidity and Rust lens sets come with #38 and #39.
- Tests: `crates/pipeline/tests/lenses.rs`, the lens prompt snapshots in
  `crates/agent/tests/lens_prompt.rs`, the scope defaults in the CLI.

## 2026-11-29: Solidity parity run (issue #35)

- `fixtures/sol/`: the Solidity fixture corpus, a project with a library
  reached through `remappings.txt`; seven contracts and a test written for
  the parity run.
- `cargo xtask parity-sol`: builds C2 and C3 from their checkouts at their
  pins, runs them over the corpus and commits what they report per
  detector (`crates/sol/testdata-parity/`). Local only; CI runs the test.
- `crates/sol/tests/parity_sol.rs`: scans the corpus as `scan` does and
  compares per detector with each reference's output; every difference is
  listed with its reason in `testdata-parity/allowed.json`.
- C2 run at its pin: 137 instances of 57 lints, all matched apart from two
  listed repeats on one line. C3 not yet run (it needs the compiler release
  server, not reachable here) and C4 waits for track B3; both are recorded
  in `docs/parity.md`.

## 2026-11-29: Track B4, supply-chain analyzer (issue #45)

- `crates/supply`: a project analyzer, `supply`, over `Cargo.lock`,
  `package-lock.json` and `npm-shrinkwrap.json` (lockfile versions 1 to
  3) and the contract libraries a `.gitmodules` pins, with the commit and
  tag from a `foundry.lock`. Three slugs: `supply-known-vulnerability`,
  `supply-unmaintained` and `supply-install-script` (`docs/supply-chain.md`).
- Offline: advisories come from the data shipped in the crate (empty for
  now), the crate advisory database (`ISONOMIC_AUDIT_ADVISORY_DB`) and a
  directory in the open form (`ISONOMIC_AUDIT_SUPPLY_DB`). Nothing is
  fetched.
- Not yet: the shipped data's source, `yarn.lock`, `pnpm-lock.yaml`,
  `bun.lock`, and Cargo build scripts.
- Tests: `crates/supply/tests/` and `crates/cli/tests/supply.rs`.

## 2026-11-29: Solidity scan bounds (issue #51, items 1, 3, 4 and 5)

- A lint run that cannot be started fails the scan (`ProjectAnalyzer::error`,
  `ScanError::Analyzer`, `stats.analyzerErrors`) instead of naming the
  files as not linted.
- A scan-wide time budget for the Solidity analysis, 600 s by default
  (`[sol] timeBudgetSeconds`); files not reached are named in the notes. A
  run that times out or goes over its memory limit is halved, and a single
  file that does is not run again, so no file times out on its own twice.
  `timeBudgetSeconds = 0` is refused. A file over the memory limit gets a
  note of its own.
- The worker ends when its parent is gone (Unix) and when it holds more
  than its memory limit, 4 GiB by default (`[sol] memoryLimitMib`, Linux).
- Tests: `crates/sol/tests/limits.rs`, `crates/cli/tests/sol_worker.rs`,
  and the scan error in `crates/scanner/tests/analyzers.rs`. Item 2 (the
  gate for files not linted in full) waits on the owner.

Earlier entries are in `docs/status-earlier.md`.
