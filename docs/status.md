# Status

Newest first.

## 2026-12-08: One budget guard and a budget file

- `process`, `revalidate` with its variant passes, and the maturity pass
  share one budget guard (`crates/pipeline/src/budget.rs`). It owns the
  token, cost and duration limits and the cancel, and reports one stop
  reason. The three earlier copies of this logic are gone.
- The same stop behaviour everywhere: no new work, work in flight
  cancelled, workers awaited, the run closed `done` with its stats.
  `revalidate` no longer returns an error on a cancel, and `process`
  hands unlaunched claims back on a cancel too.
- The cost limit is counted run-wide per model reply, as the token limit
  already was, so `process` and `revalidate` sessions stop at the turn
  that crosses it. A limit of zero stops a run before its first call.
- `--budget-file <path>` on `process` and `revalidate`: the first command
  creates the file from its own limits, later ones run under what is
  left and each adds its spend (#54, item 1). The reusable workflow does
  not pass one yet; that change is `needs-master`.
- Direct mode stops and exits 1 when a token limit is set and the model
  API reports no token usage (#54, item 2).
- Library outcomes carry `stopped` in place of the separate quota and
  limit fields. Command-line output and exit codes are unchanged except
  for the new cases above.
- A run adds what it spent to the budget file however it ends: done,
  stopped, failed with an error or ended by a signal. A file that cannot
  be updated is a warning after the run's report, naming the tokens and
  cost it could not add, and the command exits 1 where it would have
  exited 0.
- The update lock is an operating-system lock on `<path>.lock`, dropped
  when its holder exits, so a command killed while updating the file
  blocks no later one and nobody has to remove anything.
- Tests: a conformance table (tokens, cost, duration, cancel, quota and
  zero limits, for each user of the guard), the budget file with a
  hostile table and property tests, the two commands sharing one file
  through the binary, failing and interrupted runs, a file that cannot
  be updated, and the lock with a leftover file, a live holder and a
  killed one.
- Language coverage was checked against the organization's code; the
  gaps are #92 to #96, with counts in #97.

## 2026-12-08: Architecture documents moved out (issue #80)

- `docs/architecture-review.md` and `docs/security-landscape.md` are
  removed. Neither changed after the commit that added them (`bdaa744`).
- The architecture documentation of this project is maintained outside
  this repository; `README.md` says so. No architecture documents are
  added here from now on.
- The entries of 2026-12-06 below and the two rows in
  `docs/PROGRESS.md` no longer point at the removed paths.
- No code change.

## 2026-12-08: CI config from the base branch

- The reusable workflow reads `.isonomic-audit/audit.toml` from the pull
  request's base commit (built-in defaults when absent) and passes it with
  the new global `--config <file>` option; the analysed files stay the
  head's. Endpoint settings and gates therefore come from the base branch.
- In isonomic mode the API key is only sent to the default endpoint's
  host, unless `ISONOMIC_AUDIT_TRUSTED_HOST` names another; the workflow
  sets it from the new optional `trusted-host` input. Other hosts are
  refused before the key is read.
- The key is only sent over https, except to a loopback host.
- `init` refuses `--config`, since it writes the checkout's own file.
- Unit tests for the host and scheme checks and for loading the config
  from a path; CLI tests that `--config` replaces the checkout's file and
  that `init` refuses it.

## 2026-12-08: Dependency alerts on the scan fixture

- All 41 open dependency alerts named one entry: `next` 15.0.0 in
  `fixtures/scan/polyglot/package.json`. The file is test input for tech
  detection and is never installed; only the dependency names are read.
- The entry now names 15.5.29, the first release of that line with every
  listed advisory fixed. The generator (`xtask/r1/scan-vectors.mts`)
  writes the same version, so a regenerated tree matches.
- No lockfile exists for the fixture and none is added. Scan vectors are
  unchanged.

## 2026-12-06: Live-chain auditing planned

- Auditing of contracts that are already deployed, and watching of
  their on-chain activity, is planned in seven milestones, one issue
  each: LC0 manifest and read-only chain client (#81), LC1 deployed
  code and source match (#82), LC2 proxy, admin, ownership, role and
  cross-chain state (#83), LC3 storage layout drift (#84), LC4 CI job,
  sinks, lens and report (#85), LC5 event and state watcher (#86), LC6
  scheduled watcher and alert routing (#87).
- Order: LC0, LC1, LC2, LC4, LC5, LC6; LC3 any time after LC0. Each
  issue carries its scope and gate.
- No code change; none started.

## 2026-12-06: Security landscape

- Written: scan levels, what each kind of project needs from scanning,
  the licence rule for anything taken from outside, and a feature matrix
  with this tool's status. The document is kept outside this repository
  (entry of 2026-12-08).
- Fifteen features are marked planned, one issue each, still to be
  filed. Features already built or tracked by an open issue (#27, #34,
  #35, #41, #45, #47) get none.
- No code change.

## 2026-12-06: Architecture review

- Written: a read-through of the workspace at `a69532f` with its
  structure, the invariants that hold (rules 2, 4, 5 and 12), structural
  pressure points, a QA plan, issues and an optimization plan. The
  document is kept outside this repository (entry of 2026-12-08).
- Main points: budget and stop logic in three copies; no whole-prompt
  size budget; serial lens passes; a macOS leg on dispatch and schedule;
  no property tests yet in `scanner`, `sol` and `rs`.
- Eight small, behaviour-preserving changes planned as one pull request
  each, and the larger work that needs its own design. Track B3 is not
  touched.
- Security problems are not described in the review (`SECURITY.md`).
- No code change. Entries before B5 moved to `docs/status-earlier.md`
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

Earlier entries are in `docs/status-earlier.md`.
