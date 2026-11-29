# Status

Newest first.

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
- `PROMPT_VERSION` is `r1-895e0bc6.isonomic-6`.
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

## 2026-11-29: Track B2, fifth ports

- `crates/sol/src/c3/`: nine of the eleven C3 detectors that C2 covers in
  part, each whole under C3's ID: eth-send-unchecked-address,
  misused-boolean, weak-randomness, reentrancy-state-change,
  unchecked-return, state-no-address-check, uninitialized-local-variable,
  unused-public-function and large-numeric-literal. All nine match C3 on
  its test contracts.
- costly-loop and empty-block, whose C3 IDs are also C2's, are ported
  under IDs of their own: `loop-reaches-storage-write` (a loop that writes
  state, itself or in a function its calls reach through the per-contract
  graph, built once per run) and `empty-block-in-function` (any empty
  block in a function, nested ones included, read from the syntax tree).
  Both match C3 on its test contracts. All 42 gap detectors are now
  ported, and B2 is complete.
- reentrancy-state-change runs on a port of C3's control flow graph of a
  function body (`c3/cfg.rs`), rebuilt from C1's lowered loops.
  eth-send-unchecked-address walks the per-contract call graph, built once
  per run. C3's write finder moves to `c3/storage_writes.rs` and also
  takes one statement or expression.
- The graph-build guard counts the graphs built (`GRAPH_BUILDS`) instead of
  timing the run, in a test file of its own (`tests/c3_graph_builds.rs`).
- From review: reentrancy-state-change takes call sites only among the
  nodes the start of the body reaches (`Cfg::entry`), as C3 does, and
  uninitialized-local-variable reads Yul assignments only in files whose
  pragma allows a 0.6 or later compiler, with yul-return's test. C3's
  report on `ConstantFuncsAssembly.sol` is a parity case for it.
- yul-return's version test has no upper limit: a pragma that allows only
  releases after 0.20, or 1.x ones, is checked too.
- C2's expected-output test leaves out misused-boolean,
  unused-public-function and empty-block-in-function, which fire on seven
  of C2's test contracts with the instances C3 reports there.

## 2026-11-29: Track B2, fourth ports

- `crates/sol/src/c3/`: six more of C3's detectors (control flow and
  hygiene): yul-return, multiple-placeholders, state-change-without-event,
  empty-require-revert, redundant-statement and dead-code. All six match
  C3 on its test contracts.
- multiple-placeholders builds a graph of the modifier body with the paths
  of C3's control flow graph. state-change-without-event walks the
  per-contract call graph and, like out-of-order-retryable, builds each
  deployable contract's graph once per run; a review test lints sixty
  deployable contracts sharing 300 entry points to hold that. dead-code
  collects the functions names resolve to once per run.
- yul-return reports only where the pragma allows a compiler whose AST
  holds the Yul, 0.6 or later, as C3 sees it.

## 2026-11-29: Track B2, third ports

- `crates/sol/src/c3/`: six more of C3's detectors (calls, tokens and
  chain behaviour): unchecked-send, unsafe-erc20-operation,
  block-timestamp-deadline, out-of-order-retryable, selfdestruct and
  centralization-risk. All six match C3 on its test contracts.
- `crates/sol/src/c3/graph.rs` holds C3's legacy call graph, moved from
  `c3/mod.rs`, and its per-contract one, which resolves calls and
  modifiers for each deployable contract. out-of-order-retryable is a
  project pass that builds each deployable contract's graph once per run.
- `xtask/c3/vendor.py` adds back an instance C3's report leaves out
  because of C3's own suppression comment for that line and detector,
  which its unit test counts, and takes a contract path as a glob.
- Lint IDs may contain digits (unsafe-erc20-operation).

## 2026-11-29: Track B2, second ports

- `crates/sol/src/c3/`: eleven more of C3's detectors (storage, types and
  compiler versions): storage-array-memory-edit, incorrect-caret-operator,
  signed-integer-storage-array, nested-struct-in-mapping,
  dynamic-array-length-assignment, experimental-encoder,
  constant-function-changes-state, constant-function-contains-assembly,
  push-zero-opcode, unspecific-solidity-pragma and
  state-variable-init-order. All eleven match C3 on its test contracts.
- `xtask/c3/vendor.py` also reads C3's via-IR test project and its
  committed report, for state-variable-init-order.
- pre-declared-local-variable-usage skips the parameter names of a
  function type inside an array or mapping type too.

## 2026-11-29: Track B2, first ports

- `crates/sol/src/c3/`: eight of C3's detectors on C2's framework
  (shadowing, declarations and constructors), wired in by patches in
  `xtask/c2/vendor.py`, so the copy of C2 is unchanged apart from them.
- `xtask/c3/vendor.py` copies C3's test contracts and the instances C3
  reports in them; `tests/c3_parity.rs` checks every port against them.
  All eight match.
- `state-variable-init-order` moves to the next port PR.

## 2026-11-29: Track B2 started (C3 gap list)

- `docs/sol-c3-gap.md`: C3's 88 detectors at its pin against C2's 94
  lints. 46 are covered by a C2 lint, 11 only in part and 31 not at all;
  the 42 are ported in five PRs by theme, each with the instances C3
  reports on its own test contracts.
- Severity for the ports on C2's scale: high only for a bug that still
  compiles on current compilers, so the scan-job gate stays on live bugs.
- Working rules for commits, review, merges, `needs-master`, CI runners and
  scanning other repositories added to `CONTRIBUTING.md`.

## 2026-11-28: Track B4 built (Rust analysis)

- `isonomic-audit-rs`: C8's ten general Rust detectors as source-level
  checks behind the `rust-chain` tag, candidates `rs-<detector>`
  (`docs/rs.md`, `docs/rs-not-ported.md`).
- `isonomic_audit_core::isolate`: bounded reads inside the scanned
  directory and analysis in a process of its own, shared by both
  analyzers.
- Gate: C8's 35 cases for eight detectors and ours for the other two each
  trip, or do not trip, their detector. The two Rust repositories were
  scanned read-only and the results read (7 and 18 candidates) and
  reported to the owner. Only one of the two carries the `rust-chain`
  tag; the other gets the analyzer when it is named with `--matchers rs`.

## 2026-11-28: Track B1 built (Solidity analysis)

- `isonomic-audit-sol`: C2's linter copied at its pin (94 lints) on C1 as
  a dependency, a host shim for the twelve references to C2's other
  crates, and a copy script that is the record of every difference.
- The `ProjectAnalyzer` extension point, the `solidity` and `rust-chain`
  tech tags, lints as candidates (`sol-<lint ID>`), severity to tier,
  import resolution from `foundry.toml` and `remappings.txt`, and the
  direct-scan gate for high-severity lints (`docs/solidity.md`).
- Gate: all 115 of C2's test contracts reproduce its expected output.
  The three launch repositories were scanned read-only with their
  submodules: no high-severity lint in any of them, so the gate passes;
  the medium and low hits (hub 4, mint 12, claim 40 of which 16 are its
  vendored copies of the other two) were read and reported to the owner.

## 2026-11-28: Milestone 4 started

- `scan` direct mode (`--diff*`, `--files`, `--files-from`) with
  `--summary-out`; cost, token and duration budgets on `revalidate`.
- Release workflow, `action/`, the reusable workflow (`docs/ci.md`).
- Gate still open: a first release, the action green in two consumer
  repos, the public-repo check of code scanning visibility, and the
  decision on failing the check for precise-tier hits.

## 2026-11-27: Milestone 3 built

- `revalidate`, `triage`, `enrich` (R1's committer index and per-file hook,
  built-in CODEOWNERS ownership), `report`, `export` (json, md-dir, SARIF),
  `metrics`, `status`.
- `process` direct mode: `--diff*`, `--files`, `--files-from`,
  `--comment-out`, `--fail-on`, `--public`; the PR comment.
- `isonomic-audit-report`: report, export, SARIF and metrics output,
  byte-matched against R1 on the report samples.
- Gate: self-run on a clone of this repo through every command with a
  scripted endpoint: 22 analyses, 20 findings, 20 revalidated, 20 triaged;
  report, export (all three formats), metrics and status ran; direct
  `--diff HEAD --fail-on HIGH` exited 0 and wrote the comment; `--public`
  exited 1 with a counts-only comment and no paths in the log.
- `revalidate --fail-on <severity>` exits 1 while a finding at or above it
  is standing (not false positive, fixed or duplicate); `revalidate
  --public` logs counts only.
- In direct mode a token-limit stop always exits 1; a cost or duration
  stop exits 1 when files were left uninvestigated.
- Deferred: `--output human|json|jsonl`. R1 has it on its guided-setup
  commands only, which are Milestone 6.

## 2026-11-27: Milestone 2 built

- `isonomic-audit-model`: the chat client (Isonomic AI API, loopback local,
  replay), retries, quota classification, the attestation hook; the fake
  model server in `isonomic-audit-testkit`.
- `isonomic-audit-agent`: seven read-only tools jailed to the root, prompt
  assembly from data extracted from R1, answer parsing with the JSON
  repair port, field repair, the refusal check, and the investigate loop.
- `isonomic-audit-pipeline`: `process` with R1's work selection and order,
  batching, claims and heartbeat, quota stop, cost, token and duration
  budgets, and resume.
- `isonomic-audit` (CLI): `process` (standard mode); human output on stderr.
- Gate: prompt samples reproduced; full loop green against the fake
  server; hostile table and canary green. A run against a local model is
  still to do on a machine that has one.

## 2026-11-26: Milestone 1 built

- `isonomic-audit-scanner`: glob engine and JavaScript regex translation,
  the file walk and ignore list, tech detection, gates, the scan driver and
  `scanFiles`, all 198 R1 matchers, the declarative compiler for project
  matchers, and the seven-matcher Isonomic pack.
- `isonomic-audit` (CLI): `init`, `scan`, `status`.
- Gate: every example fires; glob, matcher and whole-scan vectors match R1
  at the pin (also over R1's own checkout, 280 records); 2,000 files scan
  in about 1 s (`docs/parity.md`).

## 2026-11-26: Milestone 0 built

- Workspace, licence, notices, CI and the reference pin.
- `isonomic-audit-core`: schemas, finding IDs, path safety and the root
  jail, run IDs and liveness, the store with temp-file writes, claims under
  the per-project mutex with R1's reclaim rule, config, registry traits.
- Gate: R1's data directory at the pin (262 records) is read and rewritten
  unchanged; property tests green (`docs/parity.md`).
