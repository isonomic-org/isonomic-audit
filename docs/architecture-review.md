# Architecture review, December 2026

A review of the workspace at `a69532f` (after #75) against CONTRIBUTING.md,
`docs/reference.md`, `docs/status.md`, `docs/PROGRESS.md` and the
architecture v0.4 sections those cite. Everything here comes from reading
the code. The only things run were the required checks on the unchanged
tree; nothing was profiled. Claims marked *checked* were confirmed at the
line given; the rest are leads for the owning milestone to confirm.

Out of scope: track B3 (C4) and its draft pull request, M5 and M6.

Security problems are not described in this file; `SECURITY.md` says
where they go.

## 1. Architecture

### Crates and direction of dependency

| Crate | Role | Depends on |
|---|---|---|
| `core` | Record types, store (byte-for-byte rewrite, atomic writes, claims), paths and jail, config, clock, extension traits, `isolate`, Solidity data tables | none |
| `model` | One chat client in three modes (Isonomic AI API, loopback local, replay), attestation hook, retries | core, model protocol pin |
| `scanner` | Walk, glob, linear-time regex (`jsre`), 205 matchers, declarative matchers, tech tags, scan driver | core |
| `sol` | C1 parser host, C2 lints, C3 ports, worker process, entry points, declared names, chains | core |
| `rs` | C8 detectors over one source walk per file, worker process | core |
| `supply` | Lockfiles, offline advisory data, matching | core |
| `agent` | Investigator loop, eight read-only tools, prompt assembly, parsing and repair, reconcile | core, scanner, model, sol |
| `pipeline` | `process`, `revalidate`, variants, maturity, lens and context passes, batching | core, scanner, agent, sol, model |
| `report` | `report.md`, export, SARIF, PR comment, metrics | core |
| `cli` | Commands, direct mode, worker entry points, shutdown | all of the above |
| `testkit` | Fake model server, stub investigator | core |

The layering is clean. No crate reaches upward, `report` sees only
`core`, and the analyzers share one extension point
(`ProjectAnalyzer`, `crates/core/src/registry.rs`) and one isolation helper
(`crates/core/src/isolate.rs`). `core` holds Solidity domain data
(`chains.rs`, `profiles.rs`, `sc_label.rs`) because config validation
needs it. That is acceptable at this size, but it is the first thing to
move if `core` keeps growing.

### Run lifecycle

`process` creates or resumes a run and stamps `promptVersion`. It then
selects and claims files under the project mutex, loads the Solidity
stack once, and runs batches on N workers polled by one `join_all` task
(`crates/pipeline/src/process/batches.rs:328`). Each batch runs these
passes in order: facts, the lens plan, the default pass, merge and write,
context passes, then one pass per lens, all serially
(`crates/pipeline/src/process/batches/passes.rs:276`).

`revalidate` reconciles and applies verdicts in two passes, then runs
variant hunting and revalidates the variants (`run_body`,
`crates/pipeline/src/revalidate/mod.rs:269`). Each model turn is
`Session::run` (`crates/agent/src/investigator/session.rs:155`).

### Invariants that hold

- **Rule 4, the read-only agent.** The eight tools are reads only, and
  unknown tool names are rejected. Paths are normalised lexically, then
  canonicalised and prefix-checked, and `.git` is refused before and
  after symlinks are resolved (`crates/agent/src/tools/mod.rs:162`).
  Git runs with fixed arguments, a cleared environment, no protocols and
  null hooks (`crates/agent/src/tools/git.rs:131`). Results have size
  caps.
- **Rule 5.** Neither `audit.yml` job builds or runs code from the
  checkout. Every `${{ }}` in a `run:` step goes through `env:`, and the
  checkouts use `persist-credentials: false`.
- **Rule 12.** Vendored C2 code unwraps on spans, but only inside the
  worker or behind `catch_unwind`. Property tests cover the model-output
  parser, core's merges and jail, the pipeline's re-run and the
  supply-chain readers (4.1); `scanner`, `sol` and `rs` have none yet
  (4.2).
- **Rule 2.** The store keeps the layout of every read and rewrites
  through it (`crates/core/src/schema.rs:156`).
- **Required checks.** CI runs every check CONTRIBUTING requires (fmt,
  clippy, test, `deps`, `sizes`, plus `ci`).

### Structural pressure points

1. **Budget and stop logic exists three times, with different meanings.**
   - The copies are in `process` (`batches.rs:175`, `:402`), `revalidate`
     (`revalidate/invoke.rs:453`, `revalidate/mod.rs:333`) and
     `maturity` (`maturity/mod.rs:139`).
   - On an outside cancel, `process` drains and closes the run `Done`,
     while `revalidate` drops in-flight work and returns an error, losing
     its stats.
   - The three do not check their limits at the same points: only the
     maturity pass hands its cost limit to the session
     (`crates/agent/src/investigator/mod.rs:308`, *checked*).
2. **The prompt has no overall size budget.**
   - Only the framework section is capped (6000 UTF-16 units,
     `crates/agent/src/prompt/mod.rs:49`).
   - These parts have no cap: INFO.md, `promptAppend`, slug notes, lens
     fragments, contexts (up to 24 KiB a file), spec documents (up to
     512 KiB on every spec-lens pass) and the blast radius.
   - Assembly is spread over five functions.
3. **Lens passes are serial.** With batch size 1 and about twenty lenses
   per Solidity file, the serial pass loop dominates wall time.
   `Prompts::build` reassembles the same prompt for every lens pass
   (`passes.rs:285`, `:327`).
4. **Blocking work runs on the one worker task.** Record writes,
   `enrich`, artifact writes and store loads inside variant hunting are
   synchronous on the task that polls every worker. The claim heartbeat
   also holds the write gate while it renews claims
   (`batches.rs:309`).
5. **Some files are close to the 20 KiB cap.** The worst are
   `crates/sol/src/sol/high/controlled_delegatecall.rs` (20,403, vendored),
   `crates/rs/src/source.rs` (20,299), `crates/scanner/src/scan/mod.rs`
   (20,234) and `crates/sol/src/analyzer.rs` (19,826). About forty lens
   prompt snapshots are at 19.2 to 19.5 KB. The next feature in any of
   these needs a split first, so splits should be planned rather than
   forced in mid-feature.

## 2. References

- **R1** at `895e0bc6` (`docs/reference.md`). Nothing in this review
  needs the pin to move.
- **C1 to C9** as `docs/reference.md`, `docs/solidity.md`, `docs/rs.md`,
  `docs/lenses.md` and `docs/slugs.md` record them. C4 (track B3) is not
  reviewed here.
- **Model protocol** pinned to a commit of isonomic-inference
  (`Cargo.toml`).
- **Spec sections used:** 4 (port sources), 5.10 (analyzers), 6 (`[ai]`),
  8 (CI) and 9 (tests).

## 3. Features: state against the spec

| Area | State | Review note |
|---|---|---|
| M0 to M3 | Built, gates met | Sound. Hermeticity gaps in 4.2. |
| M4 release, action, rollout | In progress | The macOS leg (5.1) and the open points of #54 should be settled before the first release. |
| B1, B2, B4 | Built | Repeated per-file work in scan and Solidity (5.3). |
| B parity | C2 matched; C3 not run | C3's run is the open gate. |
| B5 lenses and passes | In progress, most of it built | The budget and prompt-size points in 1 are B5's main structural debt. |
| Supply chain | First slice, no advisory data shipped | The advisory database is re-read on every `analyze` (5.3). |
| M5, M6 | Blocked, or need a spec | Not reviewed. |

## 4. QA plan

### 4.1 What exists

`cargo test` on the baseline reports 644 tests passed, none failed and
1 ignored (the sum of its `test result` lines). They cover parity
vectors, the R1 data round trip, the hostile table and canary, prompt
snapshots, the stub-model pipeline and the fake-server CLI.

Four suites are property tests:

| Suite | Property |
|---|---|
| `crates/agent/tests/parse.rs:197` | The model-output parser never panics, on JSON-shaped text and on any text. |
| `crates/core/tests/properties.rs:33`, `:105` | Candidate and finding merges are additive and idempotent; the jail never accepts an escape; no record is held by two live runs. |
| `crates/pipeline/tests/process_prop.rs:24` | Re-running `process` never loses a finding or a history entry, whatever the investigator returns. |
| `crates/supply/tests/no_panic.rs:27` | The lockfile and submodule readers take any text without a panic. |

### 4.2 Gaps, in order

1. **Property tests for rule 12 in `scanner`, `sol` and `rs`.**
   `proptest` is a dev-dependency of the scanner, but no test in
   `scanner`, `sol` or `rs` uses it; `agent`, `core`, `pipeline` and
   `supply` have the suites in 4.1. Add bounded property tests for glob and `jsre`
   translation in the scanner, and for the `sol` and `rs` analyzers on
   arbitrary source text.
2. **Budget conformance.** One table-driven test per budget kind (tokens,
   cost, duration, Ctrl-C) for each of process, revalidate, variants and
   maturity, asserting the same run state and stats. This locks in the
   unification in 6.2.
3. **Hermeticity.**
   - These tests use `SystemClock`, a real pid and hostname, or sleep
     polling: `crates/core/tests/store_claims.rs:180-246`, the
     `crates/core/src/run.rs` unit tests, `crates/core/src/isolate.rs`
     tests and `crates/model/tests/fake_server.rs`.
   - `crates/core/src/lock.rs:54-81` uses `Instant`, mtime and
     `thread::sleep`, so the stale rule cannot run on `FixedClock`.
   - `Store::new` defaults to `SystemClock` in report and core tests.
   - Fix by injecting the clock and asserting on it.
4. **CI hardening tests.** `cargo xtask ci` already pins the install
   script. Extend it to refuse any macOS runner, so the rule is
   enforced instead of documented.
5. **Large-input tests.** Table tests with oversized records and very
   long source lines, for every reader of a record or a source file.

## 5. Issues

### 5.1 Process and hygiene

| # | Issue | Where |
|---|---|---|
| H1 | `rust-ci.yml` adds `macos-latest` on dispatch and on schedule. This contradicts CONTRIBUTING ("Never add a macOS job"). | `rust-ci.yml:149-151` (*checked*) |
| H2 | `.gitignore` has no `.isonomic-audit/data`. A local self-run leaves large files that `cargo xtask sizes`, which walks untracked files too, then reports. | `.gitignore`, `xtask/src/checks.rs:92` (*checked*) |

### 5.2 Correctness

| # | Issue | Where |
|---|---|---|
| C1 | The export writes with plain `fs::write`. Findings with the same project, file, lines and slug get the same file name, so one overwrites the other while `written` counts both. | `crates/report/src/export/write.rs:22-28,81` (*checked*) |
| C2 | The stale-lock loop `continue`s without sleeping when metadata fails, which spins. | `crates/core/src/lock.rs:67` (*checked*) |

### 5.3 Performance

| # | Issue | Where |
|---|---|---|
| P1 | `sha256_hex(content)` runs inside the per-matcher loop, so a file hit by k matchers is hashed k times. | `crates/scanner/src/scan/mod.rs:352` (*checked*) |
| P2 | `project_root` calls `Project::read` (TOML, remappings, library scan) for every `.sol` file at every ancestor that has a `foundry.toml`, with no cache. | `crates/sol/src/project.rs:197`, `crates/sol/src/analyzer.rs:134` (*checked*) |
| P3 | The Solidity snippet helper re-splits the whole file for every diagnostic, and each linted file is read again to count suppressions. | `crates/sol/src/analyzer.rs:408,472,492` (*checked*) |
| P4 | There are O(n^2) membership checks: `files.contains` per analyzer candidate, `paths.contains` dedup in `scan_files`, and `paths.contains` in the direct-mode lint gate. | `crates/scanner/src/scan/analyze.rs:70`, `crates/scanner/src/scan/mod.rs:468`, `crates/cli/src/commands/scan_direct.rs:70` (*checked*) |
| P5 | Each declarative pattern is compiled three times. | `crates/scanner/src/declarative.rs:161,306,425` (*checked*) |
| P6 | Every `search` or `find_files` call re-walks the tree and recompiles the ignore set. `jail` re-canonicalises the root on every call. | `crates/agent/src/tools/fs.rs:107,136,165`, `crates/core/src/paths.rs:231` (*checked*) |
| P7 | Revalidation builds two `ToolBox`es per call and runs the per-file `git log` again on a retry. Variant hunting reloads every record. | `crates/agent/src/investigator/revalidate.rs:51,54`, `crates/pipeline/src/revalidate/variants.rs:183` |
| P8 | The store serialises a record, writes it, then parses the text back for its layout cache. Reads clone each `Value` before deserialising, and a finding is deserialised twice on salvage. The layout cache is never evicted. | `crates/core/src/store.rs:47,101-104,130`, `crates/core/src/schema.rs:91,142` (*checked*) |
| P9 | `SupplyAnalyzer::database()` clones and re-parses both advisory trees on every `analyze`. `Database::add` re-sorts after every push. | `crates/supply/src/analyzer.rs:150`, `crates/supply/src/advisory.rs:140` (*checked*) |
| P10 | A scan walks the tree three times: tech tags, the file universe and language stats. Merging them is medium risk, because the ignore sets differ. | `crates/scanner/src/chain_tech.rs:65`, `crates/scanner/src/scan/mod.rs:279`, `crates/scanner/src/scan/lang.rs:81` (*checked*) |

### 5.4 Duplication and docs drift

- **Report helpers.** `confidence()` exists three times and `resolved()`
  twice, and there are two severity orders (`crates/report/src/`). Add
  `Confidence::as_str` in `core`.
- **Path normalisers and jails.** There are five lexical path
  normalisers and two containment helpers (`paths::jail`,
  `isolate::inside`).
- **Snippets.** There are three line ±2 snippet helpers, in scanner,
  sol and rs.
- **C3 passes.** Eight C3 project passes repeat the same source lookup,
  and `ContractGraph` is rebuilt per contract in four of them.
- **Documentation drift.**
  - The README crate table lists 5 of 12 members.
  - The xtask doc comment omits `ci` and `report-samples`.
  - `globset` and `insta` are allowed in `docs/dependencies.md` but
    unused.
  - `docs/solidity.md:294-295` runs Python without `-I`.

## 6. Optimization plan

Each item below is one pull request with one milestone issue. All are
behaviour-preserving and covered by existing tests unless noted. None
touches track B3. The list is in suggested order.

### 6.1 Small and low risk

| PR | Issue title | Change | Proof |
|---|---|---|---|
| O1 | Scan: hash each file once, read each analyzed file once | Hash per file beside `contents`; `contents.entry().or_insert_with` for analyzer candidates (P1) | `tests/scan_driver.rs`, byte-identical records |
| O2 | Scan: set membership for analyzer candidates and listed files | `HashSet` in `analyze.rs`, `scan_files` and `scan_direct.rs` (P4) | Existing scanner and CLI tests |
| O3 | Sol: memoise `Project::read` per analyze call | `HashMap<PathBuf, Project>` (P2); split each source into lines once for snippets (P3) | `nearest_config_owns_a_file` and the snippet assertions |
| O4 | Declarative matchers: compile once | Return the compiled regexes from `validate`; this also drops the `expect("validated")` (P5) | `tests/declarative.rs` |
| O5 | Agent tools: one ignore set, one canonical root | Build `IgnoreSet` once in `ToolBox`; add `jail_canonical` (P6) | Tools tests, hostile table |
| O6 | Supply: cache the merged advisory database | `OnceLock` on the analyzer; insert in sorted position (P9) | Supply tests |
| O7 | Export: one file per finding | A name that cannot collide, written exclusively (C1) | New test with two findings of the same file, lines and slug |
| O8 | Repository hygiene | Add `.isonomic-audit/data/` to `.gitignore` (H2), sleep in the lock loop (C2), fix the docs drift in 5.4 | fmt, `sizes` |

### 6.2 Larger work, needing its own design

- **CI platform (H1).** Remove the macOS leg, with `cargo xtask ci`
  refusing one from then on. Changes to the reusable `audit.yml` are
  needs-master.
- **One `BudgetGuard` (pressure point 1 in section 1).** Put it in
  `crates/pipeline/src/budget.rs` and adopt it in process, revalidate and
  maturity, with one stop reason type and the same cancel semantics. Add
  `max_cost_usd` to the investigate and revalidate parameters so each
  session enforces it per turn. Land after the conformance tests in 4.2.
- **A whole-prompt budget (pressure point 2 in section 1).** Every
  section gets a stated cap and a fixed order in which sections give way.
  This changes prompts, so `PROMPT_VERSION` moves and the snapshots are
  regenerated.
- **Bounded-parallel lens passes (pressure point 3 in section 1).** Run
  them under the existing concurrency limit, reusing the default pass's
  assembled prompt.
- **Planned splits** for the files listed in pressure point 5 in section 1,
  each a pull request of its own with no other change.
