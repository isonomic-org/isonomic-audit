# Architecture: R1 parity and organization-wide CI

How Isonomic Audit becomes feature-complete against R1 and runs in the CI
of every Isonomic repository. It builds on the pipeline as it stands at
`a69532f` (`docs/reference.md`, `docs/status.md`) and on the December 2026
architecture review (`docs/architecture-review.md`, pull request #76,
called "the review" below). Where this file and the spec disagree, the
spec wins until it is amended.

R1 was read at its pin and at its public head on 6 Dec 2026. The head is
two commits ahead, both in guided setup, so nothing here needs the pin to
move.

## 1. Rules this design keeps

- CONTRIBUTING rules 1 to 12. Everything new below is an "Isonomic
  change" and gets its line in `docs/reference.md` when it lands.
- Rule 3: one model route. R1's choice of agent backends, model profiles
  and credential routes is not ported, and is not a gap.
- Rules 4 and 5: no new tool for the agent, and no job that builds or runs
  the checkout. Fan-out workers are this binary and nothing else.
- Rule 6 and SECURITY.md: no finding detail in logs, comments, artifacts or
  caches of a public repository. This file lists no open finding either;
  it cites the review's items by number only.
- Track B3 (C4) is out: nothing here ports, links or copies C4.
- CI is Linux only.

## 2. Parity: where each R1 feature stands

"Built" means ported with its parity vectors (`docs/parity.md`).

| R1 feature | Here | Gap | Milestone |
|---|---|---|---|
| `init` | Built as scaffold only (R1's also runs setup); `init-project` is folded into it | setup | P6 |
| `setup`: repository analysis, coverage, generated matchers | Not built | all of it, headless | P6 |
| `scan`, tech tags, built-in matchers | Built (R1's 198, 7 of ours, 3 analyzers) | per-tier language work | P7 |
| `process`, resume, limits, `--manifest` | Built | budget guard; worker run ID | P0, P4 |
| `process --diff`, `--diff-staged`, `--diff-working`, `--files` | Built | one budget across steps | P0, P1 |
| `revalidate` | Built, gate after it | same budget guard | P0 |
| `triage` | Built | not in CI yet | P2 |
| `enrich` | Built, CODEOWNERS provider | not in CI yet | P2 |
| `report` | Built, plus `--maturity` | counts-only form for public CI | P2 |
| `export` (JSON, md-dir) | Built, plus SARIF | none | - |
| `metrics` | Built | counts to the job summary | P2 |
| `status` | Built | none (the fan-out block of 3.6 is ours) | P4 |
| `sandbox`, `sandbox-all` (fan-out, detach, collect, status) | Not built; `Executor` trait only | all of it | P3, P4, P5 |
| Notifier slot (declared in R1, never called) | Trait only | first notifier, first call site | P2 |
| Code plugins and plugin subcommands | Compiled traits and TOML matchers | none, by design | - |
| Supply-chain data | No R1 equivalent; offline analyzer, shipped file empty, operator databases only | data and lockfiles | P8 |

Parity is reached when every row is "none" or closed, and the eval of P9
shows it on a corpus rather than by argument.

## 3. Target architecture

### 3.1 Crates

Two additions; the review's layering holds (no crate reaches upward).

| Crate | Role | Depends on |
|---|---|---|
| `fanout` (new) | Partitioner, record merge, run state, the `Executor` implementations | core, scanner (noise score) |
| `setup` (new) | Repository analysis, surface inventory, coverage evaluation, matcher generation | core, scanner, agent |
| `pipeline` | Gains `budget.rs` (one guard) and `notify.rs` | as today |

`cli` gains `sandbox`, `setup` and `notify`. `report` still sees only
`core`.

### 3.2 scan

Unchanged in behaviour. Three additions:

- No `scan --shard`: sharding belongs to `process` (3.3), because the
  scan is free and every worker can repeat it.
- The scan summary gains a coverage line once P6 lands: files in the
  inventory's surfaces with no candidate.
- The review's O3, O4 and its item P10 land first, so a full scan in every sweep
  costs seconds.

### 3.3 process and process --diff

- **One budget guard** (review 6.2). `pipeline/src/budget.rs` owns tokens,
  cost, duration and cancellation for `process`, `revalidate`, variants and
  maturity, with one stop-reason type. The session enforces cost per turn.
  The review's budget conformance tests (4.2) land first, in the same
  milestone.
- **One budget per run of several commands.** `--budget-file <path>`: each
  command reads what is left, spends from it, and writes it back with a
  temp file and rename. Direct mode and CI pass the same file to `process`
  and `revalidate`, so a cap is spent once. A cap that cannot be enforced
  because the endpoint reports no usage fails closed in direct mode
  (issue #54, item 2).
- **Sharding.** `process --shard <i>/<n> [--rotate <k>]` keeps a pending
  file when the SHA-256 of its path, modulo n, is i. A file's shard
  depends on its path alone, so workers that scan separately still get
  disjoint shards that cover the set, even when one runner's analyzer
  times out. R1's partitioner is not used here: it reads the clock, live
  claims and other runs' state, and belongs to `sandbox` (3.7). Each
  shard prints a digest of its pending set for the sweep to compare.
  `--rotate` shifts the start within R1's priority order (ties by path),
  so a time-capped sweep reaches the tail over successive sweeps.
- **Worker run ID.** `ISONOMIC_AUDIT_WORKER_RUN_ID` names the run a
  `process --manifest` worker creates, as R1's variable does.
- `process --diff` keeps R1's exit codes and comment. Review items for the
  prompt budget and bounded-parallel lens passes (6.2) are prerequisites
  for running lenses in CI and stay in the review's plan.

### 3.4 revalidate and triage

- `revalidate` adopts the guard and the budget file; nothing else changes.
- `triage` runs in sweeps after revalidation, on findings not ruled out,
  and orders the notifier's output. It stays off on pull requests: the
  comment is already ordered by severity and the turn is not free.

### 3.5 enrich and notify

- `enrich` runs in CI with the CODEOWNERS provider only (no origin remote
  needed); the committer index is bounded as today.
- `notify` (new command, R1's notifier slot): call the notifier for each
  finding standing after revalidation. Records are not touched (rule 2):
  R1 has no field for a notification, so what was sent lives in the
  notifier's own index.
- First notifier: `issue-file`. It writes one Markdown file per finding
  (file, line, slug, severity, why it matters, owners) and a JSON index.
  The workflow, not the binary, turns them into issues with the job's
  token. The binary gains no network client beside the model's.
- `notify` refuses `--public`: on a public repository the only sink is
  code scanning.
- Dedup across sweeps is by `isonomicFindingId/v1` in the issue body: the
  workflow searches open issues for it before creating one.

### 3.6 report, export, metrics, status

- `report --public` and `metrics --public`: counts by severity, verdict
  and slug family only; `--summary-out <path>` writes them as Markdown for
  the job summary. `report` without `--public` is unchanged.
- `export --format sarif` is unchanged and remains the public sink.
- `status` gains a "Fan-out runs" block (run ID, executor, workers by
  state) from the run state files; in R1 only `sandbox status` shows it.
- The review's O1 (export bounds) lands before `export` runs on sweeps.

### 3.7 Fan-out

R1 fans out over remote micro-VMs: partition, reserve the files, start
workers at a bounded rate, let them run detached, collect and merge, and
mark what a lost worker held as `error`. The port keeps that shape behind
the `Executor` trait already in `core`.

| Part | Port of | Notes |
|---|---|---|
| Partitioner | R1 `partitioner` | Live-claim check with R1's future-timestamp bound; ties broken by path; injected clock |
| Record merge | R1 `merge-records` | Analysis entries keyed by canonical serialisation; goes through the store, so layouts are kept |
| Run state | R1 `state` | R1's directory and file names; created exclusively; partition and reservation under one exclusive lock, holds expiring as in R1; never holds a credential |
| `sandbox <process\|revalidate\|triage\|scan\|report>` | R1 `sandbox` | R1's flags, `collect` and `status`; `sandbox-all` shares one spawn limiter; spawn points and run IDs from a seeded generator in tests |

Only `process` and `revalidate` are partitioned; the other subcommands
run on one worker. R1's flags that size, snapshot or keep a micro-VM are
accepted by the `hosted` executor only. The `Executor` trait gains R1's
`status`.

Executors, in order of delivery:

1. **`ci`** (P3). No orchestrator process. The workflow's matrix is the
   fan-out: each job is a fresh hosted VM that scans, runs
   `process --shard i/n`, revalidates and writes to its sink. Nothing
   passes between jobs, so no finding sits in an artifact. Fan-out buys
   wall time, not minutes: budget is shards times the duration cap.
2. **`local`** (P4). N worker processes of this binary on one machine
   under `core::isolate`, sharing one data directory. Disjoint manifests
   and the reservation in run state keep them apart (claims are a second
   guard, for `process` only), so no merge is needed.
   This is where partitioner, state, spawn rate, detach, collect and the
   lost-worker rule are built and tested hermetically.
3. **`hosted`** (P5, after M5). Workers on the Isonomic AI API's side with
   separate data directories, collected and merged. Its contract is fixed
   now: a worker receives the source tree and a manifest, holds no
   long-lived credential, and has egress to the model only. Its transport
   waits for M5's decision record.

R1's credential broker exists because its workers can run shell commands.
Ours cannot (rule 4), so `ci` and `local` pass the key to the binary only.

### 3.8 Languages

Support is stated in tiers, per tag, in a table `cargo xtask` checks
against the registry (`docs/languages.md`, new):

| Tier | Means | Today |
|---|---|---|
| T0 | Model reads any text file given to it | everything |
| T1 | Tag detected and a prompt highlight | R1's tags; Rust, GPUI, Solidity, L2 |
| T2 | Matchers select entry points | R1's 198, nine of them for Rust services; our 7 |
| T3 | Project analyzer | Solidity, chain-facing Rust, lockfiles |

Work, in the order the organization's code needs it:

1. **Rust** beyond R1's nine service matchers and our seven: what the
   organization's crates use that neither covers, in the Isonomic pack,
   each with an example that fires and one that does not.
2. **Workflows and shell**: matchers beyond R1's one workflow and three
   container matchers, since every repository has them.
3. **TypeScript and Python** stay at R1's T2; gaps are filled from P6's
   coverage evaluation, not by guesswork.
4. **Generated matchers** (P6) are the general answer for any language:
   strict data, compiled by `declarative.rs`, never code.

No new parser dependency is proposed; T3 for another language needs its
own decision and a line in `docs/dependencies.md`.

### 3.9 Supply-chain data

The analyzer stays offline at scan time (`docs/supply-chain.md`).

- **Data**: a snapshot built at release time, pinned by SHA-256, shipped
  beside the binary and read in place of live data (in flight under
  issue #45). The release workflow is the only place that fetches.
  A snapshot older than a stated age makes the scan say so in its summary.
- **Lockfiles**: `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, Python lock
  and requirements files. Cargo build scripts stay out until the
  snapshot can name the crates that have one (`Cargo.lock` does not).
- **Workflow pins**: a `uses:` not pinned to a full commit SHA, and a
  reusable workflow pinned to a branch, as `supply-unpinned-action`.
- **Provenance in output**: SARIF and the report name the snapshot's date
  and digest, so a result can be reproduced.

### 3.10 Guided setup

R1's `setup` is ported headless: no dashboard, install or account link.
Its scaffold and process phases stay with `init` and `process`.

1. A read-only pass writes `INFO.md` and a validated surface inventory
   (`setup/surface-inventory.json`), one repair turn, R1's schema.
2. Coverage: inventory globs against the scan universe; R1's evaluator
   rules.
3. On a gap, the model proposes declarative matchers as strict JSON, with
   one repair turn. R1's rejections apply (regex and glob complexity, examples, slug collisions,
   traversal, match explosion). Accepted specs go to
   `.isonomic-audit/matchers/*.toml` for a human to review and commit.
4. At most two generate-and-rescan rounds, then a resumable pause while
   coverage still fails; phases checkpoint by input digest. R1's
   `--status`, `--plan`, `--max-duration` and `--output` are kept.

Setup never runs in CI: it writes files a person must review.

## 4. CI integration

### 4.1 Reusable workflow

`.github/workflows/audit.yml` stays the one entry point, called pinned to
a full commit SHA. Changing it is `needs-master`.

| Job | Trigger | Secrets | Steps | Cap |
|---|---|---|---|---|
| `scan` | pull request | none | `scan --diff`, summary; lint gate | 5 min timeout, about 1 used |
| `analyze` | pull request, same repo, `ISONOMIC_AUDIT_AI` | API key | `process --diff`, `revalidate`, sink, summary | `pr-minutes` (8) |
| `sweep` | schedule or dispatch in the caller | API key | full `scan`, `process --shard`, `revalidate`, `triage`, `enrich`, sink, `report` and `metrics` counts | `sweep-minutes` (15) per shard |

Changes from today's workflow:

- `concurrency` per pull request with cancel-in-progress; one comment,
  updated in place.
- One `--budget-file` for tokens and duration across the steps of a job.
- New inputs: `project`, `pr-minutes`, `sweep-minutes`, `shards` (a JSON
  list, default `[0]`, used directly as the matrix so no planning job is
  paid for), `rotation` (default 4: one shard set in four is covered per
  sweep, chosen by the ISO week), `monthly-minutes` (default 60).
- **Sinks by visibility.** Public: SARIF to code scanning, counts
  elsewhere. Private: the pull-request comment for `analyze`; for `sweep`,
  SARIF where code scanning is enabled, otherwise `notify` and issues.
- **Ledger.** Before a paid step the job sums the durations of this
  workflow's runs in the repository for the calendar month (`actions:
  read`). The remainder caps the step's duration; at zero the step is
  skipped with a notice and the job is neutral, never red. `scan` is
  outside the ledger: it is the gate and costs a minute.
- No artifact, no cache, data directory deleted, as today. `cargo xtask
  ci` additionally refuses a non-Linux runner, an unpinned action and an
  expression inside a `run:` step.

### 4.2 Budget

The organization's Actions budget is $40 a month, shared with every
build. This design takes a fixed slice and proves it by caps, not by
estimates.

- Assumed price: $0.008 per Linux minute, every minute counted as paid.
  Standard runners on public repositories are not billed, which only adds
  headroom. If the price differs, the minute figures scale.
- Slice: 1,500 minutes ($12). 780 for model-waiting work on the private
  repositories (13 at 60 `monthly-minutes` each, enforced by the ledger),
  720 for `scan` (one minute per push on private repositories, superseded
  runs cancelled).
- The ledger is per repository, so the organization-wide bound is the sum
  of the callers' `monthly-minutes`; the rollout issue keeps that sum.
- Model spend is a separate budget (`--max-tokens`, M5); minutes are
  mostly time spent waiting on the model, which is why duration is the
  capped quantity.

### 4.3 Adoption, per repository

Other repositories are read-only for this project. Their CI belongs to
Isonomic Buildout, which makes each change below as a `needs-master`
pull request (issues #26 and #41).

Every repository:

1. Add `.github/workflows/audit.yml` holding only the call, pinned to a
   full SHA, with `version` and `sha256` of a release.
2. Grant the call `contents: read`, `actions: read`, `pull-requests:
   write`, and `security-events: write` (public) or `issues: write`
   (private without code scanning).
3. Add `paths-ignore` for documentation-only changes in the caller.
4. Make `audit / scan` a required check after one quiet week.
5. Later, set `ISONOMIC_AUDIT_AI` and the API key, add the `schedule`
   trigger, and record the repository's `monthly-minutes` in the rollout
   issue.

| Repositories | Beyond the common steps |
|---|---|
| `isonomic-audit` | Calls its own workflow by path; first adopter of each job |
| Public Rust: `isonomic-sdk`, `-ui`, `-chat`, `-id`, `-inference`, `-harness` and the other public crates | Public sinks only; no `.isonomic-audit/audit.toml` needed until lenses are wanted |
| `isonomic-hub`, `isonomic-mint`, `isonomic-claim` | `[sol]` chains and profiles in `audit.toml`; the Solidity lint gate first (issue #41); `rotation: 2` |
| Other private repositories (named in the rollout issue, not here) | `issues: write` sink; setup run once by hand to write `INFO.md` and matchers |
| Repositories with no source to scan | Step 1 only, `scan` informational |

## 5. Milestones

One issue per milestone, one pull request where possible, gate before the
next starts. Issue titles are as written.

| # | Issue title | Scope | Gate |
|---|---|---|---|
| P0 | Parity P0: one budget guard and a run-wide budget file | 3.3 guard, `--budget-file`, fail-closed cap; review 4.2 item 2 | Conformance table green for process, revalidate, variants, maturity |
| P1 | Parity P1: first release and the pull-request jobs of audit.yml | #25, #54; concurrency, `project`, ledger, sinks; xtask checks | This repository gated by its own workflow at a release |
| P2 | Parity P2: triage, enrich, notify and counts-only report and metrics in CI | 3.4 to 3.6 | Hermetic CLI test of the full job sequence; public mode leaks nothing |
| P3 | Parity P3: process --shard and the scheduled sweep job | `--shard`, `--rotate`, `sweep`, matrix | Property test: shards are disjoint and cover any set |
| P4 | Parity P4: sandbox command with the local executor | 3.7 partitioner, state, spawn rate, detach, collect, status, lost workers | R1's fan-out tests ported and green |
| P5 | Parity P5: hosted executor | 3.7 item 3; record merge | Blocked on M5 |
| P6 | Parity P6: headless guided setup | 3.10 | R1's coverage and generation tests ported; hostile matcher table |
| P7 | Parity P7: language tiers, Rust service and workflow matchers | 3.8 | Tier table checked by xtask; every matcher has both examples |
| P8 | Parity P8: supply-chain snapshot, lockfiles and workflow pins | 3.9, closes #45 | Snapshot reproducible from its digest; offline tests |
| P9 | Parity P9: eval corpus and the parity statement | #27; section 2 re-checked row by row | Every row closed or recorded as an Isonomic change |
| P10 | Parity P10: organization rollout | 4.3; `needs-master`, #26, #41 | Every repository calls the workflow; a month inside the slice |

Order: P0, P1, then P2 and P3 in either order, P4, and P6 to P8 in
parallel; P9 and P10 close. P5 waits for M5. The review's O1 to O9 are
independent and should precede P3.

## 6. Open decisions

1. The audit slice of the Actions budget (4.2) is Buildout's to confirm.
2. Whether a spent ledger should stay neutral or fail closed on
   repositories that require `analyze`.
3. Sweeps are stateless by design. Skipping unchanged files needs state
   kept between runs, which on a public repository must be private; that
   store is not designed here.
4. Whether private repositories enable code scanning, which would make
   SARIF the one sink everywhere.

## 7. Review rounds

Each round was a fresh read of this file against the code, the review
and R1, and its findings were fixed here.

1. **Parity facts.** Twelve findings. The main one: R1's partitioner is
   not a pure function, so CI shards now split by path hash and the
   partitioner moved to `sandbox`. Also fixed: the matcher count, Rust
   service matchers R1 already has, a record field `notify` would have
   invented, `init` and `status` rows, and setup's pause and repair turn.
