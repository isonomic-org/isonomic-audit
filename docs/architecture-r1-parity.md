# Architecture: R1 parity and organization-wide CI

How Isonomic Audit becomes feature-complete against R1 and runs in the CI
of every Isonomic repository. It builds on the pipeline as it stands at
`a69532f` (`docs/reference.md`, `docs/status.md`) and on the December 2026
architecture review (`docs/architecture-review.md`, pull request #76,
called "the review" below). Where this file and the spec disagree, the
spec wins until it is amended.

R1 was read at its pin and at its public head on 6 Dec 2026. The head is
two commits ahead, both in guided setup; the pin need not move.

## 1. Rules this design keeps

CONTRIBUTING rules 1 to 12 hold. Everything new is an "Isonomic change"
with its line in `docs/reference.md` when it lands. R1's agent backends,
model profiles and credential routes are not ported and are not a gap
(rule 3). The agent gets no new tool and no job builds or runs the
checkout (rules 4, 5). No finding detail reaches the logs, comments,
artifacts or caches of a public repository (rule 6), and this file cites
the review's items by number only. Track B3 (C4) is out: nothing here
ports, links or copies C4.

## 2. Parity: where each R1 feature stands

"Built" means ported with its parity vectors (`docs/parity.md`).

| R1 feature | Here | Gap | Milestone |
|---|---|---|---|
| `init`, `init-project` | Built as one scaffold-only command (R1's `init` also runs setup) | setup | P6 |
| `setup` | Not built | all of it, headless | P6 |
| `scan`, tech tags, built-in matchers | Built (R1's 198, 7 of ours, 3 analyzers) | per-tier language work | P7 |
| `process`, resume, limits, `--manifest` | Built | budget guard; worker run ID | P0, P4 |
| `process --diff` and the other direct sources | Built | one budget across steps | P0, P1 |
| `revalidate` | Built, gate after it | same budget guard | P0 |
| `triage` | Built | not in CI yet | P2 |
| `enrich` | Built, CODEOWNERS provider | not in CI yet | P2 |
| `report` | Built, plus `--maturity` | counts-only form for public CI | P2 |
| `export` (JSON, md-dir) | Built, plus SARIF | none | - |
| `metrics` | Built | counts to the job summary | P2 |
| `status` | Built | none (the fan-out block of 3.6 is ours) | P4 |
| `sandbox`, `sandbox-all` | Not built; `Executor` trait only | all of it | P3, P4, P5 |
| Notifier slot (declared in R1, never called) | Trait only | first notifier, first call site | P2 |
| Code plugins and plugin subcommands | Compiled traits and TOML matchers | none, by design | - |
| Supply-chain data (not in R1) | Offline analyzer; shipped file empty, operator databases only | data and lockfiles | P8 |

Parity is reached when every row is "none" or closed and the eval of P9
shows it on a corpus.

## 3. Target architecture

### 3.1 Crates

Two new crates; the review's layering holds (no crate reaches upward).

- `fanout`: partitioner, record merge, run state and the executors, over
  `core` and `scanner` (for the noise score).
- `setup`: repository analysis, surface inventory, coverage and matcher
  generation, over `core`, `scanner` and `agent`.
- `pipeline` gains `budget.rs` and `notify.rs`; `cli` gains `sandbox`,
  `setup` and `notify`. `report` still sees only `core`.

### 3.2 scan

Unchanged in behaviour. Sharding belongs to `process` (3.3): the scan is
free and every worker repeats it. The review's O3 and O4 land first, so a
full scan in every sweep costs seconds. Once P6 lands, the scan summary
gains a coverage line: inventory surfaces with no candidate.

### 3.3 process and process --diff

- **One budget guard** (review 6.2). `pipeline/src/budget.rs` owns tokens,
  cost, duration and cancellation for `process`, `revalidate`, variants and
  maturity, with one stop-reason type; the session enforces cost per
  turn. The review's conformance tests (4.2) land first.
- **One budget across commands.** `--budget-file <path>`: each command
  reads what is left, spends from it and writes it back atomically. CI
  passes one file to `process` and `revalidate`, so a cap is spent once
  (issue #54, items 1 and 2).
- **Sharding.** `process --shard <i>/<n>` keeps a pending file when the
  SHA-256 of its path, modulo n, is i. A file's shard depends on its path
  alone, so workers that scan separately still get disjoint shards that
  cover the set, even when one runner's analyzer times out. R1's
  partitioner is not used here: it reads the clock, live claims and other
  runs' state, and belongs to `sandbox` (3.7).
- **Worker run ID.** `ISONOMIC_AUDIT_WORKER_RUN_ID` names the run a
  `process --manifest` worker creates, as R1's variable does.
- `process --diff` keeps R1's exit codes and comment. Lenses in CI wait
  for the review's prompt budget and parallel lens passes (6.2).

### 3.4 revalidate and triage

- `revalidate` adopts the guard and the budget file; nothing else changes.
- `triage` runs in sweeps after revalidation, on findings not ruled out,
  and orders the notifier's output. It stays off on pull requests, where
  the comment is already ordered by severity.

### 3.5 enrich and notify

- `enrich` runs in CI with the CODEOWNERS provider only.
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

### 3.6 report, export, metrics, status

- `report --public` and `metrics --public`: counts by severity, verdict
  and slug family only; `--summary-out <path>` writes them as Markdown for
  the job summary. `report` without `--public` is unchanged.
- `export --format sarif` is unchanged and remains the public sink.
- `status` gains a "Fan-out runs" block (run ID, executor, workers by
  state) from the run state files; in R1 only `sandbox status` shows it.
- The review's O1 lands before `export` runs on sweeps.

### 3.7 Fan-out

R1 fans out over remote micro-VMs: partition, reserve, start workers at
a bounded rate, run detached, collect and merge, and mark what a lost
worker held as `error`. The port keeps that shape behind `core`'s
`Executor` trait.

| Part, ported from R1 | Notes |
|---|---|
| Partitioner | Live-claim check with R1's future-timestamp bound; ties broken by path; injected clock |
| Record merge | Analysis entries keyed by canonical serialisation; through the store, so layouts are kept |
| Run state | R1's file names; created exclusively; partition and reservation under one exclusive lock, holds expiring as in R1; never holds a credential |
| `sandbox`, `sandbox-all` | R1's subcommands and flags, `collect`, `status`; one shared spawn limiter; spawn points and run IDs seeded in tests |

Only `process` and `revalidate` are partitioned; other subcommands run
on one worker. R1's flags that size, snapshot or keep a micro-VM belong
to the `hosted` executor only. The trait gains R1's `status`.

Executors, in order of delivery:

1. **`ci`** (P3). No orchestrator: the workflow's matrix is the fan-out.
   Each job is a fresh hosted VM that scans, runs `process --shard i/n`,
   revalidates and writes to its sink. Nothing passes between jobs, so no
   finding sits in an artifact. It buys wall time, not minutes.
2. **`local`** (P4). N worker processes of this binary on one machine
   under `core::isolate`, sharing one data directory. Disjoint manifests
   and the reservation in run state keep them apart (claims are a second
   guard, for `process` only), so no merge is needed. Everything but
   the merge is built and tested hermetically here.
3. **`hosted`** (P5, after M5). Workers on the Isonomic AI API's side with
   separate data directories, collected and merged. The contract is
   fixed now: a worker gets the source tree and a manifest, holds no
   long-lived credential and has egress to the model only. The transport
   waits for M5.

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
2. **Workflows and shell**: beyond R1's one workflow and three container
   matchers, since every repository has them.
3. **TypeScript and Python** stay at R1's T2; gaps are filled from P6's
   coverage evaluation, not by guesswork.
4. **Generated matchers** (P6) are the general answer for any language:
   strict data, compiled by `declarative.rs`, never code.

No new parser is proposed; T3 for another language needs its own
decision and a line in `docs/dependencies.md`.

### 3.9 Supply-chain data

The analyzer stays offline at scan time (`docs/supply-chain.md`).

- **Data**: a snapshot built at release time, pinned by SHA-256, shipped
  beside the binary and read in place of live data (in flight under
  issue #45). Only the release workflow fetches. The scan summary says
  when the snapshot is older than a stated age.
- **Lockfiles**: `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, Python lock
  and requirements files. Cargo build scripts stay out until the
  snapshot can name the crates that have one (`Cargo.lock` does not).
- **Workflow pins**: a `uses:` not pinned to a full commit SHA, and a
  reusable workflow pinned to a branch, as `supply-unpinned-action`.
- **Provenance**: SARIF and the report name the snapshot's date and
  digest.

### 3.10 Guided setup

R1's `setup` is ported headless: no dashboard, install or account link;
its scaffold and process phases stay with `init` and `process`.

1. A read-only pass writes `INFO.md` and a validated surface inventory
   (`setup/surface-inventory.json`), one repair turn, R1's schema.
2. Coverage: inventory globs against the scan universe; R1's evaluator
   rules.
3. On a gap, the model proposes declarative matchers as strict JSON, with
   one repair turn. R1's rejections apply (regex and glob complexity,
   examples, slug collisions, traversal, match explosion). Accepted specs
   go to
   `.isonomic-audit/matchers/*.toml` for a human to review and commit.
4. At most two generate-and-rescan rounds, then a resumable pause while
   coverage still fails; phases checkpoint by input digest. R1's
   `--status`, `--plan`, `--max-duration` and `--output` are kept.

Setup never runs in CI: it writes files a person must review.

## 4. CI integration

### 4.1 Reusable workflow

`.github/workflows/audit.yml` stays the one entry point, pinned by the
caller to a full commit SHA; triggers live in the caller. Changing it is
`needs-master`.

| Job | Runs on | Secrets | Steps | Job timeout |
|---|---|---|---|---|
| `scan` | every pull request | none | `scan --diff`, summary, lint gate; outputs the candidate count | 5 min, about 1 used |
| `analyze` | pull request from the same repository, not from a dependency bot, `ISONOMIC_AUDIT_AI` set, `scan` found a candidate | API key | `process --diff`, `revalidate`, sink, counts | `pr-minutes` (10) |
| `sweep` | schedule or dispatch, default branch only | API key | full `scan`, `process --shard`, `revalidate`, `triage`, `enrich`, sink, `report` and `metrics` counts | `sweep-minutes` (15) per shard |

Changes from today's workflow:

- **Caps are job timeouts.** The binary gets the job's minutes less a
  fixed reserve, and the token cap, in one `--budget-file`.
- **Ledger.** The first step of `analyze` and `sweep`, before checkout,
  sums this month's `analyze` and `sweep` job times in the repository
  (`actions: read`; every attempt, rounded up, a running job counted at
  its timeout). Paid steps run only when `monthly-minutes` (default 60,
  clamped to 120) less that sum covers the job's timeout; shard i needs
  i+1 timeouts, and `sweep` may use half. Otherwise the steps are
  skipped with a notice and the job succeeds.
- **Concurrency** per job and pull request, cancelling superseded runs;
  per shard for `sweep`, never cancelled.
- **Sinks.** Public: `sweep` uploads SARIF from the default branch;
  pull requests get counts and the gate. Private: `analyze` keeps one
  comment, found by a hidden marker and its own authorship, edited by ID
  and rewritten when a later run is clean; `sweep` takes `sweep-sink`,
  `sarif` or `issues` (the default; refused when public).
- **Issues.** The workflow files what `notify` wrote: title and body
  passed as files, owners without a mention, at most ten new issues a
  sweep, none when an issue in any state carries the finding's
  `isonomicFindingId/v1` and the audit label.
- **Sweep slots.** With `shards` (a JSON list, default `[0]`, used as the
  matrix and checked in shell) and `rotation` (default 4), a sweep covers
  one slot in `rotation`: shard s runs `--shard` number s + shards x slot
  of shards x rotation, the slot being the half-month number modulo
  `rotation`, for a caller scheduled on the 1st and 15th. The SARIF
  category names shard and slot. A shard stopped by its cap uploads
  nothing and says so (a partial upload would close alerts it did not
  reach); the remedy is a larger `rotation`.
- New input `project`; the API key is passed by name.
- No artifact, no cache, data directory deleted, as today. `cargo xtask
  ci` also refuses a non-Linux runner, an action not pinned to a full
  SHA and an expression inside a `run:` step.

### 4.2 Budget

The organization's Actions budget is $40 a month, shared with every
build. Assumptions, to be confirmed by Buildout: $0.008 per Linux
minute, each job rounded up to a minute, cancelled jobs billed for what
they ran, standard runners on public repositories not billed.

- Slice: 1,500 minutes ($12) for the 13 private repositories.
- Capped by the ledger: 13 x 60 = 780 minutes of `analyze` and `sweep`.
  A caller can raise its `monthly-minutes` to 120 at most; the rollout
  issue keeps the sum at or under 780.
- Estimated, not capped: `scan`, 720 minutes, about 55 pull-request
  updates a month per private repository at one minute each. A skipped
  `analyze` costs nothing; one stopped by the ledger costs a minute and
  is counted.
- Public repositories are outside the slice but under the same ledger.
- Minutes are mostly time waiting on the model, so time is what is
  capped. Model spend is separate (`--max-tokens`, M5).

### 4.3 Adoption, per repository

Other repositories are read-only for this project. Their CI belongs to
Isonomic Buildout, which makes each change below: file changes as
`needs-master` pull requests (issues #26, #41), the rest as settings.

Every repository:

1. Organization policy allows this workflow and its pinned actions.
2. Add `.github/workflows/audit.yml`: `on: pull_request`, one job named
   `audit` holding only the call, pinned to a full SHA, with `version`
   and `sha256` of a release. No path filter: a required check that never
   starts blocks the merge.
3. Grant the call `contents: read`, `actions: read`, `pull-requests:
   write`, `security-events: write` and `issues: write`: a called
   workflow cannot vary permissions by visibility, so every caller grants
   the union and each job declares what it uses.
4. Make `audit / scan` a required check after one quiet week.
5. Later: set `ISONOMIC_AUDIT_AI`, pass the API key, add the schedule and
   record the repository's `monthly-minutes` in the rollout issue.

| Repositories | Beyond the common steps |
|---|---|
| `isonomic-audit` | Calls its own workflow by path; first adopter of each job |
| Public Rust: `isonomic-sdk`, `-ui`, `-chat`, `-id`, `-inference`, `-harness` and the other public crates | No `audit.toml` until lenses are wanted |
| `isonomic-hub`, `isonomic-mint`, `isonomic-claim` | `[sol]` chains and profiles in `audit.toml`; the Solidity lint gate first (issue #41) |
| Other private repositories (named in the rollout issue, not here) | Setup run once by hand; its `INFO.md` and matchers go in by `needs-master` |
| Repositories with no source to scan | Steps 1 to 3 only |

## 5. Milestones

One issue per milestone, titled as written; gate before the next starts.

| # | Issue title | Scope | Gate |
|---|---|---|---|
| P0 | Parity P0: one budget guard and a run-wide budget file | 3.3 guard, `--budget-file`; review 4.2 item 2 first | Conformance tests green for all four commands |
| P1 | Parity P1: first release and the pull-request jobs of audit.yml | #25, #54; 4.1 except `sweep`; actions pinned; xtask checks | This repository gated by its own workflow at a release |
| P2 | Parity P2: triage, enrich, notify and counts-only report and metrics in CI | 3.4 to 3.6 | Hermetic test of the job sequence; public mode leaks nothing |
| P3 | Parity P3: process --shard and the scheduled sweep job | `--shard`, `sweep`, slots, ledger share | Property test: shards are disjoint and cover any set |
| P4 | Parity P4: sandbox command with the local executor | 3.7 except `hosted` and the merge | R1's fan-out tests ported and green |
| P5 | Parity P5: hosted executor | 3.7 item 3; record merge | Blocked on M5 |
| P6 | Parity P6: headless guided setup | 3.10 | R1's setup tests ported; hostile matcher table |
| P7 | Parity P7: language tiers, Rust and workflow matchers | 3.8 | Tier table checked by xtask; every matcher has both examples |
| P8 | Parity P8: supply-chain snapshot, lockfiles and workflow pins | 3.9, closes #45 | Snapshot reproducible from its digest; offline tests |
| P9 | Parity P9: eval corpus and the parity statement | #27; section 2 re-checked row by row | Every row closed or recorded as an Isonomic change |
| P10 | Parity P10: organization rollout | 4.3; `needs-master`, #26, #41 | Every repository calls it; a month inside the slice |

Order: P0, P1, then P2 and P3, P4, with P6 to P8 in parallel; P9 and
P10 close; P5 waits for M5. The review's O1 to O9 precede P3.

## 6. Open decisions

1. The audit slice and the price assumptions (4.2) are Buildout's to
   confirm.
2. Whether a spent ledger should succeed or fail on repositories that
   require `analyze`.
3. Sweeps are stateless: a finding the model does not repeat closes its
   alert, changing `shards` or `rotation` orphans old categories, and
   unchanged files are read again. The fix is state kept between runs,
   private even on a public repository; that store is not designed here.
4. How a maintainer of a public repository gets the detail behind a
   failed `analyze` gate, beyond running `process --diff` locally.

## 7. Review rounds

Each round was a fresh read of this file against the code, the review
and R1; its findings were fixed here.

1. **Parity facts**, twelve findings. R1's partitioner is not a pure
   function, so CI shards split by path hash and the partitioner moved
   to `sandbox`. Also: the matcher count, Rust matchers R1 already has, a
   record field `notify` would have invented, the `init` and `status`
   rows, setup's pause and repair turn.
2. **CI, budget and rules**, twelve findings. The ledger counts job time
   and gates on a whole timeout; "neutral" became success with a notice;
   path filters and per-visibility permissions were dropped; sweeps got
   slots and whole-slot uploads; comment and issue handling were
   bounded; the budget separates capped from estimated minutes.
