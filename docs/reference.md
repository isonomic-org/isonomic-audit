# Reference

Isonomic Audit is a port of R1 (see `THIRD_PARTY_NOTICES.md`).

## The pin

| | |
|---|---|
| R1 commit | `895e0bc6fa17e9bb6219c3d88edebc8c6a26fa79` |
| Date | 23 Nov 2026 |
| Pinned on | 26 Nov 2026 |

Every port is made from this commit. Moving the pin is a needs-master
change: it comes with re-run parity checks (`docs/parity.md`) and a list of
what changed in R1 between the two commits.

The blockchain layer has its own references, C1 to C9. C2 is copied as
source at commit `4be7c860532ece6069edfd459ec55f3a10b46a3b`, and C1 is the
version that commit requires (`docs/solidity.md`). The copied files are the
one place outside `THIRD_PARTY_NOTICES.md` where an outside project's own
names appear, because they are kept unchanged.

## How to port

1. Read the R1 files a module names (architecture v0.4, section 4) at the pin.
2. Write the Rust equivalent with the same behaviour, field names and edge
   cases. R1's code wins over its docs and over the spec's summaries of it.
3. Only the spec's "Isonomic change" items differ. Each one is listed below
   when it lands, with where it lives.
4. Port R1's tests for the module and add the ones the spec's section 9 lists.

## Isonomic changes made so far

| Change | Where |
|---|---|
| Unknown JSON fields are kept on a round trip (R1 drops them) | `crates/core/src/types.rs` |
| Keys keep the order they were read in, so an unchanged record is rewritten byte for byte | `crates/core/src/schema.rs` |
| Every record write is a temp file plus rename (R1 writes records and run metadata in place) | `crates/core/src/store.rs` |
| The data root is `.isonomic-audit/data`, overridden by `ISONOMIC_AUDIT_DATA_ROOT` | `crates/core/src/paths.rs` |
| Config is `.isonomic-audit/audit.toml`, unknown keys refused, with the `[ai]` table of the spec's section 6 | `crates/core/src/config.rs` |
| `matchers.only` and `matchers.exclude` are applied (R1 documents them but its code at the pin does not read them) | `crates/core/src/config.rs` |
| Extension points are compiled-in traits, not loaded plugins | `crates/core/src/registry.rs` |
| A backend-specific stderr field on analysis entries is kept as read and never written | `crates/core/src/types.rs` |
| The walk ignores `.isonomic-audit/data` in place of R1's own data directory | `crates/scanner/src/walk.rs` |
| Symlinked directories are never entered; a symlinked file is kept only when its target is inside the root | `crates/scanner/src/walk.rs` |
| A listed file (`--files`, `--diff`) that leaves the root, directly or through a symlink, is skipped like a missing one | `crates/scanner/src/scan/mod.rs` |
| Project analyzers: a second extension point beside matchers, run once per scan over the file list (spec 5.10) | `crates/core/src/registry.rs`, `crates/scanner/src/scan/analyze.rs` |
| The `solidity` and `rust-chain` tech tags, detected below the root | `crates/scanner/src/chain_tech.rs` |
| A high-severity Solidity lint on a changed contract fails a direct-mode `scan` | `crates/cli/src/commands/scan_direct.rs` |
| Regexes run on a linear-time engine; R1's JavaScript patterns are translated, and look-behind is emulated in code | `crates/scanner/src/jsre.rs`, matchers |
| Project matchers are declarative TOML in `.isonomic-audit/matchers/*.toml`, one spec per file, R1's field names and validation; no code plugins | `crates/scanner/src/declarative.rs` |
| The Isonomic pack (seven Rust matchers) runs after R1's built-ins, kept in its own directory | `crates/scanner/src/matchers/isonomic/` |
| `init` writes `.isonomic-audit/audit.toml` in the codebase (or adds to one above the current directory); no workspace, package install or interactive setup | `crates/cli/src/commands/init.rs` |
| With no project declared, a command uses the one project the data directory holds (what a direct-mode run created) | `crates/cli/src/workspace.rs` |
| `--config <file>` reads the config from that file instead of looking for one; relative paths in it resolve as if it were `.isonomic-audit/audit.toml` in the current directory; `init`, which writes that file, refuses it | `crates/cli/src/main.rs`, `crates/cli/src/workspace.rs` |
| In isonomic mode the API key is only sent to the default endpoint's host, or to the host `ISONOMIC_AUDIT_TRUSTED_HOST` names; any other `ai.baseUrl`, or one without https (http is allowed only for a loopback host), is refused before the key is read | `crates/model/src/build.rs` |
| CLI colours go to a terminal only and honour `NO_COLOR` | `crates/cli/src/style.rs` |
| The model is reached as a chat API through one client with three modes (the Isonomic AI API, a loopback-only local endpoint, replay), with an attestation hook that fails closed | `crates/model/` |
| The agent runs its own loop with eight read-only tools jailed to the root (R1's seven and `sol_entry_points`); `.git` is refused because a checkout's config can hold a credential; git runs with no repo-configured command (hooks, pager, fsmonitor, external diff, textconv) | `crates/agent/src/tools/` |
| Prompt text lives in data files extracted from R1 (`cargo xtask prompts`), with one wrapper difference listed in `wrapper-differences.json` | `crates/agent/prompts/` |
| Highlights for Rust, GPUI and Solidity; `.sol` maps to `solidity`; `gpui` in `Cargo.toml` adds the `gpui` tag | `crates/agent/prompts/highlights/isonomic.json`, `crates/scanner/src/tech.rs` |
| C5's protocol threat profiles: eight types' text after the Solidity and L2 highlights in Solidity batches, for the types `[sol] profiles` names or detection from declared names finds; the first blocks to give way to the section budget (`docs/solidity.md`, "Threat profiles"). Changed from C5: four lines naming outside products describe them instead; C5's heading, report-writing notes, temporal and composability threats are not ported; C5's detection table, read by a model there, is a table of word signals over C1's syntax tree here | `crates/agent/prompts/profiles/`, `crates/agent/src/prompt/profiles.rs`, `crates/core/data/threat-profiles.json`, `crates/core/src/profiles.rs`, `crates/sol/src/declared.rs` |
| The L2 highlight: C9's notes, common and per chain family, after the Solidity highlight in Solidity batches, for the chains `[sol] chains` or `foundry.toml` names (`docs/solidity.md`, "L2 highlights") | `crates/agent/prompts/highlights/c9.json`, `crates/core/src/chains.rs`, `crates/sol/src/chains.rs` |
| The investigator's loop is ours: tool turns until the answer, `--max-turns` (default 40) and a per-batch token budget, one final-answer ask on a limit, one corrective turn for a malformed tool call; then R1's JSON repair turn, field-repair turns and refusal follow-up, as tool-less turns in the same conversation. The final-answer and corrective texts are ours (`prompts/final-answer.md`, `prompts/malformed-tool.md`) | `crates/agent/src/investigator/` |
| `process` batches one file at a time by default (R1: five), for open-weight models | `crates/pipeline/src/batch.rs` |
| `process` adds `--max-tokens` and `--max-duration` beside R1's cost limit, and `--max-cost-usd` on the command line; each stops new batches, cancels the ones in flight and returns unlaunched claims to `pending` | `crates/pipeline/src/process/` |
| `modelConfig` on runs and analyses carries `promptVersion`, the R1 pin plus our revision of the prompt data | `crates/pipeline/src/process/mod.rs` |
| Lenses, the context pass, `specDocs`, the blast radius and the variant pass after revalidation (spec 5.10) are in `docs/lenses.md` | `crates/agent/src/prompt/`, `crates/pipeline/src/process/batches/`, `crates/pipeline/src/revalidate/variants.rs` |
| R1's content-filter brake and per-file retry are not ported: they react to a provider's content-filter refusal, which the Isonomic AI API does not classify | `crates/pipeline/src/process/mod.rs` |
| Claim renewal and record writes share a lock, since batches run on threads (R1's single thread made this implicit) | `crates/pipeline/src/process/batches.rs` |
| Human output goes to stderr (spec 5.7); R1 prints to stdout | `crates/cli/src/` |
| A quota stop prints one message for the Isonomic AI API, not R1's per-provider remediation | `crates/cli/src/commands/process.rs` |
| Revalidation verdicts are typed: an entry that is not an object, or whose `verdict` is not one of the five the model may give, is dropped and then asked for again by the id-repair turn; an unknown `adjustedSeverity` is ignored. R1 casts the array as is | `crates/agent/src/parse/verdicts.rs` |
| `revalidate` batches one file at a time by default (R1: five), and its content-filter brake and per-file block retries are not ported, as for `process` | `crates/pipeline/src/revalidate/` |
| Triage uses the configured model through the same client, one tool-less turn per thirty findings; R1 calls its own provider SDK. Entries with a missing or unknown field are dropped (R1 stores them as given). The run is recorded as R1 records it: type `revalidate`, agent type `triage` | `crates/agent/src/triage.rs`, `crates/pipeline/src/triage.rs` |
| The revalidation prompt's per-file git history runs through the hardened git runner with the path as a literal pathspec | `crates/agent/src/tools/git.rs` |
| `enrich` and the per-file hook in `process` and `revalidate` run git through the same hardened runner (the checkout is untrusted), with the record's path as a literal pathspec; the committer index reads at most 512 MB of log (R1: 2 GB) | `crates/pipeline/src/enrich/mod.rs` |
| A built-in CODEOWNERS provider fills the Ownership slot when the checkout has one (`.github/`, root, `docs/`): last matching rule wins, users and emails become contributors, teams become escalation teams with no manager or on-call, every owner is an approver. It needs no origin remote, so `Ownership` gains `needs_repo` (default true, R1's behaviour) | `crates/pipeline/src/enrich/codeowners.rs`, `crates/core/src/registry.rs` |
| `enrich` does not commit and push the data directory afterwards | `crates/cli/src/commands/enrich.rs` |
| Direct mode's git calls run through the hardened runner; `--diff` refuses a value starting with `-`, and a listed path that is a symlink out of the root is dropped | `crates/pipeline/src/files.rs` |
| `--fail-on <severity>` (direct mode): only findings this run produced at or above it set exit 1. `--public` (direct mode): the PR comment carries counts by severity only, and the log leaves out the source label, agent progress and warnings (spec 7.6). Either flag outside direct mode is an error | `crates/cli/src/commands/direct.rs` |
| `revalidate --fail-on <severity>`: exit 1 while a finding at or above it is not revalidated as false positive, fixed or duplicate. `revalidate --public`: no paths or titles in the log. Isonomic addition (spec 5.5, 8): the check gates after revalidation; R1 gates before it | `crates/cli/src/commands/revalidate.rs` |
| `revalidate --max-cost-usd`, `--max-tokens`, `--max-duration`: the first budget crossed stops the run with exit 1; verdicts so far are kept. Isonomic addition (spec 5.5) | `crates/pipeline/src/revalidate/invoke.rs` |
| One budget guard for `process`, `revalidate` with its variant passes, and the maturity pass: it owns the token, cost and duration limits and the cancel, and gives each run one stop reason (cost, tokens, duration, usage not reported, quota, cancelled). Whatever stops a run, no new work starts, work in flight is cancelled, the workers are awaited and the run is closed `done` with its stats; a cancelled `revalidate` now returns its outcome instead of an error, and a cancelled `process` hands unlaunched claims back as a budget stop does. The cost limit, like the token limit, is counted run-wide per model reply, so a session asks for its final answer at the turn that crosses it. A limit of zero stops the run before its first model call | `crates/pipeline/src/budget.rs`, `crates/core/src/registry.rs` (`TokenMeter`), `crates/agent/src/investigator/session.rs` |
| `--budget-file <path>` on `process` (direct mode too) and `revalidate`: one budget across the commands of a job. The first command creates the file from its own limits (tokens, cost, and a deadline from `--max-duration`); a later command runs under what is left, or its own limit where that is lower, and each adds what it spent when it ends. A file with nothing left stops the command before its first model call. JSON with seven fixed keys, at most 64 KiB, created whole and rewritten atomically under an advisory lock on `<path>.lock`, which the operating system drops when its holder exits, so a command killed while updating blocks no later one; anything else in it is an error. A run adds what it spent however it ends: done, stopped, failed with an error or ended by a signal. When the file cannot be updated the command still reports its run, warns, and exits 1 where it would have exited 0 | `crates/pipeline/src/budget/file.rs`, `crates/cli/src/commands/budget.rs` |
| Direct mode fails closed on an unenforceable token limit: with a token limit set (its own or the budget file's) and a model reply that reports no token usage, the run stops and exits 1. The budget file carries this to the `revalidate` that follows | `crates/pipeline/src/budget.rs`, `crates/cli/src/commands/direct.rs` |
| `scan` direct mode with `--summary-out`: scans only the named files and writes matcher slugs and counts as markdown. Isonomic addition (spec 8); R1's `scan` has no file sources | `crates/cli/src/commands/scan_direct.rs` |
| The PR comment's severity badges are plain text and its footer names the tool without a link | `crates/report/src/pr_comment.rs` |
| `export --format sarif` writes SARIF 2.1.0: rule per vulnSlug, level and `security-severity` from severity, `isonomicFindingId/v1` as the partial fingerprint, paths under `%SRCROOT%`. It takes the same filters as the JSON export | `crates/report/src/sarif.rs` |
| Solidity slug catalogue (spec 5.10): C7's classes are `sol-*` slugs with notes in R1's format, listed in every Solidity lens; each carries an SC label shown in `report.md`, export labels and SARIF (`docs/slugs.md`) | `xtask/c7/slugs.py`, `crates/core/src/sc_label.rs`, `crates/report/` |
| `report` and `metrics` print to stderr; `export` writes JSON and SARIF to stdout when there is no `--out`, and its progress to stderr | `crates/cli/src/commands/` |
| `report --maturity` (Isonomic addition, architecture v0.4 readiness report, from C6's code-maturity assessment): for a project tagged `solidity` (refused otherwise), writes `reports/maturity.md` and `maturity.json`, C6's nine categories rated Missing (0) to Strong (4) by C6's rules, for the external auditors; never a gate. Deterministic facts: findings by severity, verdict and slug (a slug or lens name hints its category, by whole words), runs, the last full scan's checks (a scan over named files only when there is no full one, and the report says so), lenses run, entry points (`sol_entry_points`'s listing, outside tests and `lib/`, sources read until the parser's 64 MiB is spent and the rest counted skipped), test files, fuzz and invariant functions, CI workflows, documents. One pass of the investigator, read-only tools, the facts fenced and capped at 12 KiB; the answer (at most 48 KiB) must be one JSON object, the whole text or a fence that starts a line, naming C6's categories and ratings: unknown categories, ratings and duplicates are dropped with a note, text is capped, missing categories are listed unrated, and an answer with none usable is dumped in the debug directory, at most 256 KiB of it. `--max-tokens` and `--max-cost-usd` wind the pass down to its final answer, `--max-duration` and Ctrl-C stop it, a spent budget stops it before it starts; with `--max-cost-usd` and an API that reports no price, the pass warns once and the report says the limit was not enforced. What the pass spent is reported however it ended; the store's records and runs are not written, and the debug dump is the only file written under the project's data. The Markdown escapes every value from the model, the store or the checkout (backslash before Markdown and HTML syntax characters and a leading list or heading marker), and the facts block is a fence longer than any backtick run in it. Both documents are written to temporary files and renamed into place together, the JSON first; a failed write replaces neither. Refused when `CI` or `GITHUB_ACTIONS` is set unless `--allow-ci`. Exit 1 only when the pass gave no usable ratings (the facts are still written). Adapted by hand (`prompts/lenses/c6/code-maturity.md`): the interactive questions become things to look for in the repository's documents, the rationalization table becomes one paragraph, the time estimate, example report and roadmap are not ported | `crates/pipeline/src/maturity/`, `crates/agent/src/prompt/maturity.rs`, `crates/agent/src/parse/maturity.rs`, `crates/cli/src/commands/maturity.rs` |

## Matcher data

R1's matchers name frameworks, libraries and services in their regexes,
labels, descriptions and examples (a route helper, a package name, a
hosted endpoint). These are kept verbatim: they are what the matchers
match, and changing them would change behaviour. The rule against naming
outside products applies to this repository's own prose, not to matcher
data copied from R1 or to the fixtures built from it.

## Where R1's code differs from the spec's summary

- The refusal follow-up runs after every batch, not only when a batch
  looks refused or skipped. R1's code wins.
- Resuming a run with `--run-id` does not take back that run's own
  `processing` claims; a new run reclaims them once the old run is
  `error` or its process is gone. R1's code wins.
- R1's direct mode still sorts by noise tier, though a comment says it
  bypasses the sort. The code wins.

- Run IDs end in 16 hex characters, not 4 (`generateRunId`). Older records
  carry 4; both are read.
- Re-investigation dedups on slug plus the title trimmed and lower-cased,
  not on the exact title.
