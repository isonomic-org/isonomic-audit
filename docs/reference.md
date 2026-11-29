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
| CLI colours go to a terminal only and honour `NO_COLOR` | `crates/cli/src/style.rs` |
| The model is reached as a chat API through one client with three modes (the Isonomic AI API, a loopback-only local endpoint, replay), with an attestation hook that fails closed | `crates/model/` |
| The agent runs its own loop with eight read-only tools jailed to the root (R1's seven and `sol_entry_points`); `.git` is refused because a checkout's config can hold a credential; git runs with no repo-configured command (hooks, pager, fsmonitor, external diff, textconv) | `crates/agent/src/tools/` |
| Prompt text lives in data files extracted from R1 (`cargo xtask prompts`), with one wrapper difference listed in `wrapper-differences.json` | `crates/agent/prompts/` |
| Highlights for Rust, GPUI and Solidity; `.sol` maps to `solidity`; `gpui` in `Cargo.toml` adds the `gpui` tag | `crates/agent/prompts/highlights/isonomic.json`, `crates/scanner/src/tech.rs` |
| The investigator's loop is ours: tool turns until the answer, `--max-turns` (default 40) and a per-batch token budget, one final-answer ask on a limit, one corrective turn for a malformed tool call; then R1's JSON repair turn, field-repair turns and refusal follow-up, as tool-less turns in the same conversation. The final-answer and corrective texts are ours (`prompts/final-answer.md`, `prompts/malformed-tool.md`) | `crates/agent/src/investigator/` |
| `process` batches one file at a time by default (R1: five), for open-weight models | `crates/pipeline/src/batch.rs` |
| `process` adds `--max-tokens` and `--max-duration` beside R1's cost limit, and `--max-cost-usd` on the command line; each stops new batches, cancels the ones in flight and returns unlaunched claims to `pending` | `crates/pipeline/src/process/` |
| `modelConfig` on runs and analyses carries `promptVersion`, the R1 pin plus our revision of the prompt data | `crates/pipeline/src/process/mod.rs` |
| Lenses (spec 5.10): after the default pass, `process` runs one more pass per lens that applies to a file (by project tech tag and file language), with the lens fragment appended to the prompt under `## Lens: <title>` and its name in that entry's `modelConfig.lens`. Which files get them is `--lenses` or `[process] lenses` (`none`, `changed`, `all`); the default is `changed` with `--diff`, `--diff-staged` or `--diff-working`, `all` in a full run and `none` with `--files` or `--files-from`; `changed` is a direct-mode run's file list, so in direct mode `changed` and `all` select the same files. A file stays claimed until its last pass and gets the `--reinvestigate N` marker only then; a failed pass or a stop between passes marks it `error`, findings kept, and the next run (same marker included) takes it again. The built-in catalogs are `prompts/lenses/catalog.json` (C5) and `prompts/lenses/c6/catalog.json` (C6), read in that order; a lens may list shared files appended after its own text | `crates/agent/src/prompt/lens.rs`, `crates/pipeline/src/process/batches/passes.rs`, `crates/cli/src/commands/common.rs` |
| Solidity lens set (spec 5.10): C5's twelve attack lenses, each with C5's shared rules after it, on Solidity files of a `solidity` project. Written by `xtask/c5/lenses.py` with four changes: the title line goes (the lens title is the heading), headings move under `## Lens:`, "Add to FINDINGs:" asks for the fields in the finding's `description`, and outside product names are replaced with neutral descriptions (its `NAMES` table). The shared rules are adapted by hand: C5's bundle and tool notes become a scope paragraph that names the other lenses and `sol_entry_points`; its FINDING and LEAD blocks map onto the JSON output (a LEAD is a `low`-confidence finding whose description starts `LEAD:`; `group_key` is dropped, since revalidation's duplicate verdict dedupes); C5's per-agent prompt (what a finding looks like, the seam for gap lenses) is folded in; its report-language rules and its senior-auditor method are not ported | `crates/agent/prompts/lenses/`, `xtask/c5/lenses.py` |
| `sol_entry_points(path)`: C5's entry-point script on C1's syntax tree: every non-view, non-pure `external` or `public` function with a body in a contract, abstract contract or library, plus `receive` and `fallback`, as C5 prints them; paths with `/interfaces/` or `/mock/` skipped. Isonomic change: a file with any parse error, even one C1 recovers from, is listed as skipped (C5 reads headers with regular expressions), so files older than C1 parses come back skipped (the unnamed `function ()` fallback of 0.5 and earlier; `constant`, `var` and `throw` before 0.5); one call parses at most 64 MiB of source; the worker holds at most 4 GiB; files are read through the jail and the parse runs in a process of its own (`sol-entry-points`) in the CLI; at most `list_entries` files per call | `crates/sol/src/entry_points.rs`, `crates/agent/src/tools/sol.rs` |
| Solidity revalidation (spec 5.10): when a revalidation batch has findings in a `.sol` file, C5's four gates, safe patterns, do-not-report list, lead promotion and deduplication rules go in ahead of R1's output format. Rejected is `false-positive`, demoted is `uncertain`, confirmed is `true-positive`; C5's dedup becomes `duplicate` within one function. C5's confidence score is not ported (R1's verdict has none). Other batches get R1's prompt unchanged | `crates/agent/prompts/revalidate/solidity-gates.md`, `crates/agent/src/prompt/revalidate.rs` |
| Lens requirements (spec 5.10): a catalog entry may list `requires`, all of which a file must have beyond the lens's tech tag and language: `rust-chain-crate` (the file's crate, the nearest directory up to the root whose `Cargo.toml` has `[package]`, depends on chain or key-handling crates, the `rust-chain` test), C6's capability flags `has-unsafe`, `has-ffi`, `has-concurrency`, `has-async`, `has-packed-repr` and `has-fs-io` (true when any `.rs` file of the crate matches C6's probe regex, worked out once per crate and run, off the async workers; the crate's files are those under its directory, not entering `target/`, `vendor/`, `node_modules/`, `.git/`, symbolic links or nested directories with a manifest of their own (another package, or one that does not parse, whose files then have no crate), at most 5000 files and 64 MiB, with a run warning when that cap is hit; `has-async` also when the crate depends on `tokio`, `async-std`, `futures` or `smol`), and `external-erc20-call`. This is the per-crate scoping the spec asks for: Rust lenses run only on files of `rust-chain` crates in a `rust-chain` project, and under `lenses = "changed"` only on changed files; `lenses = "all"` lifts the second limit, not the first. Built-in catalogs are read in order: `catalog.json` (C5), then `c6/catalog.json` | `crates/agent/src/prompt/lens_facts.rs`, `crates/scanner/src/rust_crate.rs`, `crates/pipeline/src/process/batches/facts.rs` |
| Rust lens set (spec 5.10): C6's fifteen review clusters, in its manifest's order, one lens each (`rs-<cluster>`): the cluster prompt, then the per-class prompts its manifest lists, each under `#### Pass: <bug class> (<prefix>)`, then the Rust shared rules. Written by `xtask/c6/lenses.py` with these changes: front matter and title line go; headings move under `## Lens:`; search seeds name the `search` tool instead of C6's search command; lines naming outside tools, companies and projects, or C6's orchestrator, are replaced (its `names.json`); crate and API identifiers the patterns match in code are kept. A cluster's manifest gate is its `requires`; a pass's own gate (four passes need `has_unsafe`) is not a lens requirement: the pass is in the text whatever the crate has, its heading saying it requires the flag. C6's run planning (splitting clusters across workers, coverage files, finding files) is not ported. The shared rules are adapted by hand from C6's worker: the threat model is fixed at `BOTH`; findings go into the JSON output (`vulnSlug` is the bug class, the function leads the title, `(file-level)` for none), and its judges are revalidation | `crates/agent/prompts/lenses/c6/`, `xtask/c6/lenses.py` |
| Key-material lenses (spec 5.10): on the same files as the Rust set, `rs-zeroization` (C6's zeroisation audit, source-level guidance only: approved wipe APIs, the five source-level finding categories, detection steps, fixes, rationalizations, adapted by hand, followed by its Rust pattern catalogue's sections A, B and D as written by the generator, without the lines on what its scripts cannot detect) and `rs-constant-time` (C6's constant-time analysis, the triage guidance and constant-time patterns, adapted by hand to source reading: C6 compiles the code and reads the assembly, which is not done here) | `crates/agent/prompts/lenses/c6/` |
| Token-integration lens (spec 5.10): `sol-token-integration`, C6's token integration checklist (ERC-20 conformity, extension risks, the 24 weird-token patterns, integration safety, rationalizations), adapted by hand with named tokens and products replaced by descriptions and its tool runs, on-chain queries and token-implementation sections left out, followed by C5's Solidity shared rules. It runs only on Solidity files that call ERC-20 functions on another contract: a member call, on something other than `this` or `super`, to an ERC-20 function or safe-transfer wrapper with that function's positional argument count, outside comments and strings. Named-argument calls are missed; an argument list is read up to a `;`, a `{` outside brackets or 2048 bytes, and at most 4096 candidate calls of a file are looked at | `crates/agent/prompts/lenses/c6/sol-token-integration.md`, `crates/agent/src/prompt/lens_facts.rs` |
| Rust revalidation (spec 5.10): when a revalidation batch has findings in a `.rs` file, C6's dedup judge (tiers 1 to 4) and its false-positive and severity judge go in ahead of R1's output format, after the Solidity gates when both are present. Dedup becomes `duplicate` within one file; the primary is the higher confidence, then the first listed (C6's carry-forward guard is not ported: earlier verdicts are not in the prompt). TRUE_POSITIVE is `true-positive`, LIKELY_TP `uncertain`, LIKELY_FP, FALSE_POSITIVE and OUT_OF_SCOPE `false-positive`; C6's severity is `adjustedSeverity`, CRITICAL, HIGH and MEDIUM as themselves and LOW as `BUG`; the threat model is `BOTH`. Its file edits, summaries, report and SARIF steps are not ported | `crates/agent/prompts/revalidate/rust-judges.md`, `crates/agent/src/prompt/revalidate.rs` |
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
| `scan` direct mode with `--summary-out`: scans only the named files and writes matcher slugs and counts as markdown. Isonomic addition (spec 8); R1's `scan` has no file sources | `crates/cli/src/commands/scan_direct.rs` |
| The PR comment's severity badges are plain text and its footer names the tool without a link | `crates/report/src/pr_comment.rs` |
| `export --format sarif` writes SARIF 2.1.0: rule per vulnSlug, level and `security-severity` from severity, `isonomicFindingId/v1` as the partial fingerprint, paths under `%SRCROOT%`. It takes the same filters as the JSON export | `crates/report/src/sarif.rs` |
| Solidity slug catalogue (spec 5.10): C7's classes are `sol-*` slugs with notes in R1's format, listed in every Solidity lens; each carries an SC label shown in `report.md`, export labels and SARIF (`docs/slugs.md`) | `xtask/c7/slugs.py`, `crates/core/src/sc_label.rs`, `crates/report/` |
| `report` and `metrics` print to stderr; `export` writes JSON and SARIF to stdout when there is no `--out`, and its progress to stderr | `crates/cli/src/commands/` |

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
