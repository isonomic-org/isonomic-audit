# Solidity analysis

Spec section 5.10, track B1. `crates/sol` runs C2's linter on C1's front
end (see `THIRD_PARTY_NOTICES.md`) and hands every diagnostic to the
scanner as a candidate. No compiler is downloaded and nothing is built or
executed.

## What runs

- `scan` detects the `solidity` tag (a `foundry.toml` or any `.sol` file,
  anywhere below the root) and runs the `sol` analyzer after the matchers.
  `--matchers sol` runs it alone.
- Every lint diagnostic becomes a candidate: the slug is `sol-` plus the
  lint ID, the pattern is the lint's message, the lines are those of its
  primary span. From there nothing changes: `process`, `revalidate`,
  SARIF and the CI gate treat it like any other candidate.
- Severity sets the tier: high is precise, medium and low are normal,
  informational, gas and code-size are noisy and off by default.

```toml
# .isonomic-audit/audit.toml
[sol]
severities = ["high", "med", "low"]   # also: "info", "gas", "code-size"
timeBudgetSeconds = 600               # the whole Solidity analysis of one scan; at least 1
memoryLimitMib = 4096                 # one lint run, on Linux; 0 for none
```

`matchers.only` and `matchers.exclude` take the analyzer by its ID, `sol`.

## Projects and imports

A contract belongs to the nearest directory at or above it that holds a
`foundry.toml`; a contract with none belongs to the scan root. Per project:

- `src`, `test`, `script` and `libs` come from `[profile.default]`, with
  the toolchain's defaults (`src`, `test`, `script`, `lib`).
- Remappings come from `remappings` in `foundry.toml`, then
  `remappings.txt`. Each library directory `lib/<name>` also maps `<name>/`
  to its `src/` when it has one and to its top otherwise, brings its own
  `remappings.txt`, and the libraries it vendors are read the same way.
  What the project wrote down wins over what was detected.
- The library directories and `node_modules` are include paths.
- Paths and remapping targets that leave the project are dropped.

Libraries and `node_modules` are read when imported and never linted. As in
C2, files under the test and script directories get only the two lints C2
keeps for them.

## When something does not resolve

A scan never fails on a contract. It fails when no lint run can be started
at all (the scan's own executable is gone, or no process is available):
that is a scan error with its reason, recorded as such with the run under
`stats.analyzerErrors`, and not a list of files that could not be linted.

| Case | What happens |
|---|---|
| An import cannot be resolved | The file gets the lints C2 runs on the syntax tree alone (`crates/sol/src/syntax_lints.rs`, 25 at the pin); the scan output names the file and says the semantic lints were skipped |
| The file does not parse | No lints; the scan output names the file |
| A lint stops unexpectedly | That run is dropped; the scan goes on |
| A file takes a run's whole time limit | Not linted; the scan output names it |
| A file takes more than a run's memory limit | Not linted; the scan output names it and the limit |
| The time budget runs out | Files not yet linted are not; the scan output names them |

The same lines are kept with the run, under `stats.analyzerNotes` in
`runs/<runId>.json`.

One unresolved import stops C1 for the whole run, so when the project's
contracts do not all load together each contract is run on its own, and
only the ones that still fail fall back to the syntax lints.

## Suppression

C2's inline comments are honoured as C2 honours them, and the scan output
counts the suppression comments in the linted files.

## The scan gate

In direct mode (`scan --diff`, `--files`, `--files-from`) a high-severity
lint on a listed contract exits 1 and prints `path:line lint-id`; the same
lines go into `--summary-out`. This is the one case where the `scan` job
of the reusable workflow fails a pull request (spec section 8). Fix the
code, or suppress the line with an inline comment that a reviewer accepts.

The workflow checks out submodules, because a project that keeps its
libraries in `lib/` as submodules has no resolvable imports without them
and would get the syntax-level lints only. They are read, never built.

## L2 highlights

C9's multichain checklist (`THIRD_PARTY_NOTICES.md`) is a tech highlight
for projects that deploy to an L2: block time and production, the
sequencer uptime feed for price reads, per-chain addresses and tokens,
modified opcodes and precompiles, `PUSH0`, address aliasing, cross-chain
messages and cheap gas, then the notes of the chain families C9 tells
apart. There is no deterministic analyzer for these pitfalls; the model
checks them.

```toml
# .isonomic-audit/audit.toml
[sol]
chains = ["<name>", ...]   # names from crates/core/data/l2-chains.json
```

- Which chains: `[sol] chains` when it is set, even to `[]`. Otherwise
  the chains the project's `foundry.toml` files name: the scan root's
  and that of each project a contract of the run belongs to (never one
  under a library directory), at most 32, each read through the root
  jail and capped at 1 MiB; a file that cannot be read or parsed names
  nothing. At most 256 directories of Solidity files are looked up for
  their project, in path order. Read from each file:
  - the key names of `[rpc_endpoints]` and `[etherscan]`, at the top and
    in each `[profile.*]`;
  - `chain` in each `[etherscan]` entry, and `chain_id` and `chain` in
    each `[profile.*]` (a chain ID or a name).

  Values such as endpoint URLs are never followed.
- Key matching: a key is split into lower-case words at every character
  that is not a letter or digit and at camelCase boundaries
  (`<alias>_testnet`, `<alias>-one` and `<alias>Testnet` all give the
  alias as a word). A chain matches when one of its aliases appears as a
  word, or, for a two-word alias, as two words in a row. Any alias word
  counts, whatever the rest of the key says: a key that uses one of the
  single-word aliases for another reason names that chain too. To keep
  that narrow, no alias is a bare two-letter abbreviation that keys use
  for other things; such a chain's short form is listed only with a
  network word after it (`<short>_mainnet`). When an L2 matches, an L1
  whose alias also matched (its test network's name) is dropped.
  Keys split before the last capital of an upper-case run too
  (`ABCDef` is `abc`, `def`). The table lists example keys per chain
  (`keyExamples`), and a test checks that each names its chain alone.
- An unknown name in `[sol] chains` is a config error that lists the
  known ones, so a typo does not drop the notes silently. An L2 the
  table does not list is written `l2` in `[sol] chains` and gets the
  common notes only; `foundry.toml` detection does not find it. At most
  16 names.
- No L2 among the chains (only the L1, or none): no L2 highlight.
- The highlight is the common bullets, then those of each family the
  chains select, each family's after a neutral label. It goes right after
  the Solidity highlight and only with it: in a batch with Solidity files,
  for a project tagged `solidity`. Inside R1's 6,000-unit section budget,
  falling back to R1's one-line list of titles past it; on its own it is
  at most 3,600 units, so a Solidity batch never falls back because of it.
- Each analysis whose prompt carried the L2 highlight records the
  chains in its `modelConfig` as `l2Chains`; the others do not. The
  variant pass after revalidation does not get the highlight.
- Data: the chain table with aliases, chain IDs and families in
  `crates/core/data/l2-chains.json`, the only place chain names are
  kept; the bullets in `crates/agent/prompts/highlights/c9.json`, written
  by `python3 -I xtask/c9/highlights.py <C9 checkout>` (`--check`
  compares) from `xtask/c9/catalogue.json`, pinned by the SHA-256 of
  each C9 file and checklist section.

## Threat profiles

C5's protocol threat profiles (`THIRD_PARTY_NOTICES.md`) are tech
highlights for Solidity batches: for each of C5's eight protocol types,
its ranked adversaries, dominant attack patterns, critical invariants and
what to look for first. The text is C5's, with four lines that name
outside products described instead; C5's temporal and composability
threats and its notes on writing its own report are not ported.

```toml
# .isonomic-audit/audit.toml
[sol]
profiles = ["lending", "dex"]   # names from crates/core/data/threat-profiles.json
```

- Types: `lending`, `dex`, `vault`, `stablecoin`, `derivatives`,
  `liquid-staking`, `bridge`, `governance`, C5's eight. C5 has no NFT or
  token-sale profile, so there is none here. The bridge profile is the
  cross-chain side of rollups with deposit transactions and predeploys,
  beside the L2 highlight's notes for that family.
- Which: `[sol] profiles` when it is set, even to `[]`, in its order (the
  first is the primary type). An unknown name, or one listed twice, is a
  config error that lists the known ones. Otherwise the types detected
  from the run's Solidity files, as C5 classifies a protocol: by the
  density of its signals, the type with the most the primary, the others
  secondary (a hybrid).
- Detection reads the names the code declares, from C1's syntax tree
  (`crates/sol/src/declared.rs`): each contract's, abstract contract's
  and library's name, the contracts it inherits (an interface's `I`
  prefix dropped too), and its functions, modifiers, state variables,
  structs and fields, events, errors, enums and value types, with free
  functions and file-level types. Not read: interfaces and imports (they
  say what a project calls, not what it is), parameters and locals,
  tests and scripts (`.t.sol`, `.s.sol`, `test`, `tests`, `script`,
  `scripts`, `mocks`), the paths `sol_entry_points` leaves out, library
  dependencies, and a file C1 cannot parse. At most 2,000 files read, in
  path order (files left out or not read do not count), 2 MiB each and
  16 MiB in all, through the root jail; parsing runs in a process of its
  own (30 seconds, the lint memory limit). If the parser fails (stops,
  times out, goes over a limit), the run adds no profiles and says so in
  a run warning, so that a failure is not mistaken for no type matching.
  Detection runs once per run, and only when a Solidity file is among the
  files the run processes.
- Signals (`crates/core/data/threat-profiles.json`): word sequences
  matched against the names split into words as config keys are
  (`HEALTH_FACTOR`, `healthFactor` and `getHealthFactor` all hold
  `health factor`); a function signal matches function names only. Each
  name in C5's detection table is ported as one signal or skipped with a
  reason (`x * y = k` is arithmetic; `target` names call targets too); a
  few more come from the rest of C5's rows (`total borrows`, `erc4626`,
  `stability fee`, `relayer`, `quorum` and the like). Some are strong, a
  name the type rarely shares. A type is detected with at least two
  distinct signals, one of them strong, so a token with `mint` and
  `burn`, or a staking pool with `stake` and `unstake`, is no bridge or
  liquid-staking protocol. Ranked by signals, then strong signals, then
  C5's order.
- Detection goes by names, not by what the code means, so some contracts
  get a profile that is close but not exact: a staking contract with a
  withdrawal queue (`withdrawalQueue`, `requestWithdrawal`) gets
  `liquid-staking` (an unbonding queue under another name does not), a
  fee-on-transfer token that swaps and adds liquidity gets `dex`, a
  contract inheriting the tokenised-vault standard (ERC-4626) and
  declaring one more vault name (`deposit`, `totalAssets`) gets `vault`,
  and a multisig with `propose` and `execute` gets `governance`. Where
  that is wrong, `[sol] profiles` names the right types
  (`profiles = ["lending"]`), or `profiles = []` turns them off; either
  replaces detection.
- Placement: after the Solidity highlight and the L2 highlight, only
  with the Solidity one. The first block opens with C5's classification
  line ("Protocol classified as: **A** with **B** characteristics").
- Budget: R1's 6,000-unit section budget holds. The profiles are the
  lowest-priority blocks and give way before R1's one-line fallback, in
  this order until the section fits: all in full; secondaries cut to
  their first checks, last-ranked first; secondaries dropped, last first;
  then the primary cut to its first checks with every secondary short
  again, secondaries dropped as before; then all dropped. A section that
  falls back without them falls back as before and names none. One
  profile in full with the Solidity highlight is under 4,000 units; with
  every L2 family's notes too it is cut to its first checks.
- Each analysis whose prompt carried profiles records them, in full or
  cut, in its `modelConfig` as `threatProfiles`; the others do not. A
  custom prompt template, and the variant pass after revalidation, get
  none.
- Data: the profile text in `crates/agent/prompts/profiles/`, written by
  `python3 -I xtask/c5/lenses.py <C5 checkout>` (`--check` compares),
  pinned by the SHA-256 of C5's file, which also checks the signal table
  against C5's.

## What the scanned repository controls

The analyzer reads only regular files under the scanned directory, up to
4 MiB each. An import, a remapping, a library directory or a source that
leads outside it, by `..`, an absolute path or a symbolic link, is treated
as missing. Nothing from the repository is built or run.
`foundry.toml` and `remappings.txt` are read the same way, up to 1 MiB.

Each lint run is a process of its own: the scan starts a copy of its own
executable for it, with a limit of 120 seconds and 64 MiB of output. C1
walks a syntax tree by recursion and keeps every diagnostic in memory, so
a file can be written to end the process that parses it. Such a run costs
its own files, which the notes name as not linted, and the scan goes on.
Sources nested more than 256 levels deep are refused before parsing as a
cheaper first check.

A run that times out or goes over its memory limit is halved like one
that fails, since the cause may be the size of the group and not one
file. A single file that times out or goes over is not run again, not
even for the syntax-level lints, so no file is timed out on its own
twice; a slow file costs at most log2 N + 1 runs at the limit for a
project of N files. All runs of a scan share one time budget, 600 seconds
by default (`timeBudgetSeconds`, at least 1; to skip the linting, exclude
the `sol` analyzer): five runs at the limit, far more than linting a
large project takes, and the bound on the worst case. On Unix a run ends
when the scan that started it is gone. On Linux it also ends when it
holds more than its memory limit resident, 4 GiB by default
(`memoryLimitMib`): far above what linting takes, below a CI runner's
memory. Both are checked by the run itself every 10 ms, with the standard
library only (`isolate::watch`, which the Rust worker uses too), so a run can pass the memory limit by what it allocates in
that time; the kernel's own limits still apply. The parent is the one
the run saw when it started, so a scan that dies before that is not
noticed (a known gap, left for a follow-up): the run ends when it
finishes, or at once when its request was cut short.

The repository's own files still decide what is linted: its library
directories, its `[sol] severities`, its suppression comments. The gate is
a check for its authors, not a control against them. What it leaves out is
always said in the notes, which the job summary carries: files skipped as
dependencies, files that got the syntax-level lints only, files not read,
and the number of suppression comments. A library directory that holds the
project's `src`, `test` or `script` is ignored. A file that gets the
syntax-level lints only does not fail the gate for lints that need the
whole program; the note names it.

## The copy

`crates/sol/src/linter`, `src/sol`, `src/host/comments`, `src/host/iter.rs`
and `src/host/lint.rs` are C2's source at its pin, with `testdata/` and
`docs/` beside them. They are written only by:

```
python3 xtask/c2/vendor.py <C2 checkout>            # rewrite the copy
python3 xtask/c2/vendor.py <C2 checkout> --check    # compare with the tree
```

The script is the whole record of what differs from C2: references to
C2's other crates point at `src/host/mod.rs`, output goes to the host, and
files over the repository's size limit are cut into `<name>_parts/`. The
copied files keep C2's formatting and their own licence header.

Ours: `src/host/mod.rs`, `run.rs`, `project.rs`, `analyzer.rs`.

The script refuses a checkout that is not at the pin. `--check` is run by
hand before a change to the copy is merged; it is not a CI job, since CI
has no C2 checkout.

To move the pin: check out C2 at the new commit, set `PIN` in the script,
run it, set C1 to the version that commit requires, and run the tests.
`tests/reference_output.rs` lints each of C2's test contracts with the
flags it names and compares the rendered output with C2's expected file.

## Not done here

- C2's `[lint]` table in `foundry.toml` (excluded lints, ignored paths,
  per-lint settings) is not read; severities come from `audit.toml`.
- Automatic remapping detection covers the cases above, not everything
  C2's toolchain infers. A project that needs more writes it in
  `remappings.txt`.
- The gap detectors and further detectors (tracks B2 and B3).
