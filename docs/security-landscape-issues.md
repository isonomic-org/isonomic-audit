# Planned coverage issues

One issue per feature that `docs/security-landscape.md` section 5 marks
"planned". Features already built, or tracked by an open issue (#27, #34,
#35, #41, #45, #47), have none. These are drafts, numbered as the matrix
cites them: none is filed yet. Each is to be filed in this repository
with its area label; the `area:` labels do not exist yet and are created
with the first issue that uses them.

Every issue carries the standing rules without repeating them: tests
ship with the module, hermetic and without panics on any input
(`CONTRIBUTING.md` rules 8, 11, 12); every file is read through
`isonomic_audit_core::isolate` with a size cap and candidate caps, as
`docs/supply-chain.md` describes; nothing is fetched and nothing from
the scanned checkout is built or run (rule 5); a new dependency needs
its line in `docs/dependencies.md`; anything adapted gets its entry in
`THIRD_PARTY_NOTICES.md` and its licence text.

| # | Title | Label |
|---|---|---|
| 1 | supply: dependencies from outside the registry and lockfile entries without integrity | `area:supply-chain` |
| 2 | supply: yanked crate versions from an operator-provided index | `area:supply-chain` |
| 3 | supply: actions as an advisory ecosystem | `area:supply-chain` |
| 4 | supply: Python requirements and lockfiles | `area:supply-chain` |
| 5 | rs: detectors for lossy casts, unchecked arithmetic and indexing | `area:rust` |
| 6 | rs: opt-in for security-critical crates that are not chain-facing | `area:rust` |
| 7 | report: readiness report for Rust projects | `area:report` |
| 8 | sol: gap list against T24 and ports under its licence | `area:solidity` |
| 9 | lens: signer service and contract agree on what is signed | `area:solidity` |
| 10 | scanner: secret formats and key blocks in files | `area:secrets` |
| 11 | scan: secrets in history | `area:secrets` |
| 12 | ci: structured workflow analyzer | `area:ci` |
| 13 | import: other tools' results as candidates | `area:ci` |
| 14 | release: dependency list in the binary and a bill of materials | `area:release` |
| 15 | Request to the three launch repositories: mutation testing in the nightly job | `area:solidity`, `needs-master` |

## 1. supply: outside-registry sources and missing integrity

T3 checks where each crate comes from; npm lockfiles record the same.
Today such packages are left out of the advisory match and say nothing.

- A new slug `supply-outside-registry` (tier normal) on: a `Cargo.lock`
  package whose source is a git address without a full commit, or a
  registry other than the public one; a `package-lock.json` entry
  resolved from git, a plain-http address or a host other than the
  public registry; an entry of lockfile version 2 or 3 with no
  `integrity`.
- A git source pinned to a full commit, a path package and a workspace
  package are not candidates.
- `[supply] allowedSources` in `audit.toml` lists accepted hosts and
  organizations; a listed one is not a candidate.
- A vulnerable and a remediated case for each form; `docs/supply-chain.md`
  updated.

## 2. supply: yanked crate versions

T1 and T3 report yanked versions from the registry index, which a scan
cannot fetch.

- `ISONOMIC_AUDIT_CRATE_INDEX` names a directory holding a checkout or
  snapshot of the registry index; the operator sets it, the scanned
  repository cannot.
- A locked registry package whose index entry has `yanked: true` is a
  `supply-yanked` candidate (tier normal) on its lockfile line.
- Without the variable, or when it is not a directory, the notes say the
  check did not run and why. Only the index files of locked packages are
  read.

## 3. supply: actions as an advisory ecosystem

A workflow's `uses:` lines are dependencies. The mutable-ref pattern is
already a candidate; a known-vulnerable version is not.

- The open advisory form accepts the ecosystem `GitHub Actions`
  (`owner/name`, tag versions).
- Every `uses: owner/name@ref` and `uses: owner/name/path@ref` in
  `.github/workflows/` and `.github/actions/` is read with a YAML-aware
  line index; a tag ref is matched as a version; a full commit ref is
  named in the notes as not matched (no history is fetched).
- A match is a `supply-known-vulnerability` candidate on the `uses:`
  line. Local (`./`) and container (`docker://`) uses are left out.

## 4. supply: Python requirements and lockfiles

One repository has a `requirements.txt`; T44 and T36 cover this ground.

- `requirements.txt` lines pinned with `==` (hash options and comments
  tolerated, includes followed inside the jail), `uv.lock` and
  `poetry.lock` are read; ecosystem `PyPI` in the open form, names
  compared under the normalisation the ecosystem defines.
- An unpinned requirement is named in the notes, not matched.
- `supply-known-vulnerability` and `supply-unmaintained` apply; a
  vulnerable and a remediated case for each file form.

## 5. rs: lossy casts, unchecked arithmetic and indexing

T6's restriction group names the patterns C8's ten detectors lack. They
are written from the lint descriptions onto the source-level framework
in `crates/rs`; T6 is MIT OR Apache-2.0.

- `rs-lossy-cast` (an `as` cast between integer types that can truncate
  or change sign, where both types are spelled in the file),
  `rs-unchecked-arithmetic` (`+`, `-`, `*` and their assignments on
  integer-typed bindings in a crate whose profile leaves overflow checks
  off) and `rs-unchecked-index` (indexing or slicing by a non-literal),
  all tier noisy, with the test-code exclusions `docs/rs.md` describes.
- Each has a vulnerable and a remediated case and a note in
  `docs/rs-not-ported.md` on what reading source instead of types
  misses.
- The caps of `docs/rs.md` apply; no candidate fails a direct scan on
  its own.

## 6. rs: opt-in for security-critical crates that are not chain-facing

The Rust analyzer and the C6 lenses run only where a crate depends on
chain or key-handling crates. Section 3 lists level 2 repositories
(identity and grants, the VM boundary, the agent loop, model file
parsing) that qualify by what they do, not by what they depend on.

- `[rs] crates` in `audit.toml` lists package names or directory globs
  that are treated as the `rust-chain` test treats a chain crate, for
  the analyzer and for lens requirements; an unknown name is a config
  error.
- Nothing changes for a project without the key; the default stays as
  it is, and the chain-only lenses (token integration and the like)
  stay off for opted-in crates.
- Tests cover a workspace with one opted-in and one plain crate, through
  `scan` and through lens selection; `docs/rs.md` and `docs/lenses.md`
  updated.

## 7. report: readiness report for Rust projects

`report --maturity` is refused outside a `solidity` project. For Rust
the same document would carry the facts T4, T7, T8, T9 and T33 are run
to learn, read from files only.

- Accepted for a project with the `rust-chain` tag or `[rs] crates`.
- Deterministic facts: per own crate, counts of unsafe blocks,
  functions, impls and traits (T4's categories, test code apart); fuzz
  targets (`fuzz/` manifests and targets); model-checking and
  property-test harnesses by attribute; whether a workflow runs each;
  pinned toolchain; committed lockfile; `SECURITY.md`, `CODEOWNERS` and
  a dependency-update config present; a dependency policy file present.
- The categories and scale are C6's, with the Solidity-only ones marked
  not applicable; never a gate; the Solidity report is unchanged, byte
  for byte, on its snapshots.

## 8. sol: gap list against T24

#34 ports the 27 detectors only C4 has, and C4 is AGPL-3.0. T24 is ISC
and overlaps much of that ground.

- `docs/sol-t24-gap.md`, by the method of `docs/sol-c3-gap.md`: T24's
  detectors at a pin, which C2 or the C3 ports cover, which remain, and
  which of C4's 27 each remaining one corresponds to.
- The remaining ones are ported onto C2's framework in `crates/sol`,
  each matching T24's expected output on its own test contracts, vendored
  by an `xtask/t24` script as C3's are.
- The issue records, for the owner, what of #34 is then still only in
  C4. It does not close #34 and does not touch its draft pull request.

## 9. lens: signer service and contract agree on what is signed

A sale or claim contract that accepts a signed authorization depends on
a service producing exactly the bytes the contract checks. No surveyed
tool reads both sides.

- A lens `sol-signer-agreement`, on Solidity files that recover or check
  a typed-data signature, requiring that the project also holds
  TypeScript, JavaScript or Rust files that build one (a new lens
  requirement, by regex, capped like the others).
- The lens text asks for, per signed struct: field order and types on
  both sides, the domain (name, version, chain, verifying contract),
  nonce and deadline handling, replay across chains and contracts, and
  smart-wallet signatures; the candidate signer files are listed after
  the lens, bounded as the blast-radius list is.
- Ours, not adapted; `PROMPT_VERSION` moves; prompt snapshots and a
  selection test for a project with and without a signer.

## 10. scanner: secret formats and key blocks in files

R1's secret matchers read how code handles secrets. T28 (MIT) carries
the format rules: provider token shapes, private-key blocks.

- A matcher `secret-format` (tier precise) for key blocks, the provider
  token formats T28's rule set defines (adapted, pinned, with its
  licence text), and chain material: a 32-byte hex literal assigned to
  a name that says key, and a 12 or 24 word mnemonic.
- The candidate's snippet and pattern never contain the match: the
  value is cut to its first four characters in records, comments, logs
  and SARIF, in public mode and otherwise.
- `.env.example`-style placeholders, test vectors under test
  directories and values listed by hash in `[secrets] allow` are not
  candidates.
- The examples discovery test covers every rule; a property test shows
  no record ever holds a full match.

## 11. scan: secrets in history

A secret removed from the tree is still in the repository. T28 walks
history; `scan` reads the working tree only.

- `scan --history` runs the `secret-format` rules over added lines of
  every commit reachable from `HEAD`, through the hardened git runner,
  bounded by commits, bytes and time, each bound reported when hit.
- A hit not present at `HEAD` is a candidate on the file with the
  commit named in the message; a file gone from `HEAD` is reported in
  the notes with path and commit, values cut as in issue 10.
- Hand-run and scheduled use only: refused with `--diff`; a shallow
  clone is said to be shallow.

## 12. ci: structured workflow analyzer

One regex matcher covers triggers, expression injection, mutable refs
and broad permissions. T31 (MIT) lists what a YAML-aware reading adds.

- A project analyzer `ci` over `.github/workflows/` and
  `.github/actions/`, parsing YAML with the nesting limit, with one
  slug per audit adapted from T31's list at a pin: credentials left by
  a checkout that later uploads or runs untrusted steps, cache and
  artifact use in jobs that release, secrets inherited by a reusable
  workflow at a mutable ref, a job without a permissions block where
  the default is unknown, self-hosted runner labels on a public
  repository, environment-file writes from event text, and privileged
  triggers that check out the head.
- Each slug has a vulnerable and a remediated workflow; the existing
  matcher stays, and a line both report is one candidate.
- `docs/ci.md` gains the list; none fails a direct scan on its own.

## 13. import: other tools' results as candidates

Tools that must build or run the project (T16, T19, T22, T23, T27,
T15, the fuzzers) run in the scanned repository's own CI. Their results
can still get this tool's investigation and revalidation.

- `import --format sarif <file>` reads SARIF 2.1.0 written by a job the
  operator trusts, and records each result as a candidate: slug
  `ext-<tool>-<rule>` (normalised), the result's file and region when
  they lie inside the project, its message as the pattern, cut and
  escaped.
- The file is untrusted input: size cap, nesting limit, result cap,
  paths through the jail, text never rendered unescaped in a report or
  comment; nothing in it is followed as an instruction (a hostile-table
  case in the prompt tests).
- Imported candidates go through `process` and `revalidate` like any
  other; `export --format sarif` names their origin in a property.

## 14. release: dependency list in the binary and a bill of materials

A released `isonomic-audit` cannot be matched against advisories after
the fact. T10 and T41 are permissive and run at build time only.

- `release.yml` builds with T10, so the binary carries its dependency
  list, and attaches the bill of materials T41 writes to the
  release, both fetched at a pinned version and checked by SHA-256 as
  the licence tool is.
- `SHA256SUMS` and the provenance attestation cover the new file;
  `action/install.sh` and its inlined copy are unchanged.
- `docs/ci.md` says how to read both. Linux runners only.

## 15. Request: mutation testing in the nightly job

The three launch repositories have unit, fuzz and invariant tests;
whether those tests would notice a changed contract is what T25 (MIT)
measures. It runs their code, so it is theirs to run.

- A request appended to each repository's `docs/requests.md`, as #47
  did: T25 at a pinned version in the existing nightly job, over the
  non-test contracts, surviving mutants listed in the job summary, not a
  gate.
- This repository changes nothing; the issue closes when the three
  requests are filed and linked. `needs-master`.
