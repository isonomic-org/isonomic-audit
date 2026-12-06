# Security landscape

What a project needs from security scanning, by the kind of code it
holds, and where this tool stands feature by feature. Section 5 lists
the work that follows from the gaps.

This document holds no finding about any repository and names none, as
`CONTRIBUTING.md` ("Scanning other repositories") and `SECURITY.md` ask.

## 1. Scan levels

| Level | For | What runs |
|---|---|---|
| 0 | Documents only | Secret formats; nothing else applies. |
| 1 | Any code | The `scan` job on every pull request: matchers, supply chain over lockfiles, workflow checks, secret formats. |
| 2 | Code that holds keys, parses untrusted input, crosses a process or VM boundary, or drives agents and tools | Level 1, plus the `analyze` job with lenses on changed files, and a full hand-run audit before a release. |
| 3 | Contracts and the services that sign for them | Level 2, plus the Solidity lint gate, the Solidity lens set, threat profiles and L2 notes, the readiness report, and in the repository's own CI the invariant and fuzz runs this tool cannot run (rule 5). |

## 2. What each kind of project needs

- **Rust.** Only code that depends on chain or key-handling crates gets
  the Rust analyzer and lenses today. A crate can be security-critical
  by what it does without being chain-facing; such crates are level 2
  and need an opt-in (item 6).
- **Contracts.** Level 3. The Solidity track (B1, B2, B5) is built for
  them; rollout is issue #41. Invariant and fuzz tests stay in the
  contract repository's own CI.
- **TypeScript, JavaScript and Python.** The candidate matchers apply;
  the supply side needs the lockfile kinds below.
- **Supply chain.** Cargo and npm lockfiles, contract libraries as
  submodules, Python requirements files, and the actions a workflow
  uses. `yarn.lock`, `pnpm-lock.yaml` and `bun.lock` are tracked (#45).
- **Workflows.** Any repository with code has them, so workflow checks
  and secret formats apply at level 1 and up.

## 3. What this tool may take from outside

The sources already used are R1 and C1 to C9 (`THIRD_PARTY_NOTICES.md`).
For anything further:

- Permissive licences (MIT, Apache-2.0, BSD, ISC, CC0) can be called or
  adapted; GPL-3.0 can be adapted, since this work is GPL-3.0-or-later.
- LGPL engines are only ever run as separate programs. AGPL code is not
  vendored. Non-commercial and source-available terms are not used.
- Whatever builds or runs the scanned project cannot run in the audit
  job (rule 5). It belongs in that repository's own CI; this tool reads
  the result at most (section 5, item 13).
- Anything adapted gets its entry in `THIRD_PARTY_NOTICES.md` and its
  licence text, in the pull request that adds it.

## 4. Feature matrix

Status: **built**; **part** (what is missing is named); **tracked** (an
open issue covers it); **planned** (item N of section 5); **own CI**
(the scanned repository runs it) or **host** (a setting of the code
host):
the last two are not this tool's to build.

| Feature | Status here |
|---|---|
| Candidate matchers for web, API, cloud and agent code | built: R1's set and the Isonomic pack |
| Model investigation with read-only tools, then revalidation | built |
| SARIF to code scanning, pull request gate, public mode | built |
| Read other tools' results as candidates | planned (13) |
| Rust: vulnerable and unmaintained crates | built; shipped data tracked (#45) |
| Rust: yanked versions | planned (2) |
| Rust: licence policy | own CI: a licence checker |
| Rust: sources outside the registry, unpinned git dependencies | planned (1) |
| Rust: build scripts and procedural macros of dependencies | tracked (#45, not yet done) |
| Rust: unsafe census | part: `rs-avoid-unsafe-block` and capability flags; census planned (7) |
| Rust: panics, unwraps, overflow settings, precision | built for chain-facing code (C8) |
| Rust: lossy casts, unchecked arithmetic and indexing | planned (5) |
| Rust: key material, zeroisation, constant time | built as lenses (C6) |
| Rust: security-critical crates that are not chain-facing | part: by hand with `--matchers rs`; opt-in planned (6) |
| Rust: fuzzing, undefined-behaviour runs, model checking | own CI; readiness facts planned (7) |
| Rust: readiness report | part: Solidity projects only; planned (7) |
| Solidity: lint detectors | built: C2 and the C3 gap |
| Solidity: remaining detector classes (reentrancy variants, compiler bugs, shadowing) | tracked (#34); a second source planned (8) |
| Solidity: upgradeability and storage layout | tracked (#34) |
| Solidity: ERC conformance | tracked (#34) |
| Solidity: attack lenses, threat profiles, L2 notes, class catalogue | built (C5, C6, C7, C9) |
| Solidity: token integration, units, spec compliance, differential review | built (C6) |
| Solidity: signer service and contract agree on what is signed | planned (9) |
| Solidity: fuzz and invariant tests | own CI; requests in #47 |
| Solidity: symbolic execution, formal verification | own CI; results through the import (13) |
| Solidity: mutation testing | own CI; request planned (15) |
| Solidity: detector parity and evaluation corpus | tracked (#35, #27) |
| Supply: npm lockfile advisories and install scripts | built for `package-lock.json`; other lockfiles tracked (#45) |
| Supply: missing integrity, non-registry sources in npm lockfiles | planned (1) |
| Supply: contract libraries pinned as submodules | built |
| Supply: actions as dependencies, advisories for them | part: mutable refs are candidates; advisories planned (3) |
| Supply: Python requirements | planned (4) |
| Supply: container images | not planned: needs a registry and the network |
| Supply: bill of materials for this tool's release | planned (14) |
| Secrets: handling in code (logs, fallbacks, exposure) | built |
| Secrets: known token formats and key blocks in files | planned (10) |
| Secrets: in history | planned (11) |
| Secrets: live verification, push protection | host |
| CI: workflow triggers, injection, mutable refs, broad permissions | part: one regex matcher; structured analyzer planned (12) |
| CI: credentials left by checkout, cache and artifact trust, inherited secrets, runner labels | planned (12) |
| CI: repository posture from files | planned (7) |
| CI: branch rules, token defaults, egress | host |
| Dockerfile and infrastructure-as-code patterns | built: R1's matchers |

## 5. Planned work

One issue per feature the matrix marks planned, filed in this
repository once this document is merged. Features already built, or
tracked by an open issue (#27, #34, #35, #41, #45, #47), get none.

Every item keeps the standing rules: tests ship with the module,
hermetic and without panics on any input (rules 8, 11, 12); every file
is read through `isonomic_audit_core::isolate` with a size cap and
candidate caps, as `docs/supply-chain.md` describes; nothing is fetched
and nothing from the scanned checkout is built or run (rule 5); a new
dependency needs its line in `docs/dependencies.md`.

| # | Title | What it adds |
|---|---|---|
| 1 | supply: dependencies from outside the registry and lockfile entries without integrity | A `supply-outside-registry` candidate for a Cargo or npm lockfile entry from git without a full commit, another registry, plain http, or with no integrity; `[supply] allowedSources` lists accepted hosts. |
| 2 | supply: yanked crate versions from an operator-provided index | A `supply-yanked` candidate from a registry index directory the operator names; without it the notes say the check did not run. |
| 3 | supply: actions as an advisory ecosystem | `uses:` lines read as dependencies; a tag ref matched against advisory data as `supply-known-vulnerability`. |
| 4 | supply: Python requirements and lockfiles | Pinned `requirements.txt` lines, `uv.lock` and `poetry.lock` matched against advisory data. |
| 5 | rs: detectors for lossy casts, unchecked arithmetic and indexing | `rs-lossy-cast`, `rs-unchecked-arithmetic` and `rs-unchecked-index`, tier noisy, with the test-code exclusions of `docs/rs.md`. |
| 6 | rs: opt-in for security-critical crates that are not chain-facing | `[rs] crates` in `audit.toml` lists crates treated as chain crates are, for the analyzer and for lens requirements; the default is unchanged. |
| 7 | report: readiness report for Rust projects | `report --maturity` for Rust: unsafe counts per own crate, fuzz targets, model-checking and property-test harnesses, whether a workflow runs each, pinned toolchain, committed lockfile and policy files. Never a gate. |
| 8 | sol: a second, permissively licensed source for the detector classes open under #34 | A gap list by the method of `docs/sol-c3-gap.md`, then ports onto C2's framework. It does not close #34. |
| 9 | lens: signer service and contract agree on what is signed | A lens on Solidity files that check a typed-data signature, when the project also holds code that builds one: field order and types, domain, nonce and deadline, replay. |
| 10 | scanner: secret formats and key blocks in files | A `secret-format` matcher (tier precise) for key blocks, token shapes and chain key material; the match itself never reaches a record, comment, log or SARIF. |
| 11 | scan: secrets in history | `scan --history` runs the format rules over added lines of reachable commits through the hardened git runner, bounded by commits, bytes and time. |
| 12 | ci: structured workflow analyzer | A project analyzer over workflow and action files, YAML-aware, one slug per check; the existing matcher stays and a line both report is one candidate. |
| 13 | import: other tools' results as candidates | `import --format sarif <file>` records each result of a trusted job as a candidate, read as untrusted input, then investigated and revalidated like any other. |
| 14 | release: dependency list in the binary and a bill of materials | The release build embeds its dependency list and attaches a bill of materials, covered by `SHA256SUMS` and the provenance attestation. Linux runners only. |
| 15 | Request to contract repositories: mutation testing in their own CI | A request to each contract repository, as #47 did. This repository changes nothing; `needs-master`. |
