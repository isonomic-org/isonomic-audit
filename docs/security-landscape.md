# Security landscape

What each Isonomic repository needs from security scanning, which outside
tools already do that work and under which licence, and where this tool
stands feature by feature. The issues planned from the gaps are in
`docs/security-landscape-issues.md`.

Outside projects are named by ID; `THIRD_PARTY_NOTICES.md` maps each ID to
its project ("Surveyed, not used" for the T IDs). This document holds no
finding about any repository: it records what kind of code is where, not
what is wrong with it (`SECURITY.md`, `CONTRIBUTING.md` "Scanning other
repositories").

## 1. Method

- Read on 6 Dec 2026, read-only, at each default branch: every
  repository of the organization (27), its languages, its file tree
  (lockfiles, manifests, contract sources, container and workflow files)
  and each workflow's triggers, permissions, secrets and runners.
- Organization settings (native secret scanning, push protection,
  dependency alerts, branch rules) cannot be read with the access used
  and are not recorded.
- Tool licences are what each project's own repository states on that
  day: the licence file, and the package manifest where the two could
  differ.

## 2. Scan levels

| Level | For | What runs |
|---|---|---|
| 0 | Documents only | Secret formats; nothing else applies. |
| 1 | Any code | The `scan` job on every pull request: matchers, supply chain over lockfiles, workflow checks, secret formats. |
| 2 | Code that holds keys, parses untrusted input, crosses a process or VM boundary, or drives agents and tools | Level 1, plus the `analyze` job with lenses on changed files, and a full hand-run audit before a release. |
| 3 | Contracts and the services that sign for them | Level 2, plus the Solidity lint gate, the Solidity lens set, threat profiles and L2 notes, the readiness report, and in the repository's own CI the invariant and fuzz runs this tool cannot run (rule 5). |

## 3. Repositories

Vis: pub or priv. CI exposure classes: **PR** (checks on pull requests
and pushes only), **shared** (runs the organization's reusable Rust
workflow, from a copy or by reference; it holds read-only deploy keys
for sibling checkouts),
**sched** (scheduled jobs), **write** (a job with a write-scoped token:
releases, pages, commits or pull requests), **deploy-key** (a manually
started job that holds a chain signing key), **self-hosted** (a job on
the organization's own runner), **model-key** (a job that holds the
model service key).

| Repository | Vis | Languages | Contracts | Supply chain | Secrets in reach | CI exposure | Level |
|---|---|---|---|---|---|---|---|
| isonomic-hub | priv | TypeScript, Solidity, SQL | 13 sources, built with C2, invariant tests | npm lockfile; contract libraries as submodules | runtime service and webhook credentials; chain signing key | PR, sched, deploy-key | 3 |
| isonomic-mint | priv | TypeScript, Solidity, SQL | 12 sources, built with C2, invariant and fuzz tests | npm lockfile; submodules with a `foundry.lock` | runtime service and webhook credentials; chain signing key | PR, sched, deploy-key, write | 3 |
| isonomic-claim | priv | Solidity, a little TypeScript | 21 sources, built with C2, invariant, fuzz and integration tests | npm lockfile; submodules; vendored sources with recorded hashes | chain signing key | PR, sched, deploy-key | 3 |
| isonomic-id | pub | Rust | none | Cargo lockfile | none in CI; the code is key and grant handling | PR, shared | 2 |
| isonomic-inference | pub | Rust | none | Cargo lockfile | none in CI; parses model files and runs workers | PR, shared | 2 |
| isonomic-cells | priv | Rust, shell | none | Cargo lockfile, own dependency policy file, guest images built in CI | none in CI; VM boundary and guest agent | PR, sched (fuzz), write (images) | 2 |
| isonomic-harness | pub | Rust | none | Cargo lockfile | none in CI; agent loop and tool host | PR, shared | 2 |
| isonomic-agent | priv | Rust | none | Cargo lockfile | none in CI; model gateway and workers | PR, shared | 2 |
| isonomic-capsule | pub | Rust, SQL | none | Cargo lockfile | none in CI; runs a user's data and sessions | PR, shared | 2 |
| isonomic-desktop | pub | Rust | none | Cargo lockfile, build script | none in CI; local IPC and updater surface | PR, shared | 2 |
| isonomic-sdk | pub | Rust | none | no lockfile (library); sibling pins | none | PR, shared | 2 |
| isonomic-audit | pub | Rust; fixtures in many languages | test contracts only | Cargo lockfile; one pinned git dependency | model service key (reusable workflow) | PR, shared, write (release, attested), model-key | 2 |
| isonomic-chat | pub | Rust | none | Cargo lockfile | none | PR, shared | 1 |
| isonomic-ui | pub | Rust, Python scripts | none | two Cargo lockfiles, build scripts | a token for a reference repository | PR, shared, sched, self-hosted | 1 |
| isonomic-editor | pub | Rust | none | Cargo lockfile, build script | none | PR, shared | 1 |
| isonomic-views | pub | Rust | none | Cargo lockfile, build script | none | PR, shared | 1 |
| isonomic-grid | pub | Rust | none | Cargo lockfile | none | PR, shared | 1 |
| isonomic-safety | pub | Rust | none | Cargo lockfile | none | PR | 1 |
| isonomic-website | priv | TypeScript | none | npm lockfile | none | PR, write (pages) | 1 |
| isonomic-nft-generator | priv | JavaScript | none (produces collection metadata) | npm lockfile | none | PR | 1 |
| isonomic-3d | priv | Python, a little Rust | none | `requirements.txt`, Cargo lockfile | none | PR, shared, write | 1 |
| .github | priv | workflow YAML | none | the actions and tools the shared workflow fetches | deploy keys pass through it | every caller's | 1, and every change is `needs-master` |
| isonomic-skills, isonomic-search | pub, priv | documents, a manifest | none | none yet | none | none | 0 |
| isonomic-board, isonomic-flow, isonomic-research | priv | README only | none | none | none | none | 0 |

What the table asks of this tool:

- **Contracts** are in three repositories, all built with C2, all with their
  own invariant tests and a nightly deep-fuzz job. The Solidity track
  (B1, B2, B5) is built for them; rollout is issue #41.
- **Rust** is the bulk: 17 repositories. Only code that depends on chain
  or key-handling crates gets the Rust analyzer and lenses today; the
  level 2 repositories above are security-critical without being
  chain-facing.
- **Supply chain** is Cargo and npm lockfiles, contract libraries as
  submodules, one Python requirements file, and the actions every
  workflow uses. `yarn.lock`, `pnpm-lock.yaml` and `bun.lock` are not in
  use anywhere.
- **Secrets** that matter are few and specific: a chain signing key in
  three deploy jobs, deploy keys in the shared workflow, the model
  service key, and the runtime credentials of two web services.
- **CI exposure** is highest where a job holds a signing key or a write
  token, and in the shared workflow that most Rust repositories run.

## 4. Tools

Licence rule for this survey: permissive (MIT, Apache-2.0, BSD, ISC,
CC0) is called or adapted; GPL-3.0 can be adapted, since this work is
GPL-3.0-or-later; LGPL engines are only ever run as separate programs;
AGPL is noted and not vendored; non-commercial and source-available
terms are not used. Whatever builds or runs the scanned project cannot
run in the audit job (rule 5) and belongs in that repository's own CI.

Decision: **in** (already ported, copied or called), **adapt** (planned
issue), **data** (advisory data), **own CI** (the scanned repository
runs it; this tool reads the result at most), **noted** (not used).

### The base

| ID | What it is | Licence | Decision |
|---|---|---|---|
| R1 | Matchers, model investigation, revalidation, reports | Apache-2.0 | in: ported whole |

### Rust

| ID | What it does | Licence | Decision |
|---|---|---|---|
| T1 | Lockfile against the crate advisory database; yanked versions | Apache-2.0 OR MIT | in for advisories (`rs-known-vulnerabilities`, `supply-known-vulnerability`); adapt for yanked |
| T2 | The crate advisory database | CC0-1.0, imported entries CC-BY-4.0 | data: read from the operator's checkout; shipping it is open under #45 |
| T3 | Advisories, licences, banned crates, allowed sources | MIT OR Apache-2.0 | in: the shared CI calls it for licences; adapt the source checks |
| T4 | Counts unsafe code through the dependency tree | Apache-2.0 OR MIT | adapt for a project's own crates; the tree needs package sources |
| T5 | Records who reviewed which dependency version | Apache-2.0 or MIT | noted: a review process for the organization to decide, not a scan |
| T6 | Compiler lints, with a restriction group for arithmetic, casts, indexing and panics | MIT OR Apache-2.0 | in: the shared CI runs it; adapt the restriction lints as source-level detectors |
| T7 | Coverage-guided fuzzing | MIT OR Apache-2.0 | own CI (one repository has it); reported as a readiness fact |
| T8 | Bounded model checking of Rust | MIT OR Apache-2.0 | own CI; reported as a readiness fact |
| T9 | Interpreter that finds undefined behaviour in tests | MIT OR Apache-2.0 | own CI; reported as a readiness fact |
| T10 | Embeds the dependency list in a built binary | MIT OR Apache-2.0 | adapt: call in the release workflow |
| T11 | Custom lints loaded into the compiler | MIT OR Apache-2.0 | noted: builds the project, as C8 does |
| C8 | Ten Rust detectors for chain code | MIT | in: ported to source level (`docs/rs.md`) |
| C6 | Review skills: Rust clusters, judges, supply-chain rules | CC-BY-SA-4.0 | in: lenses and judges (`docs/lenses.md`) |

### Solidity and the EVM

| ID | What it does | Licence | Decision |
|---|---|---|---|
| C2 | Lints (94); also the fuzz and invariant runner the three repositories use | MIT OR Apache-2.0 | in: lint source copied; the runner stays in own CI |
| C3 | Static detectors (88) | GPL-3.0 | in: 42 gap detectors ported. Its repository is now archived as retired: the pin is final and the ports are maintained here |
| C4 | Static detectors (104) on an intermediate representation, upgradeability and ERC checks | AGPL-3.0 | noted, not vendored. #34 and its draft pull request wait on the owner's licence decision; 77 of 104 are covered by C2 or C3 |
| T24 | Static detectors and a testing framework | ISC | adapt: a permissive source for the classes C4 would add |
| T16 | Symbolic execution of bytecode | MIT | own CI; needs a compile. Little upstream activity since April 2026 |
| T19 | Symbolic execution of existing fuzz tests | AGPL-3.0 | noted, not vendored; own CI at most |
| T17, T18 | Property fuzzers | AGPL-3.0 | noted, not vendored; C2's runner already covers the need |
| T22 | Formal verification against written rules | GPL-3.0 | noted: needs specifications nobody has written yet |
| T23 | Formal verification of existing tests | BSD-3-Clause | noted: the permissive option if formal proofs are wanted |
| T27 | The compiler's built-in model checker | GPL-3.0 | own CI: a build setting, nothing to vendor |
| T25 | Mutation testing | MIT | own CI: a request to the three repositories |
| T26 | Upgrade safety and storage layout checks | MIT | adapt, under #34's upgradeability step |
| T21 | Style and security lints | MIT | noted: overlaps C2 |
| T20 | Pattern rules for contract bugs | CC-BY-NC-SA-4.0 | not used: non-commercial |
| C5, C7, C9 | Lenses and threat profiles, class catalogue, multichain checklist | MIT | in (`docs/lenses.md`, `docs/slugs.md`, `docs/solidity.md`) |

### Patterns, secrets, CI, dependencies

| ID | What it does | Licence | Decision |
|---|---|---|---|
| T12, T14 | Pattern-matching engines, many languages | LGPL-2.1 | noted: our matchers and project-local declarative matchers do this job; results could come in through the import |
| T13 | The rule set for T12 | its own rules licence | not used: redistribution is restricted |
| T15 | Query-based analysis, Rust included | queries MIT, engine under its vendor's terms | noted: free on public repositories as a platform setting; results could come in through the import |
| T28 | Secret formats in files and history | MIT | adapt: the format rules and the history walk |
| T29 | Secrets, verified against the issuing service | AGPL-3.0 | noted, not vendored; verification needs the network |
| T30 | Secrets with a reviewed baseline file | Apache-2.0 | noted: the baseline idea is in the secret-format issue |
| T31 | Workflow audits: triggers, injection, credentials, caches, pins | MIT | adapt: the audit list |
| T32 | Workflow syntax and expression checks | MIT | noted: a candidate for the shared CI |
| T35 | Build-pipeline audits across CI systems | Apache-2.0 | noted: same ground as T31 |
| T33 | Repository posture score | Apache-2.0 | adapt the file-based checks; the rest needs the platform API |
| T34 | Runner egress monitoring | Apache-2.0 | noted: a runtime control for the CI owners |
| T36 | Lockfiles of many ecosystems against open advisory data | Apache-2.0 | in for the data form: `ISONOMIC_AUDIT_SUPPLY_DB` reads it |
| T37 | Reviewed advisories for npm, PyPI, actions and more | CC-BY-4.0 | data: usable with attribution; decided with #45 |
| T38, T39 | Container image and filesystem scanners | Apache-2.0 | noted: need a registry and the network |
| T40 | Dependency changes of a pull request | MIT | noted: a platform feature for the CI owners |
| T41 | Bill of materials from a Cargo workspace | Apache-2.0 AND MIT | adapt: call in the release workflow |
| T42 | Dockerfile lints | GPL-3.0 | noted: R1's three Dockerfile matchers cover the one repository that builds images |
| T43 | Python security lints | Apache-2.0 | noted: R1's Python and generic matchers apply |
| T44 | Python requirements against advisories | Apache-2.0 | adapt: the lockfile reading |

## 5. Feature matrix

Status: **built**; **part** (what is missing is named); **tracked**
(an open issue here already covers it); **planned** (issue N of
`docs/security-landscape-issues.md`); **own CI** or **org** (not this
tool's to build).

| Feature | Tools that have it | Status here |
|---|---|---|
| Candidate matchers for web, API, cloud and agent code | R1, T12, T14, T15 | built: R1's set and the Isonomic pack |
| Model investigation with read-only tools, then revalidation | R1 | built |
| SARIF to code scanning, pull request gate, public mode | R1, most tools | built |
| Read other tools' results as candidates | none as a merged triage | planned (13) |
| Rust: vulnerable and unmaintained crates | T1, T3, T36 | built; shipped data tracked (#45) |
| Rust: yanked versions | T1, T3 | planned (2) |
| Rust: licence policy | T3 | org: the shared CI's `dependency licences` |
| Rust: sources outside the registry, unpinned git dependencies | T3 | planned (1) |
| Rust: build scripts and procedural macros of dependencies | T4 in part | tracked (#45, not yet done) |
| Rust: unsafe census | T4 | part: `rs-avoid-unsafe-block` and capability flags; census planned (7) |
| Rust: panics, unwraps, overflow settings, precision | C8, T6 | built for chain-facing code |
| Rust: lossy casts, unchecked arithmetic and indexing | T6 | planned (5) |
| Rust: key material, zeroisation, constant time | C6 | built as lenses |
| Rust: security-critical crates that are not chain-facing | none specific | part: by hand with `--matchers rs`; opt-in planned (6) |
| Rust: fuzzing, undefined-behaviour runs, model checking | T7, T9, T8 | own CI; readiness facts planned (7) |
| Rust: readiness report | C6 | part: Solidity projects only; planned (7) |
| Solidity: lint detectors | C2, C3, C4, T21, T24 | built: C2 and the C3 gap |
| Solidity: remaining detector classes (reentrancy variants, compiler bugs, shadowing) | C4, T24 | tracked (#34) for C4; permissive route planned (8) |
| Solidity: upgradeability and storage layout | C4, T26 | tracked (#34) |
| Solidity: ERC conformance | C4 | tracked (#34) |
| Solidity: attack lenses, threat profiles, L2 notes, class catalogue | C5, C6, C7, C9 | built |
| Solidity: token integration, units, spec compliance, differential review | C6 | built |
| Solidity: signer service and contract agree on what is signed | none | planned (9) |
| Solidity: fuzz and invariant tests | C2, T17, T18 | own CI: present in all three; requests in #47 |
| Solidity: symbolic execution, formal verification | T16, T19, T22, T23, T27 | own CI; results through the import (13) |
| Solidity: mutation testing | T25 | own CI; request planned (15) |
| Solidity: detector parity and evaluation corpus | each tool's own | tracked (#35, #27) |
| Supply: npm lockfile advisories and install scripts | T36, T40 | built for `package-lock.json`; other lockfiles tracked (#45) |
| Supply: missing integrity, non-registry sources in npm lockfiles | T3's analogue | planned (1) |
| Supply: contract libraries pinned as submodules | none | built |
| Supply: actions as dependencies, advisories for them | T31, T36 | part: mutable refs are candidates; advisories planned (3) |
| Supply: Python requirements | T44, T36 | planned (4) |
| Supply: container images | T38, T39 | noted: needs the network |
| Supply: bill of materials for our own release | T10, T41 | planned (14) |
| Secrets: handling in code (logs, fallbacks, exposure) | R1 | built |
| Secrets: known token formats and key blocks in files | T28, T29, T30 | planned (10) |
| Secrets: in history | T28, T29 | planned (11) |
| Secrets: live verification, push protection | T29, the platform | org |
| CI: workflow triggers, injection, mutable refs, broad permissions | R1, T31, T35 | part: one regex matcher; structured analyzer planned (12) |
| CI: credentials left by checkout, cache and artifact trust, inherited secrets, runner labels | T31, T35 | planned (12) |
| CI: repository posture from files | T33 | planned (7) |
| CI: branch rules, token defaults, egress | T33, T34 | org |
| Dockerfile and infrastructure-as-code patterns | R1, T38, T42 | built: R1's matchers |
