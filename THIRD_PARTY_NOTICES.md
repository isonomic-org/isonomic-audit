# Third-party notices

This file is the only place in this repository that names an outside
project. Everywhere else each project below is called by its ID. The one
exceptions are source copied unchanged from C2 (`crates/sol`, listed under
C2 below) and test cases copied unchanged from C8 (`crates/rs/testdata`,
listed under C8 below), which keep the names their own text uses, and the
chain names `[sol] chains` accepts, which are config values kept in
`crates/core/data/l2-chains.json` (listed under C9 below).

## R1

- Project: deepsec, https://github.com/vercel-labs/deepsec
- Commit ported from: `895e0bc6fa17e9bb6219c3d88edebc8c6a26fa79` (23 Nov 2026)
- Licence: Apache License 2.0; the full text is in
  [`licenses/R1-Apache-2.0.txt`](licenses/R1-Apache-2.0.txt).

R1's NOTICE file reads:

```
deepsec
Copyright 2026 Vercel, Inc. and contributors

This product includes software developed at Vercel, Inc.
(https://vercel.com/).
```

Isonomic Audit is a port of R1 from TypeScript to Rust. The code was
changed: it was rewritten in another language, and the changes listed as
"Isonomic change" in `docs/reference.md` were made. The port as a whole is
distributed under GPL-3.0-or-later (`LICENSE`), as the Apache License 2.0
permits.

Test fixtures under `crates/core/tests/fixtures/r1-data/` were derived from
the data directory kept in R1's repository at the commit above, with names
and people replaced.

`fixtures/scan/vulnerable-app/` is a copy of R1's `fixtures/vulnerable-app`
at the commit above. `fixtures/scan/polyglot/` is generated from the
examples in R1's matchers at that commit (`xtask/r1/scan-vectors.mts`).
Both are used only as test input.

## R1-D1

- Project: jsonrepair, https://github.com/josdejong/jsonrepair, version
  3.14.0 (the version R1 pins at the commit above)
- Licence: ISC; the full text is in
  [`licenses/R1-D1-ISC.txt`](licenses/R1-D1-ISC.txt).

`crates/agent/src/parse/repair/` is a port of its repair function and
string utilities from JavaScript to Rust, kept line for line so it repairs
exactly as R1 does. The port is distributed under GPL-3.0-or-later, as the
ISC licence permits, with the copyright and permission notice above kept.

## R1-D2

- Project: minimatch, https://github.com/isaacs/minimatch, version 10.2.5
  (the version R1 resolves at the commit above)
- Licence: Blue Oak Model License 1.0.0; the full text is in
  [`licenses/R1-D2-BlueOak-1.0.0.md`](licenses/R1-D2-BlueOak-1.0.0.md).

`crates/scanner/src/glob/` is a port of the parts of its matching that R1's
file walker relies on, from JavaScript to Rust, so that a pattern selects
the same files as it does in R1. The port is distributed under
GPL-3.0-or-later, as the Blue Oak Model License permits, with its licence
text kept.

## R1-D3

- Project: brace-expansion, https://github.com/juliangruber/brace-expansion,
  version 5.0.7 (the version R1-D2 resolves at the commit above)
- Licence: MIT; the full text is in
  [`licenses/R1-D3-MIT.txt`](licenses/R1-D3-MIT.txt).

`crates/scanner/src/glob/brace.rs` is a port of its expansion from
JavaScript to Rust. The port is distributed under GPL-3.0-or-later, as the
MIT licence permits, with the copyright and permission notice kept.

## C1

- Project: Solar, https://github.com/paradigmxyz/solar, crates
  `solar-compiler` and `solar-lint`, version 0.3.1 (the version C2 requires
  at its commit below), pinned in `Cargo.lock`
- Licence: MIT or Apache License 2.0

Used as a dependency, unchanged: the Solidity and Yul parser and semantic
analysis under `crates/sol`.

## C2

- Project: Foundry, https://github.com/foundry-rs/foundry, directory
  `crates/lint`, with `crates/common/src/comments`,
  `crates/common/src/iter.rs` and `crates/config/src/lint.rs`, which it
  needs
- Commit copied from: `4be7c860532ece6069edfd459ec55f3a10b46a3b`
- Licence: MIT or Apache License 2.0; the full texts are in
  [`licenses/C2-MIT.txt`](licenses/C2-MIT.txt) and
  [`licenses/C2-Apache-2.0.txt`](licenses/C2-Apache-2.0.txt).

Copied as Rust source by `xtask/c2/vendor.py`, which is also the complete
record of what was changed:

- `crates/sol/src/linter/`, `crates/sol/src/sol/`,
  `crates/sol/src/host/comments/`, `crates/sol/src/host/iter.rs` and
  `crates/sol/src/host/lint.rs`: C2's source. References to C2's other
  crates point at `crates/sol/src/host/mod.rs`, output goes to the host
  instead of the terminal, terminal colours and command-line derives were
  removed from the configuration types, and files over this repository's
  size limit were cut into parts. Each file's header names its origin.
- `crates/sol/testdata/`, `crates/sol/docs/` and `crates/sol/C2-README.md`:
  C2's test contracts with their expected output, its lint documentation
  and its README, byte for byte.

These files stay under C2's licence terms (MIT or Apache License 2.0) and
are distributed here as part of a work under GPL-3.0-or-later (`LICENSE`),
as both licences permit.

## C3

- Project: Aderyn, https://github.com/Cyfrin/aderyn
- Commit ported from: `a902831fcb31a83e97c62e0b7c3a2794f2f2f9a2`
- Licence: GNU General Public License v3.0 (its licence file; its package
  metadata says MIT, and the licence file is followed)

Detectors C2 lacks are ported to Rust on C2's framework, with changes,
in `crates/sol/src/c3/`; `docs/sol-c3-gap.md` lists which and how each
differs. The test contracts the ports are checked against are copied
unchanged from its test projects into `crates/sol/testdata-c3/` by
`xtask/c3/vendor.py`, with the instances C3's committed reports give for
them. They stay under the GNU General Public License v3.0, which this
work's licence (`LICENSE`) is compatible with.

## C5

- Project: skills, https://github.com/pashov/skills, skills
  `solidity-auditor` and `x-ray`
- Commit ported from: `eacfc09b365d2697b83355909d0300607e596ffc`
  (21 Oct 2026)
- Licence: MIT; the full text is in
  [`licenses/C5-MIT.txt`](licenses/C5-MIT.txt). Copyright (c) 2024 AI
  Skills Contributors.

Ported, with changes:

- `crates/agent/prompts/lenses/sol-*.md`, except `sol-shared-rules.md`:
  the twelve attack lenses of `solidity-auditor/references/hacking-agents/`,
  written by `xtask/c5/lenses.py`, which is the record of what changed,
  including the outside names replaced with neutral descriptions.
- `crates/agent/prompts/lenses/sol-shared-rules.md`: its `shared-rules.md`
  with parts of `agent-prompts.md`, adapted to this tool's output.
- `crates/agent/prompts/revalidate/solidity-gates.md`: its `judging.md`
  with the deduplication and lead-promotion rules of
  `dedup-and-assembly.md`, mapped onto this tool's verdicts, with one
  library name replaced by a description.
- `crates/sol/src/entry_points.rs`: a port of `x-ray/scripts/entry_points.py`
  to Rust on C1's syntax tree.
- `crates/agent/prompts/profiles/*.md`: the protocol threat profiles of
  `x-ray/references/threats.md`, written by `xtask/c5/lenses.py`, with
  the outside names replaced; and `crates/core/data/threat-profiles.json`,
  whose signals port the names of that file's detection table.

`docs/reference.md` lists each change. These files are distributed as part
of a work under GPL-3.0-or-later (`LICENSE`), as the MIT licence permits.

## C6

- Project: skills, https://github.com/trailofbits/skills, made by Trail of
  Bits. Plugins used: `rust-review` (by Andrea Cappa, Aptos Labs, and
  Paweł Płatek, Trail of Bits), `zeroize-audit` (Trail of Bits),
  `constant-time-analysis` (Scott Arciszewski, Trail of Bits) and
  `building-secure-contracts`, skill `token-integration-analyzer` (Omar
  Inuwa and Paweł Płatek, Trail of Bits), `audit-context-building`,
  `spec-to-code-compliance` and `differential-review` (Omar Inuwa, Trail
  of Bits), `dimensional-analysis` (Coriolan Pinhas and Benjamin
  Samuels, Trail of Bits), `variant-analysis` (Axel Mierczuk) and
  `code-maturity-assessor` (Omar Inuwa and Paweł Płatek, Trail of Bits).
- Commit adapted from: `149d7b21f4067765b82e67029730b42d228ef4b4`
  (12 Nov 2026)
- Licence: Creative Commons Attribution-ShareAlike 4.0 International
  (CC BY-SA 4.0), https://creativecommons.org/licenses/by-sa/4.0/; the
  full text is in
  [`licenses/C6-CC-BY-SA-4.0.txt`](licenses/C6-CC-BY-SA-4.0.txt). The
  licensor provides the material as-is and as-available, with no
  warranties, as sections 5 and 6 of that licence say.

Adapted, with changes (`docs/reference.md` and `docs/lenses.md` list
each one):

- `crates/agent/prompts/lenses/c6/`, except the hand-adapted files
  below: C6's `rust-review` cluster prompts, per-class prompts and cluster
  manifest, sections A, B and D of `zeroize-audit`'s Rust zeroization
  pattern reference, and the critical-bug and false-positive sections of
  `dimensional-analysis`'s bug patterns
  (`sol-units-decimals-patterns.md`), written by `xtask/c6/lenses.py`, which is
  the record of what changed, including the outside names replaced with
  neutral descriptions (`xtask/c6/names.json`).
- `crates/agent/prompts/lenses/c6/rs-shared-rules.md`: `rust-review`'s
  worker agent, adapted to this tool's output.
- `crates/agent/prompts/lenses/c6/rs-zeroization.md`: `zeroize-audit`'s
  skill and detection strategy, source-level parts only.
- `crates/agent/prompts/lenses/c6/rs-constant-time.md`:
  `constant-time-analysis`'s skill and its compiled-language reference,
  the triage and constant-time patterns only, adapted to reading source.
- `crates/agent/prompts/lenses/c6/sol-token-integration.md`:
  `token-integration-analyzer`'s skill and assessment categories, the
  integration parts only, with named tokens and products described
  instead.
- `crates/agent/prompts/lenses/c6/sol-context.md`:
  `audit-context-building`'s skill, analysis format, function analyzer
  and domain notes, as one tool-less pass per file.
- `crates/agent/prompts/lenses/c6/sol-units-decimals.md`:
  `dimensional-analysis`'s skill and dimension algebra, reporting only.
- `crates/agent/prompts/lenses/c6/sol-spec-compliance.md`:
  `spec-to-code-compliance`'s skill, checker, divergence rubric and
  domain notes.
- `crates/agent/prompts/lenses/c6/sol-differential-review.md`:
  `differential-review`'s skill, methodology, patterns and adversarial
  model, over the blast radius this tool works out.
- `crates/agent/prompts/lenses/c6/variant-analysis.md`:
  `variant-analysis`'s skill and its root-cause, searching and triage
  references, as one follow-up pass after revalidation, with the named
  search products left out.
- `crates/agent/prompts/lenses/c6/code-maturity.md`:
  `code-maturity-assessor`'s skill and assessment criteria (Building
  Secure Contracts code maturity evaluation v0.1.0): the rating scale and
  rules and the nine categories, for one model pass behind `report
  --maturity`, with its questions turned into documents to look for and
  library names described instead.
- `crates/agent/prompts/revalidate/rust-judges.md`: `rust-review`'s dedup
  judge and its false-positive and severity judge, mapped onto this tool's
  verdicts.

These adaptations are licensed under GPL-3.0-or-later (`LICENSE`), which
Creative Commons lists as a BY-SA Compatible Licence for CC BY-SA 4.0
(section 3(b) of that licence). Whether that compatibility covers this use
goes to the attorney review the licensing record requires (architecture
v0.4, section 10).

## C7

- Project: smart-contract-vulnerabilities,
  https://github.com/kadenzipfel/smart-contract-vulnerabilities
- Commit used: `c3f75317fca76bbd40471a89ec8024d7c2298286` (8 Feb 2026)
- Licence: MIT; the full text is in
  [`licenses/C7-MIT.txt`](licenses/C7-MIT.txt). Copyright (c) 2025
  kadenzipfel.

Its 38 vulnerability classes (`vulnerabilities/*.md`) are the Solidity
slug catalogue, written by `xtask/c7/slugs.py`: each class's file name
becomes a slug (`sol-<name>`) and its title is kept; the one-line notes
are ours, written from its text, and contain none of it. The files are
`crates/agent/prompts/slug-notes/c7.json`,
`crates/agent/prompts/lenses/sol-slugs.md` and
`crates/core/data/sc-labels.json`; `docs/slugs.md` describes them. They
are distributed as part of a work under GPL-3.0-or-later (`LICENSE`), as
the MIT licence permits.

Each slug's SC label (SC01 to SC10) is the identifier of an entry in the
OWASP Smart Contract Top 10, 2025 edition,
https://owasp.org/www-project-smart-contract-top-10/, chosen by us
(`docs/slugs.md` gives the reasons). Only the identifiers are used. That
list's text is under a non-commercial licence; none of it is copied
here.

## C8

- Project: Scout, https://github.com/CoinFabrik/scout-audit, directory
  `nightly/2025-09-18/detectors/rust` (ten general Rust detectors), with
  the shared code they call under `nightly/2025-09-18/common`, and
  `test-cases/soroban`
- Commit: `f99a7982e2fd`
- Licence: MIT; the full text is in
  [`licenses/C8-MIT.txt`](licenses/C8-MIT.txt). Copyright (c) 2024
  CoinFabrik.

`crates/rs` is a port: C8 runs its detectors inside the compiler, and each
was rewritten here as a check on the syntax tree, keeping its name,
severity, message and rule (`docs/rs-not-ported.md` lists what differs).

`crates/rs/testdata/`, except `ours/`, is C8's test cases for those
detectors, copied by `xtask/c8/vendor.py`: each case's source file, or its
manifest where that is what the detector reads, under a two-line header
naming its origin. These files stay under C8's licence (MIT) and are
distributed here as part of a work under GPL-3.0-or-later (`LICENSE`), as
that licence permits.

## C9

- Project: multichain-auditor, https://github.com/juancito-dev/multichain-auditor
- Commit used: `29735d9e516d56406b20a4658d497a9fc761d8b3` (4 Feb 2026)
- Licence: MIT; the full text is in
  [`licenses/C9-MIT.txt`](licenses/C9-MIT.txt). Copyright (c) 2023
  juancito.

Its checklist for auditing contracts across chains and L2s is the L2
tech highlight, written by `xtask/c9/highlights.py` into
`crates/agent/prompts/highlights/c9.json`: the bullets are ours, written
from its text in R1's highlight style, and contain none of it; each
names, by SHA-256, the checklist sections it comes from. It is
distributed as part of a work under GPL-3.0-or-later (`LICENSE`), as the
MIT licence permits.

The chain names in `crates/core/data/l2-chains.json` are the values
`[sol] chains` accepts and the words a `foundry.toml` key is matched
against. They name these networks, whose own documentation the
checklist points to: `ethereum` (Ethereum, an L1: no L2 notes), `base`
(Base) and `optimism` (OP Mainnet), both built on the OP Stack (family
`deposit-predeploy`), `arbitrum` (Arbitrum One and Nova, family
`l1-block-number`), `zksync` (ZKsync Era, family `zk-evm`), `linea`
(Linea, common notes only). `l2` names no network: any other L2. The
chain IDs listed there are the networks' public identifiers.

## Surveyed, not used

`docs/security-landscape.md` compares these projects by the IDs below.
Nothing of theirs is in this repository; licences are as their own
repositories state them on 6 Dec 2026 (GitHub, `owner/name`).

| ID | Project | Repository | Licence |
|---|---|---|---|
| C4 | Slither | crytic/slither | AGPL-3.0 |
| T1 | cargo-audit | rustsec/rustsec | Apache-2.0 OR MIT |
| T2 | RustSec Advisory Database | rustsec/advisory-db | CC0-1.0; imported entries CC-BY-4.0 |
| T3 | cargo-deny | EmbarkStudios/cargo-deny | MIT OR Apache-2.0 |
| T4 | cargo-geiger | geiger-rs/cargo-geiger | Apache-2.0 OR MIT |
| T5 | cargo-vet | mozilla/cargo-vet | Apache-2.0 or MIT |
| T6 | Clippy | rust-lang/rust-clippy | MIT OR Apache-2.0 |
| T7 | cargo-fuzz | rust-fuzz/cargo-fuzz | MIT OR Apache-2.0 |
| T8 | Kani | model-checking/kani | MIT OR Apache-2.0 |
| T9 | Miri | rust-lang/miri | MIT OR Apache-2.0 |
| T10 | cargo-auditable | rust-secure-code/cargo-auditable | MIT OR Apache-2.0 |
| T11 | Dylint | trailofbits/dylint | MIT OR Apache-2.0 |
| T12 | Semgrep | semgrep/semgrep | LGPL-2.1 |
| T13 | Semgrep rules | semgrep/semgrep-rules | Semgrep Rules License v1.0 |
| T14 | Opengrep | opengrep/opengrep | LGPL-2.1 |
| T15 | CodeQL | github/codeql | queries MIT; engine under GitHub's own terms |
| T16 | Mythril | ConsenSysDiligence/mythril | MIT |
| T17 | Echidna | crytic/echidna | AGPL-3.0 |
| T18 | Medusa | crytic/medusa | AGPL-3.0 |
| T19 | Halmos | a16z/halmos | AGPL-3.0 |
| T20 | semgrep-smart-contracts | Decurity/semgrep-smart-contracts | CC-BY-NC-SA-4.0 |
| T21 | Solhint | protofire/solhint | MIT |
| T22 | Certora Prover | Certora/CertoraProver | GPL-3.0 |
| T23 | Kontrol | runtimeverification/kontrol | BSD-3-Clause |
| T24 | Wake | Ackee-Blockchain/wake | ISC |
| T25 | Gambit | Certora/gambit | MIT |
| T26 | OpenZeppelin Upgrades | OpenZeppelin/openzeppelin-upgrades | MIT |
| T27 | Solidity compiler (SMTChecker) | ethereum/solidity | GPL-3.0 |
| T28 | Gitleaks | gitleaks/gitleaks | MIT |
| T29 | TruffleHog | trufflesecurity/trufflehog | AGPL-3.0 |
| T30 | detect-secrets | Yelp/detect-secrets | Apache-2.0 |
| T31 | zizmor | zizmorcore/zizmor | MIT |
| T32 | actionlint | rhysd/actionlint | MIT |
| T33 | OpenSSF Scorecard | ossf/scorecard | Apache-2.0 |
| T34 | Harden-Runner | step-security/harden-runner | Apache-2.0 |
| T35 | poutine | boostsecurityio/poutine | Apache-2.0 |
| T36 | OSV-Scanner | google/osv-scanner | Apache-2.0 |
| T37 | GitHub Advisory Database | github/advisory-database | CC-BY-4.0 |
| T38 | Trivy | aquasecurity/trivy | Apache-2.0 |
| T39 | Grype | anchore/grype | Apache-2.0 |
| T40 | dependency-review-action | actions/dependency-review-action | MIT |
| T41 | cargo-cyclonedx | CycloneDX/cyclonedx-rust-cargo | Apache-2.0 AND MIT |
| T42 | hadolint | hadolint/hadolint | GPL-3.0 |
| T43 | Bandit | PyCQA/bandit | Apache-2.0 |
| T44 | pip-audit | pypa/pip-audit | Apache-2.0 |
