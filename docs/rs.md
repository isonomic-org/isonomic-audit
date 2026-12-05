# Rust analysis for chain-facing code

Track B4 (spec 5.10). `crates/rs` ports C8's ten general Rust detectors
and runs them as a project analyzer, `rs`, in projects with the
`rust-chain` tech tag: a `Cargo.toml` that depends on a chain or
key-handling crate (`crates/scanner/src/chain_tech.rs`).

C8 runs its detectors inside the compiler on a nightly toolchain. That
builds the project, and a build runs the project's build scripts, which
rule 5 forbids. Here each detector reads the syntax tree of a source file,
or Cargo's own files, and nothing is built. `docs/rs-not-ported.md` says
what that changes, detector by detector.

## What runs

| Slug | Severity in C8 | Tier | Reads |
|---|---|---|---|
| `rs-overflow-check` | critical | precise | the workspace's `Cargo.toml` |
| `rs-incorrect-exponentiation` | critical | precise | source |
| `rs-unsafe-unwrap` | medium | normal | source |
| `rs-unsafe-expect` | medium | normal | source |
| `rs-empty-expect` | medium | normal | source |
| `rs-divide-before-multiply` | medium | normal | source |
| `rs-known-vulnerabilities` | medium | normal | `Cargo.lock` and the advisory database |
| `rs-avoid-panic-error` | enhancement | noisy | source |
| `rs-avoid-unsafe-block` | enhancement | noisy | source |
| `rs-assert-violation` | enhancement | noisy | source |

A candidate's pattern is the detector's message in C8, its lines are the
expression's (the first 20 for a block), and its snippet is the usual five
lines. No Rust candidate fails a direct scan on its own; they go to the
model like any other candidate.

Source files under a `tests`, `benches` or `examples` directory beside a
package's `Cargo.toml` are left out: C8 sees what a plain build compiles.
Elsewhere, items behind `#[cfg(test)]` and test functions are left out by
the detectors C8 runs on the compiled program, and read by
`avoid-unsafe-block`, which C8 runs before that
(`docs/rs-not-ported.md`).

At most 200 hits of one detector are reported for one file, and at most
20,000 candidates for one project; the notes name the files that had more
or were not reached. A snippet shows at most 400 bytes of a line.

## Known vulnerabilities

The detector compares each package `Cargo.lock` takes from the public
registry with a checkout of the advisory database the organization's
dependency job uses. It reads the database from the directory named by
`ISONOMIC_AUDIT_ADVISORY_DB`, which the operator sets; the scanned
repository cannot. When the scan has an advisory snapshot, as a release
does, the detector reads the snapshot's copy of the database instead:
the texts that were checked, handed to it, not the directory read again
(`docs/supply-chain.md`). Nothing is fetched. Without the variable the
detector does not run, and the notes say so. It does not replace the
dependency job: it puts the same result in front of the model as a
candidate.

## What the scanned repository controls

Every file is read through `isonomic_audit_core::isolate`: a regular file
under the scanned directory, up to 4 MiB. A path that leads outside it,
by a symbolic link included, is not read. Each batch of files is analysed
in a process of its own, a copy of the scan's executable, which answers
file by file and may run for 60 seconds; the parser walks a syntax tree by
recursion, so a file can be written to end the process that reads it. What
was answered before a run ended is kept, and the next run starts at the
file the last one was on. A file that ends a run it is first in is left
out and named in the notes with the files that do not parse, so such a
file costs itself and up to two runs' time. The analyzer as a whole stops
after 10 minutes on one project, and the notes name the files it did not
reach: enough slow files can keep later ones from being read, never
silently. The process's memory is not limited beyond what the size of a
file allows. On Unix each run has a process group of its own, and a
process it started that still holds its output when it ends is stopped
with the group; neither worker starts one. A process that left the group
and still holds the output is given up on, and the run counts as one that
did not end well. A run in its own group does not see an interrupt from
the terminal, so it ends itself: it exits when the process that started
it is gone, and when its 60 seconds have passed, whatever it is reading.
The Solidity worker uses the same watch (`isolate::watch`), with its
memory limit and without a time limit of its own (`docs/solidity.md`).

## Tests

`crates/rs/testdata/` holds C8's cases for eight of the detectors, copied
by `xtask/c8/vendor.py` (`--check` compares them with a checkout at the
pin); `testdata/ours/` holds cases in the same form for the two C8 has
none for here. `tests/cases.rs` requires every vulnerable case to trip its
detector on the lines it lists and every remediated one not to.
`tests/source.rs` pins each rule on a function of its own.
