# Dependencies

Every direct dependency is on this list; `cargo xtask deps` refuses any
other. Adding one needs a line in the pull request saying why.

serde, serde_json, toml, regex, globset, ignore, sha2, sha1, clap, tokio, reqwest
(rustls), async-trait, thiserror, anyhow, time, rand, tracing, tempfile,
unicode-normalization, isonomic-model-protocol, solar-compiler, solar-lint,
alloy-primitives, heck, syn, proc-macro2, semver. Test only: proptest, insta, assert_cmd.

Added beyond the spec's list (section 5.9):

- unicode-normalization: Unicode NFKC, which R1's verdict reconciliation
  applies to titles before comparing them (`reconcile.ts`). The standard
  library has no normaliser.
- sha1: `export --format md-dir` names each file by a SHA-1 of the
  finding's project, path, lines and slug, as R1 does, so a directory
  written by either tool keeps the same names. Not used for security.
- alloy-primitives and heck (`crates/sol` only): the source copied from C2
  uses them directly, for 256-bit integers, addresses and hashes in its
  lints and for the case conversions in its naming lints. Both are already
  in the dependency graph. Replacing them would mean editing
  the copied source, which stays unchanged so that moving the pin is a
  diff.
- semver (`crates/rs` only): the known-vulnerabilities detector compares
  locked versions with the version requirements in the advisory database,
  which are Cargo's. syn and proc-macro2 are on the spec's list; syn's
  `printing` feature is on because line numbers come through it.

C1 is pinned to the exact version C2 requires at its pin (`=0.3.1`), and
needs Rust 1.100. `annotate-snippets` is held in `Cargo.lock` at the
version in C2's own lock file (0.12.16): a later one draws two glyphs
differently, which changes nothing but the rendered text the C2 output
test compares.

Features in use, and why:

- serde_json `preserve_order`: keeps keys in the order they were read, so
  an unchanged record is rewritten byte for byte.
- time `local-offset` (CLI only): `export --discovered-today` takes "today"
  in local time, as R1 does. When the offset cannot be read safely the day
  is taken in UTC.
- serde_json `float_roundtrip`: parses every number exactly, so a cost such
  as `0.10596100000000001` is written back as read.

Licences are checked against the organization's allow-list by the shared CI
(`dependency licences`).
