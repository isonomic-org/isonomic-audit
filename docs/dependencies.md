# Dependencies

Every direct dependency is on this list; `cargo xtask deps` refuses any
other. Adding one needs a line in the pull request saying why.

serde, serde_json, toml, regex, globset, ignore, sha2, clap, tokio, reqwest
(rustls), async-trait, thiserror, anyhow, time, rand, tracing, tempfile,
unicode-normalization, isonomic-model-protocol. Test only: proptest, insta,
assert_cmd.

Added beyond the spec's list (section 5.9):

- unicode-normalization: Unicode NFKC, which R1's verdict reconciliation
  applies to titles before comparing them (`reconcile.ts`). The standard
  library has no normaliser.

Features in use, and why:

- serde_json `preserve_order`: keeps keys in the order they were read, so
  an unchanged record is rewritten byte for byte.
- serde_json `float_roundtrip`: parses every number exactly, so a cost such
  as `0.10596100000000001` is written back as read.

Licences are checked against the organization's allow-list by the shared CI
(`dependency licences`).
