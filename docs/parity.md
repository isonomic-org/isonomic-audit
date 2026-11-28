# Parity

## Data directory (Milestone 0 gate)

`crates/core/tests/r1_data.rs` checks that a data directory written by R1 is
read and rewritten unchanged. Its fixtures come from R1's own data
directory at the pin:

```
pnpm install --frozen-lockfile --ignore-scripts   # in an R1 checkout at the pin
cargo xtask r1-data <R1 checkout>                  # rebuilds the committed fixtures
```

Three stages are kept for twelve records chosen to cover every field the
directory uses:

- `raw`: exactly as R1 wrote them, with names and people replaced by text
  substitution only;
- `rewritten`: after R1's core loaded and wrote every record once;
- `fixed`: after a second R1 pass, R1's fixed point.

The checks:

1. `fixed` is rewritten byte for byte.
2. Each `raw` record rewritten here has the same content as R1's rewrite,
   finding IDs included, and differs from its input by nothing but the IDs.
3. A second rewrite changes nothing.

Known difference: a whole number of 2^53 or more is written with a
different spelling from R1's (same value when read back). No record at the
pin holds one.

The same checks over all 262 records, unchanged:

```
cargo xtask r1-data <R1 checkout> --full
ISONOMIC_AUDIT_R1_DATA=$PWD/target/r1-data-full cargo test -p isonomic-audit-core --test r1_data
```

Allowed differences, each explained:

- R1 puts a backfilled `findingId` last in its finding and moves it first
  on the next pass. This crate puts it first at once. Both layouts are
  R1's.
- One record in R1's directory was last written by something other than R1
  (it escapes non-ASCII characters). It is held to the content check only.
