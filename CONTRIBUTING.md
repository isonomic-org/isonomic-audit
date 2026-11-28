# Contributing to Isonomic Audit

Read the spec (Isonomic Audit: architecture v0.4) and `docs/reference.md`
before changing behaviour, and `docs/status.md` for where things stand.

## Rules

1. **Port, do not invent.** Each module names the R1 files it comes from.
   Read them at the pin, then write the Rust with the same behaviour, field
   names and edge cases. Only "Isonomic change" items differ; list each in
   `docs/reference.md`.
2. **R1's data format, identical at the JSON level.** An unchanged record is
   rewritten byte for byte (`docs/parity.md`).
3. **No third-party model APIs and no provider keys.** The only model route
   is the Isonomic AI API, plus the local and replay development routes. No
   code path, flag, variable or doc mentions another provider.
4. **The investigating agent is read-only.** No shell, no writes, no network
   tool. Not to be relaxed.
5. **The CI job never runs code from the checkout it audits.**
6. **On a public repository, finding details go to code scanning only.**
7. **Names.** Outside projects are named only in `THIRD_PARTY_NOTICES.md`;
   elsewhere the reference is R1. Nothing says how the code was written.
8. **Every module ships with its tests** (spec section 9).
9. **Dependencies** only from `docs/dependencies.md`; `cargo xtask deps` checks.
10. **Small files.** Every file under 20 KB; `cargo xtask sizes` checks.
11. **Hermetic tests.** No network, no real model, no randomness without a
    fixed seed; time comes from an injected clock.
12. **No panic on any input** from a repository, a model or a record.

## Workflow

- One milestone issue per pull request where possible; gates before the
  next milestone starts.
- Before pushing: `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`,
  `cargo test`, `cargo xtask deps`, `cargo xtask sizes`.
- Update `docs/status.md` (newest first) and `docs/PROGRESS.md` in the same
  pull request.
