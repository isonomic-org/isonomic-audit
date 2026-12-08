# Isonomic Audit

An AI security review for Isonomic's own repositories, run in CI. Regex
matchers find candidate code, a model investigates each candidate with
read-only tools, a second pass re-checks what it found, and pull requests
are gated on what survives.

It is a Rust port of R1 (`docs/reference.md`), with the same pipeline and
the same on-disk data format. The model is reached only through the
Isonomic AI API, or a loopback model for development.

## Layout

| Crate | Role |
|---|---|
| `isonomic-audit-core` | Schemas, finding IDs, path safety, runs, the record store, claims, config, extension traits. |
| `isonomic-audit-sol` | Solidity static analysis as a project analyzer (`docs/solidity.md`). |
| `isonomic-audit-rs` | Rust detectors for chain-facing and key-handling code as a project analyzer (`docs/rs.md`). |
| `isonomic-audit-supply` | Supply-chain checks over lockfiles and pinned contract libraries, offline, as a project analyzer (`docs/supply-chain.md`). |
| `xtask` | Repository checks and fixture tools. |

More crates land with each milestone (`docs/PROGRESS.md`).

## Data

A scanned repository keeps its state in `.isonomic-audit/`:

```
.isonomic-audit/
  audit.toml                 config
  data/<projectId>/
    project.json  INFO.md  config.json
    files/<source path>.json  one record per source file
    runs/<runId>.json         one per run
    reports/
```

## Rules

See `CONTRIBUTING.md` for the working rules and `docs/status.md` for where things
stand.

## Architecture

The architecture documentation of this project is maintained outside this
repository. `docs/` holds reference and usage documents only.
