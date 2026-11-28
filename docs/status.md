# Status

Newest first.

## 2026-11-26: Milestone 0 built

- Workspace, licence, notices, CI and the reference pin.
- `isonomic-audit-core`: schemas, finding IDs, path safety and the root
  jail, run IDs and liveness, the store with temp-file writes, claims under
  the per-project mutex with R1's reclaim rule, config, registry traits.
- Gate: R1's data directory at the pin (262 records) is read and rewritten
  unchanged; property tests green (`docs/parity.md`).
