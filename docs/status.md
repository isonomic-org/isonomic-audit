# Status

Newest first.

## 2026-11-26: Milestone 1 built

- `isonomic-audit-scanner`: glob engine and JavaScript regex translation,
  the file walk and ignore list, tech detection, gates, the scan driver and
  `scanFiles`, all 198 R1 matchers, the declarative compiler for project
  matchers, and the seven-matcher Isonomic pack.
- `isonomic-audit` (CLI): `init`, `scan`, `status`.
- Gate: every example fires; glob, matcher and whole-scan vectors match R1
  at the pin (also over R1's own checkout, 280 records); 2,000 files scan
  in about 1 s (`docs/parity.md`).

## 2026-11-26: Milestone 0 built

- Workspace, licence, notices, CI and the reference pin.
- `isonomic-audit-core`: schemas, finding IDs, path safety and the root
  jail, run IDs and liveness, the store with temp-file writes, claims under
  the per-project mutex with R1's reclaim rule, config, registry traits.
- Gate: R1's data directory at the pin (262 records) is read and rewritten
  unchanged; property tests green (`docs/parity.md`).
