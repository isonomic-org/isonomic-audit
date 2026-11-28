# Status

Newest first.

## 2026-11-27: Milestone 2 built

- `isonomic-audit-model`: the chat client (Isonomic AI API, loopback local,
  replay), retries, quota classification, the attestation hook; the fake
  model server in `isonomic-audit-testkit`.
- `isonomic-audit-agent`: seven read-only tools jailed to the root, prompt
  assembly from data extracted from R1, answer parsing with the JSON
  repair port, field repair, the refusal check, and the investigate loop.
- `isonomic-audit-pipeline`: `process` with R1's work selection and order,
  batching, claims and heartbeat, quota stop, cost, token and duration
  budgets, and resume.
- `isonomic-audit` (CLI): `process` (standard mode); human output on stderr.
- Gate: prompt samples reproduced; full loop green against the fake
  server; hostile table and canary green. A run against a local model is
  still to do on a machine that has one.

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
