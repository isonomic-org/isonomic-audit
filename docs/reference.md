# Reference

Isonomic Audit is a port of R1 (see `THIRD_PARTY_NOTICES.md`).

## The pin

| | |
|---|---|
| R1 commit | `895e0bc6fa17e9bb6219c3d88edebc8c6a26fa79` |
| Date | 23 Nov 2026 |
| Pinned on | 26 Nov 2026 |

Every port is made from this commit. Moving the pin is a needs-master
change: it comes with re-run parity checks (`docs/parity.md`) and a list of
what changed in R1 between the two commits.

## How to port

1. Read the R1 files a module names (architecture v0.2, section 4) at the pin.
2. Write the Rust equivalent with the same behaviour, field names and edge
   cases. R1's code wins over its docs and over the spec's summaries of it.
3. Only the spec's "Isonomic change" items differ. Each one is listed below
   when it lands, with where it lives.
4. Port R1's tests for the module and add the ones the spec's section 9 lists.

## Isonomic changes made so far

None yet.
