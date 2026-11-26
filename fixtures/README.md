# Fixtures

Test input only; nothing here is built or run.

`scan/` is rebuilt by `cargo xtask scan-vectors <R1 checkout>` and must not
be edited by hand: the whole-scan parity vectors were computed over these
exact bytes (`docs/parity.md`). Its files are R1's fixture and R1's matcher
examples, so they carry no licence headers and keep R1's matcher data as
written (`THIRD_PARTY_NOTICES.md`).
