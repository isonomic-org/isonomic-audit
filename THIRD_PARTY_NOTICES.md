# Third-party notices

This file is the only place in this repository that names an outside
project. Everywhere else the project below is called by its ID, R1.

## R1

- Project: deepsec, https://github.com/vercel-labs/deepsec
- Commit ported from: `895e0bc6fa17e9bb6219c3d88edebc8c6a26fa79` (23 Nov 2026)
- Licence: Apache License 2.0; the full text is in
  [`licenses/R1-Apache-2.0.txt`](licenses/R1-Apache-2.0.txt).

R1's NOTICE file reads:

```
deepsec
Copyright 2026 Vercel, Inc. and contributors

This product includes software developed at Vercel, Inc.
(https://vercel.com/).
```

Isonomic Audit is a port of R1 from TypeScript to Rust. The code was
changed: it was rewritten in another language, and the changes listed as
"Isonomic change" in `docs/reference.md` were made. The port as a whole is
distributed under GPL-3.0-or-later (`LICENSE`), as the Apache License 2.0
permits.

Test fixtures under `crates/core/tests/fixtures/r1-data/` were derived from
the data directory kept in R1's repository at the commit above, with names
and people replaced.

`fixtures/scan/vulnerable-app/` is a copy of R1's `fixtures/vulnerable-app`
at the commit above. `fixtures/scan/polyglot/` is generated from the
examples in R1's matchers at that commit (`xtask/r1/scan-vectors.mts`).
Both are used only as test input.

## R1-D1

- Project: jsonrepair, https://github.com/josdejong/jsonrepair, version
  3.14.0 (the version R1 pins at the commit above)
- Licence: ISC; the full text is in
  [`licenses/R1-D1-ISC.txt`](licenses/R1-D1-ISC.txt).

`crates/agent/src/parse/repair/` is a port of its repair function and
string utilities from JavaScript to Rust, kept line for line so it repairs
exactly as R1 does. The port is distributed under GPL-3.0-or-later, as the
ISC licence permits, with the copyright and permission notice above kept.
