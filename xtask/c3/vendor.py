#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copies the C3 test contracts the ports need (docs/sol-c3-gap.md) and
writes what C3 expects of each, from a C3 checkout at its pin.

    python3 xtask/c3/vendor.py <C3 checkout>            rewrite the copy
    python3 xtask/c3/vendor.py <C3 checkout> --check    fail if it differs

For each ported detector, CASES lists C3's own unit tests: the contracts
each one loads and the instance count it asserts, copied by hand from the
test code at the pin. The expected instances (file and line) are C3's,
taken from its committed report on its test project, restricted to those
contracts; the count must agree with the copied one, so a report that
drifted from the tests, or a miscopied count, stops the copy. The
contracts are copied byte for byte into crates/sol/testdata-c3/.
"""

import json
import subprocess
import sys
from pathlib import Path

PIN = "a902831fcb31"
REPO = Path(__file__).resolve().parents[2]
DEST = REPO / "crates" / "sol" / "testdata-c3"
PLAYGROUND = "tests/contract-playground/"
REPORT = "reports/playground-json-report.json"

# detector: [(contracts under the test project's src/, count C3's test asserts)]
CASES = {
    "builtin-symbol-shadowing": [(["BuiltinSymbolShadow.sol"], 4)],
    "function-pointer-in-constructor": [(["FunctionPointers.sol"], 1)],
    "local-variable-shadowing": [(["LocalVariableShadow.sol"], 3)],
    "state-variable-shadowing": [(["StateShadowing.sol"], 1)],
    "multiple-constructors": [
        (["MultipleConstructorSchemes.sol"], 1),
        (["ArbitraryTransferFrom.sol"], 0),
    ],
    "pre-declared-local-variable-usage": [(["PreDeclaredVarUsage.sol"], 1)],
    "void-constructor": [(["VoidConstructor.sol"], 1)],
    "reused-contract-name": [
        (["reused_contract_name/ContractA.sol", "reused_contract_name/ContractB.sol"], 2),
    ],
}


def build(checkout):
    report = json.loads((checkout / REPORT).read_text())
    found = {}
    for group in ("high_issues", "low_issues"):
        for issue in report[group]["issues"]:
            found[issue["detector_name"]] = [
                (i["contract_path"].removeprefix("src/"), i["line_no"]) for i in issue["instances"]
            ]
    files, cases = {}, []
    for detector, tests in sorted(CASES.items()):
        for contracts, count in tests:
            expect = sorted(
                [path, line] for path, line in found.get(detector, []) if path in contracts
            )
            if len(expect) != count:
                raise SystemExit(
                    f"{detector} on {contracts}: C3's report has {len(expect)}, its test {count}"
                )
            cases.append({"detector": detector, "contracts": contracts, "expect": expect})
            for c in contracts:
                files[Path(c)] = (checkout / PLAYGROUND / "src" / c).read_bytes()
    body = "[\n" + ",\n".join(json.dumps(c) for c in cases) + "\n]\n"
    files[Path("cases.json")] = body.encode()
    return files


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    checkout = Path(args[0]).resolve()
    head = subprocess.run(
        ["git", "-C", str(checkout), "rev-parse", "HEAD"], capture_output=True, text=True
    ).stdout.strip()
    if not head.startswith(PIN):
        raise SystemExit(f"{checkout} is at {head or 'no commit'}, not at the pin {PIN}")
    want = build(checkout)
    have = {p.relative_to(DEST) for p in DEST.rglob("*") if p.is_file()} if DEST.exists() else set()
    if "--check" in sys.argv:
        problems = [f"not in C3: {p}" for p in sorted(have - set(want))]
        problems += [f"missing: {p}" for p in sorted(set(want) - have)]
        problems += [f"differs: {p}" for p in sorted(have & set(want)) if (DEST / p).read_bytes() != want[p]]
        if problems:
            raise SystemExit("\n".join(problems))
        print(f"{len(want)} files match C3 at {PIN}")
        return
    for p in have - set(want):
        (DEST / p).unlink()
    for d in sorted((d for d in DEST.rglob("*") if d.is_dir()), reverse=True):
        if not any(d.iterdir()):
            d.rmdir()
    for p, body in want.items():
        (DEST / p).parent.mkdir(parents=True, exist_ok=True)
        (DEST / p).write_bytes(body)
    print(f"wrote {len(want)} files from C3 at {PIN}")


if __name__ == "__main__":
    main()
