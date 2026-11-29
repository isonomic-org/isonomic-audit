#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copies the C4 test contracts the ports need (docs/sol-c4-gap.md) and
writes what C4 reports on each, from a C4 checkout at its pin.

    python3 xtask/c4/vendor.py <C4 checkout>            rewrite the copy
    python3 xtask/c4/vendor.py <C4 checkout> --check    fail if it differs

C4's detector tests are the `Test(...)` entries of its detector test file:
a detector class, a contract and a compiler version. For each ported
detector every such entry becomes a case. The contract, with the files it
imports by relative path, is copied byte for byte into
crates/sol-extra/testdata-c4/<detector>/<version>/, and the expected
instances come from C4's committed snapshot for that test: each result is
a paragraph of the snapshot, and its instance is the file and first line
of the first source location the paragraph names, which is the element
C4 lists first for the result. A test whose snapshot is missing, or a
result that names no source location, stops the copy.
"""

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

PIN = "97c1d10d8107"
REPO = Path(__file__).resolve().parents[2]
DEST = REPO / "crates" / "sol-extra" / "testdata-c4"
TESTS = "tests/e2e/detectors/"
DATA = TESTS + "test_data/"

# The ported detectors, by C4's detector ID.
PORTED = [
    "backdoor",
    "domain-separator-collision",
    "incorrect-return",
    "msg-value-in-nonpayable",
    "shadowing-abstract",
    "unprotected-upgrade",
]

TEST = re.compile(r'Test\(\s*all_detectors\.(\w+),\s*"([^"]+)",\s*"([^"]+)"')
ARGUMENT = re.compile(r'class (\w+)\([^)]*\):.*?ARGUMENT = "([^"]+)"', re.S)
IMPORT = re.compile(r'^\s*import\s+[^;]*?"(\.[^"]+)"', re.M)
LOCATION = re.compile(r"\((" + re.escape(DATA) + r"[^#)]+)#L?(\d+)")


def detector_ids(c4):
    """C4's detector class name -> detector ID."""
    out = {}
    # C4's package directory is the one that holds its detector registry.
    package = next(c4.glob("*/detectors/all_detectors.py")).parent.parent
    for path in (package / "detectors").rglob("*.py"):
        for name, arg in ARGUMENT.findall(path.read_text()):
            out[name] = arg
    return out


def snapshot_name(cls, version, contract):
    flat = contract.replace(".", "_").replace("-", "_")
    return f"detectors__detector_{cls}_{version.replace('.', '_')}_{flat}__0.txt"


def with_imports(base, name, seen):
    """`name` and the files it imports by relative path, in `base`."""
    if name in seen:
        return
    seen.append(name)
    text = (base / name).read_text()
    for target in IMPORT.findall(text):
        resolved = (base / name).parent / target
        rel = resolved.resolve().relative_to(base.resolve()).as_posix()
        with_imports(base, rel, seen)


def expected(text, snapshot):
    """(file under the test's directory, line) for each result."""
    out = []
    for paragraph in re.split(r"\n\s*\n", text):
        if not paragraph.strip():
            continue
        match = LOCATION.search(paragraph)
        if not match:
            raise SystemExit(f"{snapshot.name}: a result names no source location:\n{paragraph}")
        out.append([match.group(1)[len(DATA):], int(match.group(2))])
    return sorted(out)


def build(c4):
    ids = detector_ids(c4)
    source = (c4 / TESTS / "test_detectors.py").read_text()
    cases, files = [], {}
    for cls, contract, version in TEST.findall(source):
        detector = ids.get(cls)
        if detector not in PORTED:
            continue
        base = c4 / DATA / detector / version
        names = []
        with_imports(base, contract, names)
        for name in names:
            files[f"{detector}/{version}/{name}"] = (base / name).read_bytes()
        snapshot = c4 / TESTS / "snapshots" / snapshot_name(cls, version, contract)
        if not snapshot.exists():
            raise SystemExit(f"no snapshot for {cls} {version} {contract}")
        cases.append(
            {
                "detector": detector,
                "contracts": [f"{detector}/{version}/{contract}"],
                "expect": expected(snapshot.read_text(), snapshot),
            }
        )
    missing = set(PORTED) - {c["detector"] for c in cases}
    if missing:
        raise SystemExit(f"no C4 test for {sorted(missing)}")
    cases.sort(key=lambda c: (c["detector"], c["contracts"]))
    lines = ",\n".join(json.dumps(c) for c in cases)
    files["cases.json"] = f"[\n{lines}\n]\n".encode()
    return files


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    c4 = Path(args[0])
    head = subprocess.run(
        ["git", "-C", str(c4), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if not head.startswith(PIN):
        raise SystemExit(f"C4 checkout is at {head}, not {PIN}")
    files = build(c4)
    if "--check" in sys.argv:
        have = {
            p.relative_to(DEST).as_posix(): p.read_bytes() for p in DEST.rglob("*") if p.is_file()
        }
        if have != files:
            extra = sorted(set(have) - set(files))
            lost = sorted(set(files) - set(have))
            changed = sorted(k for k in set(have) & set(files) if have[k] != files[k])
            raise SystemExit(f"testdata-c4 differs: extra {extra}, missing {lost}, changed {changed}")
        print(f"{len(files)} files match C4 at {PIN}")
        return
    if DEST.exists():
        shutil.rmtree(DEST)
    for rel, data in files.items():
        path = DEST / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    print(f"wrote {len(files)} files from C4 at {PIN}")


if __name__ == "__main__":
    main()
