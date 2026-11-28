#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copies C8's test cases for its ten general Rust detectors into
crates/rs/testdata, each under a header that says where it came from.

    python3 xtask/c8/vendor.py <C8 checkout>            rewrite the copy
    python3 xtask/c8/vendor.py <C8 checkout> --check    compare with the tree

C8 keeps a case as a crate (`src/lib.rs` and `Cargo.toml`). The copy keeps
the source as `<detector>/<vulnerable|remediated>-N.rs`, and the manifest,
as `<...>-N.toml`, only where the detector reads it. Nothing here is built.
"""
import subprocess
import sys
from pathlib import Path

PIN = "f99a7982e2fd"
REPO = Path(__file__).resolve().parents[2]
DEST = REPO / "crates" / "rs" / "testdata"
CASES = "test-cases/soroban"
# Detectors whose input is the manifest.
MANIFEST = {"overflow-check"}


def header(mark, path):
    return (
        f"{mark} Copied from C8 (THIRD_PARTY_NOTICES.md) at {PIN}: {path}\n"
        f"{mark} SPDX-License-Identifier: MIT\n\n"
    )


def build(checkout):
    out = {}
    for case in sorted((checkout / CASES).glob("*/*/*")):
        if not case.is_dir():
            continue
        detector, name = case.parts[-3], case.name
        if detector in MANIFEST:
            source, ext, mark = case / "Cargo.toml", "toml", "#"
        else:
            source, ext, mark = case / "src" / "lib.rs", "rs", "//"
        text = source.read_text()
        rel = source.relative_to(checkout).as_posix()
        out[Path(detector) / f"{name}.{ext}"] = (header(mark, rel) + text).encode()
    if not out:
        raise SystemExit("no test cases found")
    return out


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
    have = {p.relative_to(DEST) for p in DEST.rglob("*") if p.is_file() and "ours" not in p.parts}
    if "--check" in sys.argv:
        problems = [f"not in C8: {p}" for p in sorted(have - set(want))]
        for path, body in sorted(want.items()):
            file = DEST / path
            if not file.is_file():
                problems.append(f"missing: {path}")
            elif file.read_bytes() != body:
                problems.append(f"differs: {path}")
        if problems:
            raise SystemExit("\n".join(problems))
        print(f"{len(want)} files match C8 at {PIN}")
        return
    for path in have - set(want):
        (DEST / path).unlink()
    for path, body in want.items():
        file = DEST / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(body)
    print(f"wrote {len(want)} files from C8 at {PIN}")


if __name__ == "__main__":
    main()
