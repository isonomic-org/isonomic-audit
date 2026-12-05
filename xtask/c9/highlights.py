#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Builds the L2 tech highlight from C9's multichain checklist.

    python3 xtask/c9/highlights.py <C9 checkout>              rewrite it
    python3 xtask/c9/highlights.py <C9 checkout> --check      compare with the tree
    python3 xtask/c9/highlights.py <C9 checkout> --sections   list C9's sections

C9 is under the MIT licence; THIRD_PARTY_NOTICES.md gives the notice.

C9 is one checklist: a heading per observation, each with its text. It is
cut at every heading line into sections, each running to the next heading,
and each section is known by the SHA-256 of its text, so no C9 heading
(most name an outside product) is copied here. `catalogue.json` beside
this file holds the bullets: ours, written from C9's text in R1's terse
highlight style, none of C9's text, each naming the sections it comes
from and the family it applies to. `common` applies on every L2; the
other families are those of `crates/core/data/l2-chains.json`, where the
chain names live, and apply on top for the chains in them. A family's
bullets are written after its label (a neutral description of the
chains in it), so each reads on its own when several families apply. Every section
is either used, by one bullet or several, or skipped with one reason,
never both and never neither, so a new or changed section at a new pin
fails the check.

Written: `crates/agent/prompts/highlights/c9.json`, the highlight's tag,
title and languages, the common bullets and each family's, read by
`crates/agent/src/prompt/data.rs`.

The pin is checked by the SHA-256 of C9's licence and of every file at
the pin (the set must be exactly the listed one), and of each section.
Files are found by those hashes, so no C9 path is named here; the one
file besides the licence and the checklist, a page of L1 data, is not
read.
"""
import hashlib
import json
import sys
from pathlib import Path

PIN = "29735d9e516d"
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
OUT = REPO / "crates" / "agent" / "prompts" / "highlights" / "c9.json"
CHAINS = REPO / "crates" / "core" / "data" / "l2-chains.json"
COMMON = "common"
MAX_BULLET = 260

CATALOGUE = json.loads((HERE / "catalogue.json").read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def files(checkout):
    """Every file at the pin, by SHA-256, with the checklist's path."""
    found = {}
    for p in sorted(checkout.rglob("*")):
        if p.is_file() and ".git" not in p.relative_to(checkout).parts:
            found[sha(p.read_bytes())] = p
    return found


def sections(text):
    """The checklist cut at each heading line, in order."""
    out, cur = [], []
    for line in text.split("\n"):
        if line.startswith("#") and cur:
            out.append("\n".join(cur))
            cur = []
        cur.append(line)
    if cur:
        out.append("\n".join(cur))
    return out


def build(checkout):
    at_pin = files(checkout)
    pins = CATALOGUE["files"]
    if sorted(at_pin) != sorted(pins):
        raise SystemExit(f"files at {checkout}: not the files at the pin {PIN}")
    lic = at_pin[CATALOGUE["license"]]
    if lic.name != "LICENSE":
        raise SystemExit("LICENSE: not the file at the pin")
    checklist = at_pin[CATALOGUE["checklist"]].read_text()
    secs = [sha(s.encode()) for s in sections(checklist)]
    if len(set(secs)) != len(secs):
        raise SystemExit("two sections with the same text")
    used = {}
    for i, b in enumerate(CATALOGUE["bullets"]):
        for s in b["from"]:
            used.setdefault(s, []).append(f"bullet {i}")
    for s, why in CATALOGUE["skipped"].items():
        if not why.strip():
            raise SystemExit(f"section {s[:12]}: a skip needs a reason")
        used.setdefault(s, []).append("skipped")
    for s, by in used.items():
        if s not in secs:
            raise SystemExit(f"section {s[:12]}: not in the checklist at the pin")
        if len(by) != 1 and "skipped" in by:
            raise SystemExit(f"section {s[:12]}: both used and skipped")
    missing = [s for s in secs if s not in used]
    if missing:
        raise SystemExit("sections neither used nor skipped: "
                         + ", ".join(s[:12] for s in missing))
    table = json.loads(CHAINS.read_text())["chains"]
    families = sorted({c["family"] for c in table if c["family"]})
    labels = CATALOGUE["families"]
    if sorted(labels) != families:
        raise SystemExit(f"catalogue.json: family labels {sorted(labels)} are not the "
                         f"families of {CHAINS.name}, {families}")
    order = [COMMON] + families
    out = {"tag": CATALOGUE["tag"], "title": CATALOGUE["title"],
           "languages": CATALOGUE["languages"], "common": [], "families": {}}
    for f in families:
        out["families"][f] = []
    for b in CATALOGUE["bullets"]:
        text = b["text"].strip()
        if not text or "\n" in text or len(text) > MAX_BULLET:
            raise SystemExit(f"bullet {text[:40]!r}: one line of at most {MAX_BULLET}")
        if not b["from"]:
            raise SystemExit(f"bullet {text[:40]!r}: names no section")
        if b["family"] not in order:
            raise SystemExit(f"bullet {text[:40]!r}: family {b['family']!r} is not "
                             f"{COMMON!r} or one of {CHAINS.name}")
        if b["family"] == COMMON:
            out["common"].append(text)
        else:
            out["families"][b["family"]].append(f"{labels[b['family']]}: {text}")
    for f in families:
        if not out["families"][f]:
            raise SystemExit(f"family {f}: no bullets")
    return {OUT: (json.dumps(out, indent=2, ensure_ascii=False) + "\n").encode()}


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        raise SystemExit(__doc__)
    checkout = Path(args[0]).resolve()
    if "--sections" in sys.argv:
        text = files(checkout)[CATALOGUE["checklist"]].read_text()
        for s in sections(text):
            print(sha(s.encode()), s.split("\n", 1)[0])
        return
    want = build(checkout)
    n = len(CATALOGUE["bullets"])
    if "--check" in sys.argv:
        stale = [str(p.relative_to(REPO)) for p, b in want.items()
                 if not p.is_file() or p.read_bytes() != b]
        if stale:
            raise SystemExit("out of date: " + ", ".join(sorted(stale)))
        print(f"{len(want)} file matches ({n} bullets)")
        return
    for path, body in want.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    print(f"wrote {len(want)} file ({n} bullets)")


if __name__ == "__main__":
    main()
