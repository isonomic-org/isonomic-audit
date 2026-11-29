#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Builds the Solidity slug catalogue from C7's vulnerability classes.

    python3 xtask/c7/slugs.py <C7 checkout>            rewrite the catalogue
    python3 xtask/c7/slugs.py <C7 checkout> --check    compare with the tree

C7 is under the MIT licence; THIRD_PARTY_NOTICES.md gives the notice.

Each of C7's vulnerability classes (one file in its `vulnerabilities/`
directory) becomes the vulnSlug `sol-<file stem>`. `catalogue.json` beside
this file holds, per class, the SHA-256 of C7's file at the pin, its SC
label (SC01 to SC10, `docs/slugs.md` justifies each) and its one-line
reviewer note. The notes are ours, written from C7's text, in R1's
slug-note style. Only the class title is taken from C7's text: the file's
first line, with its heading marks and doubled backticks dropped. No title
names an outside product, so there is no replacement table.

Written:

- `crates/agent/prompts/slug-notes/c7.json`: the notes in R1's slug-notes
  format (slug to note), read with R1's notes;
- `crates/agent/prompts/lenses/sol-slugs.md`: the slugs with their titles
  and notes, appended to every Solidity lens after the shared rules;
- `crates/core/data/sc-labels.json`: the SC label of each slug, which
  reports and SARIF show.

The pin is checked by the SHA-256 of C7's licence and of every class file,
and the class files at the pin must be exactly the ones listed.
"""
import hashlib
import json
import sys
from pathlib import Path

PIN = "c3f75317fca7"
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
PREFIX = "sol-"
LABELS = {f"SC{n:02}" for n in range(1, 11)}
NOTES = REPO / "crates" / "agent" / "prompts" / "slug-notes" / "c7.json"
LENS = REPO / "crates" / "agent" / "prompts" / "lenses" / "sol-slugs.md"
SC = REPO / "crates" / "core" / "data" / "sc-labels.json"

CATALOGUE = json.loads((HERE / "catalogue.json").read_text())

HEAD = """### Known Solidity slugs

When one of these fits the root cause, use it as `vulnSlug`; otherwise use
`other-` as the output rules say. Each is followed by its class and a note
on what to confirm before flagging.
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def title(text):
    first = text.split("\n", 1)[0]
    if not first.startswith("#"):
        raise SystemExit("a class file no longer starts with its title")
    return first.lstrip("#").strip().replace("``", "`")


def build(checkout):
    if sha((checkout / "LICENSE").read_bytes()) != CATALOGUE["license"]:
        raise SystemExit(f"LICENSE: not the file at the pin {PIN}")
    src = checkout / "vulnerabilities"
    classes = CATALOGUE["classes"]
    names = [c["class"] for c in classes]
    if names != sorted(set(names)):
        raise SystemExit("catalogue.json: classes not sorted or listed twice")
    found = sorted(p.stem for p in src.glob("*.md"))
    if found != names:
        extra = sorted(set(found) - set(names))
        missing = sorted(set(names) - set(found))
        raise SystemExit(f"classes at {src}: unlisted {extra}, missing {missing}")
    notes, labels, lines = {}, {}, []
    for c in classes:
        raw = (src / f"{c['class']}.md").read_bytes()
        if sha(raw) != c["sha256"]:
            raise SystemExit(f"{c['class']}: not the file at the pin {PIN}")
        if c["sc"] not in LABELS:
            raise SystemExit(f"{c['class']}: {c['sc']!r} is not SC01 to SC10")
        note = c["note"].strip()
        if not note or "\n" in note:
            raise SystemExit(f"{c['class']}: the note must be one line")
        slug = PREFIX + c["class"]
        notes[slug] = note
        labels[slug] = c["sc"]
        lines.append(f"- `{slug}` ({title(raw.decode())}): {note}")
    dump = lambda v: (json.dumps(v, indent=2, ensure_ascii=False) + "\n").encode()
    return {
        NOTES: dump(notes),
        LENS: (HEAD + "\n" + "\n".join(lines) + "\n").encode(),
        SC: dump(labels),
    }


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    want = build(Path(args[0]).resolve())
    if "--check" in sys.argv:
        stale = [str(p.relative_to(REPO)) for p, b in want.items()
                 if not p.is_file() or p.read_bytes() != b]
        if stale:
            raise SystemExit("out of date: " + ", ".join(sorted(stale)))
        print(f"{len(want)} files match ({len(CATALOGUE['classes'])} slugs)")
        return
    for path, body in want.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    print(f"wrote {len(want)} files ({len(CATALOGUE['classes'])} slugs)")


if __name__ == "__main__":
    main()
