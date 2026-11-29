#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Ports C6's Rust review into crates/agent/prompts/lenses/c6.

    python3 xtask/c6/lenses.py <C6 checkout>            rewrite the lenses
    python3 xtask/c6/lenses.py <C6 checkout> --check    compare with the tree

C6's text is under CC BY-SA 4.0; THIRD_PARTY_NOTICES.md gives the
attribution and the licence, and this file is the record of what changed.

Each of C6's fifteen review clusters becomes one lens, `rs-<cluster>`.
Its text is the cluster prompt followed by the per-class prompts the
cluster's manifest entry lists, in manifest order, each under a heading
naming its pass, then the Rust shared rules (`rs-shared-rules.md`). The
changes, the first four where the text assumes C6's own orchestrator
(spec 5.10):

- the YAML front matter goes (its `covers` list is the pass headings);
- the cluster's title line goes: the lens title is the heading it is put
  under; headings move down two levels in a cluster prompt and three in a
  per-class prompt, under the prompt's `## Lens:` and its pass heading;
- each per-class prompt gets a heading, `#### Pass: <bug class> (<ID
  prefix>)`, since C6's worker reads it from a separate file, with
  ", requires `<flag>`" for a pass the manifest gates on a capability
  flag (C6's planner drops such a pass; here the pass says so instead);
- a search seed names the `search` tool instead of C6's search command
  (`SEED`), since the investigator searches with that tool, whose
  patterns take the same syntax;
- lines naming outside products and projects, or C6's orchestrator, are
  replaced with lines that describe them instead (`NAMES`). Each line is
  found by the SHA-256 of C6's text after the changes above, so this file
  holds only the new wording; each must match exactly one line.

A cluster whose manifest gate is a capability flag (`has_unsafe` and the
rest) runs only on files whose crate has it (`requires`, as `has-unsafe`);
every Rust lens also requires the file's crate to be tagged `rust-chain`.
The shared rules, the two key-material lenses, the token-integration
lens, the three whole-contract Solidity lenses (units and decimals,
specification compliance, differential review), the context-building
prompt, the variant-analysis prompt and the code-maturity criteria are adapted by hand (`HAND`,
`HAND_FILES`) and are not written
here, except the bug patterns the units lens carries (`EXTRACTS`);
`docs/reference.md` lists what differs from C6. The pin is checked by the
SHA-256 of every file read, including the files the hand-adapted ones come
from.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

PIN = "149d7b21f406"
REPO = Path(__file__).resolve().parents[2]
DEST = REPO / "crates" / "agent" / "prompts" / "lenses" / "c6"
SHARED = "c6/rs-shared-rules.md"
CHAIN = "rust-chain-crate"
# C6 writes each search seed as its search command's two-letter name, then
# "seed:".
SEED = re.compile(r"\b[a-z]{2} seed:")

# The SHA-256 at the pin of every C6 file read or adapted by hand: the
# cluster manifest, the zeroization pattern reference, and the rest. Files
# are found in the checkout by these hashes, so no C6 path is named here;
# the files the manifest lists are found relative to it.
PINS = json.loads((Path(__file__).resolve().parent / "pins.json").read_text())

# Hand-adapted lenses: (name, title, tags, languages, file, shared, requires).
HAND = [
    ("rs-zeroization", "Zeroization of key material", ["rust-chain"], ["rust"],
     "c6/rs-zeroization.md", [SHARED], [CHAIN]),  # with EXTRACTS ahead of SHARED
    ("rs-constant-time", "Constant-time handling of secrets", ["rust-chain"], ["rust"],
     "c6/rs-constant-time.md", [SHARED], [CHAIN]),
    ("sol-token-integration", "Token integration", ["solidity"], ["solidity"],
     "c6/sol-token-integration.md", ["sol-shared-rules.md", "sol-slugs.md"],
     ["external-erc20-call"]),
    ("sol-units-decimals", "Units and decimals", ["solidity"], ["solidity"],
     "c6/sol-units-decimals.md",
     ["c6/sol-units-decimals-patterns.md", "sol-shared-rules.md", "sol-slugs.md"], []),
    ("sol-spec-compliance", "Specification compliance", ["solidity"], ["solidity"],
     "c6/sol-spec-compliance.md", ["sol-shared-rules.md", "sol-slugs.md"], ["spec-docs"]),
    ("sol-differential-review", "Differential review", ["solidity"], ["solidity"],
     "c6/sol-differential-review.md", ["sol-shared-rules.md", "sol-slugs.md"],
     ["changed-contract"]),
]
# Hand-adapted files that are not lenses: the context-building pass's
# prompt (`crates/agent/src/prompt/context.rs`), the variant pass's
# (`crates/agent/src/prompt/variant.rs`) and the code-maturity criteria
# (`crates/agent/src/prompt/maturity.rs`).
HAND_FILES = {"rs-shared-rules.md", "rs-zeroization.md", "rs-constant-time.md",
              "sol-token-integration.md", "sol-units-decimals.md",
              "sol-spec-compliance.md", "sol-differential-review.md", "sol-context.md",
              "variant-analysis.md", "code-maturity.md"}

# Parts of C6's text written as they are, after `adapt` and `NAMES`, for the
# hand-adapted lenses (`rs-` parts go ahead of the zeroization lens's shared
# rules; the units lens lists its part in `HAND`): (output name, C6 file, [(first heading, the heading
# it stops before, or None for the end)]). Lines starting with a prefix in
# DROP go (they say what a C6 script cannot detect), and runs of blank lines
# left by a dropped line close up.
EXTRACTS = [
    ("rs-zeroization-types", "zeroizationPatterns", [("## Section A", "## Section B")]),
    ("rs-zeroization-apis", "zeroizationPatterns",
     [("## Section B", "## Section C"), ("## Section D", None)]),
    ("sol-units-decimals-patterns", "dimensionalBugPatterns",
     [("## Critical Bugs", "## Detection Strategies"), ("## False Positive Avoidance", None)]),
]
DROP = ("**Why undetectable**", "**Requires**")

# Per output file: (SHA-256 of C6's line after `adapt`, its replacement).
NAMES = json.loads((Path(__file__).resolve().parent / "names.json").read_text())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def index(checkout):
    """Every file of the checkout by its SHA-256."""
    found = {}
    for path in sorted(checkout.rglob("*")):
        if ".git" not in path.relative_to(checkout).parts and path.is_file():
            found.setdefault(sha(path.read_bytes()), path)
    return found


def pinned(found, digest):
    if digest not in found:
        raise SystemExit(f"no file in the checkout has SHA-256 {digest[:12]} (pin {PIN})")
    return found[digest]


def read(path):
    return path.read_bytes().decode()


def strip_front_matter(text):
    if text.startswith("---\n"):
        end = text.index("\n---\n", 4)
        text = text[end + 5:]
    return text.lstrip("\n")


def adapt(text, depth, drop_title):
    lines = strip_front_matter(text).split("\n")
    if drop_title:
        if not lines[0].startswith("# "):
            raise SystemExit("a cluster prompt no longer starts with its title")
        title = lines[0][2:].removeprefix("Cluster: ").strip()
        lines = lines[1:]
        while lines and not lines[0].strip():
            lines.pop(0)
    else:
        title = None
    out, fenced = [], False
    for line in lines:
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("#"):
            line = "#" * depth + line
        line = SEED.sub("search seed:", line)
        out.append(line)
    while out and not out[-1].strip():
        out.pop()
    return title, "\n".join(out) + "\n"


def rename(name, text):
    lines = text.split("\n")
    for digest, new in NAMES.get(name, []):
        hits = [i for i, line in enumerate(lines) if sha(line.encode()) == digest]
        if len(hits) != 1:
            raise SystemExit(f"{name}: line {digest[:12]} matches {len(hits)} lines, not one")
        lines[hits[0]] = new
    return "\n".join(line for line in lines if line is not None)


def extract(text, ranges):
    lines = text.split("\n")
    out = []
    for first, stop in ranges:
        start = [i for i, line in enumerate(lines) if line.startswith(first)]
        if len(start) != 1:
            raise SystemExit(f"{first!r} matches {len(start)} lines, not one")
        end = len(lines)
        if stop is not None:
            end = next(i for i, line in enumerate(lines) if line.startswith(stop))
        part = lines[start[0]:end]
        while part and part[-1].strip() in ("", "---"):
            part.pop()
        out.append("\n".join(part))
    return "\n\n---\n\n".join(out) + "\n"


def close_up(text):
    out, fenced = [], False
    for line in text.split("\n"):
        if line.startswith("```"):
            fenced = not fenced
        if not fenced and any(line.startswith(p) for p in DROP):
            continue
        if not fenced and not line.strip() and out and not out[-1].strip():
            continue
        out.append(line)
    return "\n".join(out)


def build(checkout):
    found = index(checkout)
    for digest in PINS["files"]:
        pinned(found, digest)
    manifest_path = pinned(found, PINS["manifest"])
    root = manifest_path.parents[2]
    manifest = json.loads(read(manifest_path))
    known = set(PINS["files"])

    def listed(rel):
        path = root / rel
        if not path.is_file() or sha(path.read_bytes()) not in known:
            raise SystemExit(f"{rel}: not the file at the pin {PIN}")
        return read(path)

    out, catalog = {}, []
    for cluster in manifest["clusters"]:
        cid = cluster["cluster_id"]
        title, body = adapt(listed(cluster["prompt"]), 2, True)
        name = f"rs-{cid}"
        out[f"{name}.md"] = rename(name, body)
        parts = []
        for p in cluster["passes"]:
            if "prompt" not in p:
                continue
            cls = f"rs-class-{p['bug_class']}"
            _, text = adapt(listed(p["prompt"]), 3, False)
            needs = "".join(f", requires `{r}`" for r in p.get("requires", []))
            head = f"#### Pass: {p['bug_class']} ({p['prefix']}){needs}\n\n"
            out[f"{cls}.md"] = head + rename(cls, text)
            parts.append(f"c6/{cls}.md")
        gate = cluster["gate"]
        requires = [CHAIN] + ([] if gate == "always" else [gate.replace("_", "-")])
        catalog.append({
            "name": name, "title": title, "tags": ["rust-chain"], "languages": ["rust"],
            "file": f"c6/{name}.md", "shared": parts + [SHARED], "requires": requires,
        })
    for name, role, ranges in EXTRACTS:
        _, text = adapt(extract(read(pinned(found, PINS[role])), ranges), 2, False)
        out[f"{name}.md"] = close_up(rename(name, text))
    zero = next(e for e in HAND if e[0] == "rs-zeroization")
    zero[5][:0] = [f"c6/{name}.md" for name, _, _ in EXTRACTS if name.startswith("rs-")]
    for name, title, tags, langs, file, shared, requires in HAND:
        catalog.append({"name": name, "title": title, "tags": tags, "languages": langs,
                        "file": file, "shared": shared, "requires": requires})
    out["catalog.json"] = json.dumps(catalog, indent=2, ensure_ascii=False) + "\n"
    return {n: b.encode() for n, b in out.items()}


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    want = build(Path(args[0]).resolve())
    if "--check" in sys.argv:
        stale = [n for n, b in want.items() if not (DEST / n).is_file()
                 or (DEST / n).read_bytes() != b]
        stale += [p.name for p in DEST.iterdir()
                  if p.name not in want and p.name not in HAND_FILES]
        stale += [n for n in HAND_FILES if not (DEST / n).is_file()]
        if stale:
            raise SystemExit("out of date: " + ", ".join(sorted(stale)))
        print(f"{len(want)} files match")
        return
    DEST.mkdir(parents=True, exist_ok=True)
    for name, body in want.items():
        (DEST / name).write_bytes(body)
    print(f"wrote {len(want)} files")


if __name__ == "__main__":
    main()
