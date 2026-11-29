#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Ports C5's twelve attack lenses into crates/agent/prompts/lenses.

    python3 xtask/c5/lenses.py <C5 checkout>            rewrite the lenses
    python3 xtask/c5/lenses.py <C5 checkout> --check    compare with the tree

Each lens is one of C5's attack-lens files (`SRC` below) with only these
changes, the first three where the text assumes C5's own orchestrator
(spec 5.10):

- the file's title line goes: the lens title is the heading it is put under;
- headings move down two levels, under the prompt's `## Lens:` heading;
- "Add to FINDINGs:" reads "In each finding's `description`, also give:",
  since findings are reported in the JSON output, not as C5's blocks;
- the names of outside products and projects are replaced with neutral
  descriptions (`NAMES`), since this repository names none outside its
  notices. Each replacement must apply exactly once.

The shared rules (`sol-shared-rules.md`) are adapted by hand and are not
written here; `docs/reference.md` lists what differs from C5's. The
catalog lists the lenses in the spec's order with the shared rules after
each. The pin is checked by the SHA-256 of every file read.
"""
import hashlib
import json
import sys
from pathlib import Path

PIN = "eacfc09b365d"
REPO = Path(__file__).resolve().parents[2]
DEST = REPO / "crates" / "agent" / "prompts" / "lenses"
SRC = "solidity-auditor/references/hacking-agents"
SHARED = "sol-shared-rules.md"

# (C5 file stem, lens name, title, SHA-256 at the pin), in the spec's order.
LENSES = [
    ("execution-trace", "Execution trace",
     "970afaeb794047b62abcb27751c51c3b5cdb245761f0bfd643461bdccd4e80ff"),
    ("flow-gap", "Flow gap",
     "93756415a7ca1610c3e9dc7f14d1d86298bf23b474d64dbfe5a6791ce3390b0b"),
    ("economic-security", "Economic security",
     "94d36d8d5faffedf9adab1571ad67daa0cb257f04de4b6ded699d646f1ddf378"),
    ("trust-gap", "Trust gap",
     "56d4cc61dd6d6486788d25a2581acf8792b05583e2996d32c5fd5914f84bb946"),
    ("boundary", "Boundary",
     "45973022ea62c73cd406c3ffaa318c2ba2a6f68c92e4a6ada6dfb32fb69823dc"),
    ("first-principles", "First principles",
     "68d3c81d51479ab5f748791c4f27442095d23f38f07de4302c38ea1422333470"),
    ("asymmetry", "Asymmetry",
     "8180f5542c3cca3e7abf5816314879df44fe2f5f3840f780a17de67d504e10ad"),
    ("periphery", "Periphery",
     "de0b3b0ce44ade13f263ea06f127b94599594c89b39348dd6fc870a949649406"),
    ("math-precision", "Math precision",
     "e43bd597e9cceb9a542795c05393dbaea1b9810393d7fc0ec5db1162ef2f213e"),
    ("numerical-gap", "Numerical gap",
     "257ef47089f020fe8f63b8c8229fef163bd82eb51bdf2d41bcb060db47591cec"),
    ("access-control", "Access control",
     "8904a3ae34b25fc070e3be323542607fd1aa241403fac912c0a1a5ab63e66595"),
    ("invariant", "Invariant",
     "c224fd26b179ccd00525ee72376a270290c3121be4bc02960733b8c9bc329e0f"),
]

# Per file: (C5's words, ours).
NAMES = {
    "asymmetry": [
        ("The Beefy pattern:", "A vault exploit pattern:"),
    ],
    "boundary": [
        ("Void return (USDT-style)", "Void return (as some major stablecoins do)"),
        ("(Tether Gold class)", "(as some asset-backed tokens do)"),
        ("Distinct from USDT-style void return", "Distinct from the void return above"),
        ("(BTC bech32, Solana 32-byte, attacker-chosen length)",
         "(a bech32 address, a 32-byte non-EVM address, attacker-chosen length)"),
    ],
    "economic-security": [
        ("non-standard tokens like DAI.",
         "non-standard tokens whose permit predates ERC-2612."),
    ],
    "flow-gap": [
        ("(V3 mint callback,", "(a concentrated-liquidity pool's mint callback,"),
    ],
    "periphery": [
        ("(NFTManager, Facet, wrapper)", "(a position manager, a facet, a wrapper)"),
    ],
}


def rename(stem, text):
    for old, new in NAMES.get(stem, []):
        if text.count(old) != 1:
            raise SystemExit(f"{stem}: {old!r} is not in the text exactly once")
        text = text.replace(old, new)
    return text


def adapt(text):
    lines = text.split("\n")
    if not lines[0].startswith("# "):
        raise SystemExit("a lens file no longer starts with its title")
    lines = lines[1:]
    while lines and not lines[0].strip():
        lines.pop(0)
    out, fenced = [], False
    for line in lines:
        if line.startswith("```"):
            fenced = not fenced
        elif not fenced and line.startswith("#"):
            line = "##" + line
        elif line == "Add to FINDINGs:":
            line = "In each finding's `description`, also give:"
        out.append(line)
    return "\n".join(out)


def build(checkout):
    out, catalog = {}, []
    for stem, title, sha in LENSES:
        raw = (checkout / SRC / f"{stem}-agent.md").read_bytes()
        if hashlib.sha256(raw).hexdigest() != sha:
            raise SystemExit(f"{stem}-agent.md differs from the pin {PIN}")
        name = f"sol-{stem}"
        out[f"{name}.md"] = rename(stem, adapt(raw.decode())).encode()
        catalog.append({
            "name": name, "title": title, "tags": ["solidity"],
            "languages": ["solidity"], "file": f"{name}.md", "shared": [SHARED],
        })
    out["catalog.json"] = (json.dumps(catalog, indent=2) + "\n").encode()
    return out


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    want = build(Path(args[0]).resolve())
    if "--check" in sys.argv:
        stale = [n for n, b in want.items() if not (DEST / n).is_file()
                 or (DEST / n).read_bytes() != b]
        stale += [p.name for p in DEST.glob("sol-*.md")
                  if p.name not in want and p.name != SHARED]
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
