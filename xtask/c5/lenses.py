#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Ports C5's twelve attack lenses and its threat profiles.

    python3 xtask/c5/lenses.py <C5 checkout>            rewrite the lenses
    python3 xtask/c5/lenses.py <C5 checkout> --check    compare with the tree

Each lens is one of C5's attack-lens files with only these
changes, the first three where the text assumes C5's own orchestrator
(spec 5.10):

- the file's title line goes: the lens title is the heading it is put under;
- headings move down two levels, under the prompt's `## Lens:` heading;
- "Add to FINDINGs:" reads "In each finding's `description`, also give:",
  since findings are reported in the JSON output, not as C5's blocks;
- lines naming outside products and projects are replaced with lines that
  describe them instead (`NAMES`), since this repository names none outside
  its notices. Each line is found by the SHA-256 of C5's text, so this file
  holds only the new wording; each must match exactly one line.

The shared rules (`sol-shared-rules.md`) are adapted by hand and are not
written here; `docs/reference.md` lists what differs from C5's. The
catalog lists the lenses in the spec's order with the shared rules after
each, then C7's slug list (`sol-slugs.md`, written by `xtask/c7/slugs.py`).
The pin is checked by the SHA-256 of every file read, and C5's lens
directory is found in the checkout as the one directory that holds all
twelve files at those hashes.

Also written: C5's protocol threat profiles (the threat reference of its
pre-audit report skill, found by its hash among C5's files), one file
per protocol type under crates/agent/prompts/profiles, each the
profile's text from below its heading to the rule or heading that ends
it, with the lines in `NAMES["threats"]` replaced. The heading and C5's
notes on writing its report are not copied: the prompt gives its own
heading, and findings are not that report. The types' names and
detection signals are ours, in crates/core/data/threat-profiles.json;
this checks that its titles are C5's headings in C5's order, and that
every name in C5's detection table is ported by one signal (`from`) or
skipped with a reason (`SKIPPED_SIGNALS`).
"""
import hashlib
import json
import re
import sys
from pathlib import Path

PIN = "eacfc09b365d"
REPO = Path(__file__).resolve().parents[2]
DEST = REPO / "crates" / "agent" / "prompts" / "lenses"
SHARED = "sol-shared-rules.md"
# C7's slug list (`xtask/c7/slugs.py`), appended after the shared rules.
SLUGS = "sol-slugs.md"

PROFILE_DEST = REPO / "crates" / "agent" / "prompts" / "profiles"
PROFILE_TABLE = REPO / "crates" / "core" / "data" / "threat-profiles.json"
THREATS = "5ab7fe866b250296074184f0eda7952aef1fcb787f480c3e29fc8334d80b31cd"
# (our name, C5's detection-table label), in C5's order.
PROFILES = [
    ("lending", "Lending/Borrowing"), ("dex", "DEX/AMM"), ("vault", "Yield Aggregator"),
    ("stablecoin", "Stablecoin"), ("derivatives", "Derivatives/Perps"),
    ("liquid-staking", "Liquid Staking"), ("bridge", "Bridge"), ("governance", "Governance"),
]
# Names in C5's detection table no signal ports.
SKIPPED_SIGNALS = {
    ("dex", "x * y = k"): "arithmetic, not a declared name",
    ("stablecoin", "target"): "names call targets and much else besides a price",
}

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

# Per file: (SHA-256 of C5's line after `adapt`, the line that replaces it).
NAMES = {
    "asymmetry": [
        ("d639019e4328f5a19c1fd06dee68eeea5a4eb71a69314fd296985fadeba6dc64",
         "2. A vault exploit pattern: `deposit` had `onlyCompPeriods`, but "
         "`setPositionWidth` and `unpause` mirrored the same liquidity-rebalancing "
         "flow without that guard → sandwich drains TVL on admin parameter change."),
    ],
    "boundary": [
        ("0152c5605bced59b186ac8b894b69c581d34ccbad6bb8da6d04190742280b946",
         "2. **Non-standard token.** Void return (as some major stablecoins do) breaks "
         "`require(token.transferFrom())`. Fee-on-transfer makes received amount ≠ "
         "requested amount. Rebasing makes cached balance stale. Blacklist/pausable "
         "makes standard transfers revert unexpectedly. Some tokens revert on "
         "zero-value approval."),
        ("d16b7fc717ebeb69b9686cbcd03101fe3751507ebed90427b22914b1fd0f1b3e",
         "6. **False-returning ERC20.** Tokens that return `false` instead of reverting "
         "(as some asset-backed tokens do) silently corrupt state when "
         "`require(token.transfer(...))` is omitted. Distinct from the void return "
         "above — both must be checked."),
        ("1b1def165f0ce4b4f3de1387021fd7f6e9d349d4b857f95cf5c960d6449d4f91",
         "3. `bytes20(longerBytes)` cast — silent truncation. Source can be longer "
         "than 20 (a bech32 address, a 32-byte non-EVM address, attacker-chosen "
         "length)."),
    ],
    "economic-security": [
        ("ef8ffc77dcc6707ade4466b1330a7f97142723fcc83a3c4b9a603686908a92d7",
         "- Exploit hardcoded ERC-2612 permit against non-standard tokens whose "
         "permit predates ERC-2612."),
    ],
    "flow-gap": [
        ("5a8e105de4ba5a3fbde5c90528747ba4f8135e737eaee96d2abf61ca43f8020f",
         "- A peripheral call mid-flow (a concentrated-liquidity pool's mint callback, "
         "RFT settle, hook delegation) that invokes the user before the originating "
         "function finalizes — re-entry observes inconsistent mid-flow state."),
    ],
    "periphery": [
        ("1010e38f86efdc8ad3ce70517878cbdbd4f83b0030ff0adc92e3a6efd9f86e7d",
         "- **Read library under wrong storage context.** A library or helper calling "
         "a getter assumes it reads the caller's storage; when called from a contract "
         "using its own slot 0 (a position manager, a facet, a wrapper), it reads the "
         "helper's storage instead — getter returns zero-init values."),
    ],
    "threats": [
        ("ce8d484a4e19a11b86ea0e215092bc89922f6d0bf79546cce0bf94c37ead7829",
         "3. **Reentrancy through external protocol callbacks** — Vault deposits into "
         "external lending markets or yield vaults, which may trigger callbacks during "
         "deposit/withdraw. If vault state is inconsistent during the callback window, "
         "reentrancy can manipulate share prices."),
        ("2851c7fc29216d8262aa4738a07cd76d83c4aacef86e57eb8d69a4cf1fc44348",
         "- Algorithmic death spiral: sell pressure → depeg → collateral value drops → "
         "more liquidations → more sell pressure → repeat (as in the collapse of a large "
         "algorithmic stablecoin)"),
        ("2a5d215799c73e532fb7ab7e10a10d2ee145e2dd2b0e967c26b029a8c85bfa4a",
         "1. **Exchange rate manipulator** — The derivative token's value depends on an "
         "exchange rate (the staking derivative against ETH). If this rate can be "
         "manipulated (through rewards reporting, slashing events, or direct donation), "
         "attackers can buy/sell the derivative at wrong prices against protocols that "
         "use it as collateral."),
        ("bd545e0e69682adc60f6a4ebf4b56f8d9fe1215a79ed966eede9160e1a04a026",
         "- Bribe attacks: pay token holders to delegate or vote for malicious proposals "
         "(via vote-bribe marketplaces)"),
    ],
}


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def rename(stem, text):
    lines = text.split("\n")
    for digest, new in NAMES.get(stem, []):
        hits = [i for i, line in enumerate(lines) if sha(line) == digest]
        if len(hits) != 1:
            raise SystemExit(f"{stem}: line {digest[:12]} matches {len(hits)} lines, not one")
        lines[hits[0]] = new
    return "\n".join(lines)


def lens_dir(checkout):
    """The directory holding all twelve lens files at their pinned hashes."""
    for first in sorted(checkout.rglob(f"{LENSES[0][0]}-agent.md")):
        d = first.parent
        if all((d / f"{stem}-agent.md").is_file()
               and hashlib.sha256((d / f"{stem}-agent.md").read_bytes()).hexdigest() == h
               for stem, _, h in LENSES):
            return d
    raise SystemExit(f"no directory in {checkout} holds C5's lens files at the pin {PIN}")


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
    src = lens_dir(checkout)
    for stem, title, _ in LENSES:
        raw = (src / f"{stem}-agent.md").read_bytes()
        name = f"sol-{stem}"
        out[f"{name}.md"] = rename(stem, adapt(raw.decode())).encode()
        catalog.append({
            "name": name, "title": title, "tags": ["solidity"],
            "languages": ["solidity"], "file": f"{name}.md", "shared": [SHARED, SLUGS],
        })
    out["catalog.json"] = (json.dumps(catalog, indent=2) + "\n").encode()
    return out


def threats_file(checkout):
    for p in sorted(checkout.rglob("*.md")):
        if ".git" not in p.parts and hashlib.sha256(p.read_bytes()).hexdigest() == THREATS:
            return p
    raise SystemExit(f"no threat reference in {checkout} at the pin {PIN}")


def signal_rows(text):
    """C5's detection table: each row's label to the code names in it."""
    rows = {}
    for line in text.split("\n"):
        m = re.match(r"\| \*\*(.+?)\*\* \| (.*) \|$", line)
        if m:
            rows[m.group(1)] = re.findall(r"`([^`]+)`", m.group(2))
    return rows


def profiles(checkout):
    text = rename("threats", threats_file(checkout).read_bytes().decode())
    table = json.loads(PROFILE_TABLE.read_text())["profiles"]
    if [p["name"] for p in table] != [n for n, _ in PROFILES]:
        raise SystemExit(f"{PROFILE_TABLE.name}: not the profiles {[n for n, _ in PROFILES]}")
    rows, lines, out = signal_rows(text), text.split("\n"), {}
    for (name, label), entry in zip(PROFILES, table):
        heads = [i for i, line in enumerate(lines) if line == f"### {entry['title']}"]
        if len(heads) != 1:
            raise SystemExit(f"{name}: heading {entry['title']!r} found {len(heads)} times")
        body = lines[heads[0] + 1:]
        body = body[:next(i for i, line in enumerate(body)
                          if line == "---" or line.startswith("#"))]
        out[f"{name}.md"] = ("\n".join(body).strip("\n") + "\n").encode()
        spans = rows.get(label)
        if spans is None:
            raise SystemExit(f"{name}: no row {label!r} in C5's detection table")
        ported = [s["from"] for s in entry["signals"] if s.get("from")]
        for f in ported:
            if f not in spans or ported.count(f) != 1:
                raise SystemExit(f"{name}: signal from {f!r}: not once in C5's row")
        for span in spans:
            skip = SKIPPED_SIGNALS.get((name, span), "").strip()
            if (span in ported) == bool(skip):
                raise SystemExit(f"{name}: {span!r} must be ported or skipped, one of the two")
    for name, span in SKIPPED_SIGNALS:
        if span not in rows.get(dict(PROFILES)[name], []):
            raise SystemExit(f"{name}: skipped {span!r} is not in C5's row")
    return out


def main():
    args = [a for a in sys.argv[1:] if a != "--check"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    checkout = Path(args[0]).resolve()
    want = {DEST / n: b for n, b in build(checkout).items()}
    want.update({PROFILE_DEST / n: b for n, b in profiles(checkout).items()})
    if "--check" in sys.argv:
        stale = [p for p, b in want.items() if not p.is_file() or p.read_bytes() != b]
        stale += [p for p in DEST.glob("sol-*.md")
                  if p not in want and p.name not in (SHARED, SLUGS)]
        stale += [p for p in PROFILE_DEST.glob("*") if p not in want]
        if stale:
            raise SystemExit("out of date: "
                             + ", ".join(sorted(str(p.relative_to(REPO)) for p in stale)))
        print(f"{len(want)} files match")
        return
    for path, body in want.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
    print(f"wrote {len(want)} files")


if __name__ == "__main__":
    main()
