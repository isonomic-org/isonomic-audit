#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Copies C2's linter (THIRD_PARTY_NOTICES.md) into crates/sol at its pin.

    python3 xtask/c2/vendor.py <C2 checkout>            rewrite the copy
    python3 xtask/c2/vendor.py <C2 checkout> --check    fail if the tree differs

The copy is mechanical, so moving the pin is a diff:

  1. every reference to C2's config, compiler and common crates is pointed
     at `crate::host` (REFERENCES);
  2. the few places that print or read the environment are pointed at the
     host (PATCHES, each must apply exactly once);
  3. each file gets a header naming its origin and licence;
  4. a file over the repository's size limit is cut at item boundaries into
     `<name>_parts/partN.rs`, pulled back in with `include!`. An inherent
     `impl` block that is too large on its own is cut between methods into
     several `impl` blocks with the same header, and a relative
     `include_str!` path in a part gains one `../`. Nothing else changes;
  5. `src/syntax_lints.rs` is generated: the IDs of the lints C2 registers
     as passes over the syntax tree alone.
"""

import re
import shutil
import subprocess
import sys
from pathlib import Path

PIN = "4be7c860532e"
REPO = Path(__file__).resolve().parents[2]
SOL = REPO / "crates" / "sol"
LIMIT = 20480
BUDGET = 19200  # leaves room for the header and the include lines

REFERENCES = [
    ("foundry_common::", "crate::host::common::"),
    ("foundry_config::", "crate::host::config::"),
    ("foundry_compilers::", "crate::host::compilers::"),
    ("eyre::", "crate::host::eyre::"),
]

NO_COLOUR = """        match self {
            Self::High => Paint::red(message).bold().to_string(),
            Self::Med => Paint::rgb(message, 255, 135, 61).bold().to_string(),
            Self::Low => Paint::yellow(message).bold().to_string(),
            Self::Info => Paint::cyan(message).bold().to_string(),
            Self::Gas => Paint::green(message).bold().to_string(),
            Self::CodeSize => Paint::green(message).bold().to_string(),
        }
"""

WRITER = """            let writer: Box<dyn std::io::Write + Send> = if self.json_emitter_stdout && !ui_testing
            {
                Box::new(std::io::BufWriter::new(std::io::stdout()))
            } else {
                Box::new(std::io::BufWriter::new(std::io::stderr()))
            };
"""

# origin path -> [(old, new)]
# The C3 ports (docs/sol-c3-gap.md) live in crates/sol/src/c3, outside the
# copy, and are wired in here: a child module of `sol` (so they build
# `SolLint` values), added to the lint list and the registry. C2's own
# documentation tests keep checking C2's lints only.
C3_MODULE = (
    "pub mod naming;\n",
    "pub mod naming;\n"
    "\n"
    "// C3's detectors ported onto this framework (Isonomic addition).\n"
    '#[path = "../c3/mod.rs"]\n'
    "pub mod c3;\n",
)
C3_LIST = (
    "static ALL_REGISTERED_LINTS:",
    "/// C2's lints and the C3 ports.\n"
    "fn all_lints() -> impl Iterator<Item = &'static SolLint> {\n"
    "    c2_lints().chain(c3::REGISTERED_LINTS)\n"
    "}\n"
    "\n"
    "static ALL_REGISTERED_LINTS:",
)
C3_REGISTRY = (
    "        codesize::register_lints(&mut registry, &lint_specific);\n",
    "        codesize::register_lints(&mut registry, &lint_specific);\n"
    "        c3::register_lints(&mut registry, &lint_specific);\n",
)

# Lints from another crate (crates/sol-extra, under its own licence) join
# the run through `crates/sol/src/extension.rs`, also a child of `sol`:
# what the extension installs is added to the lint list and the registry.
EXTENSION_MODULE = (
    "pub mod c3;\n",
    "pub mod c3;\n"
    "\n"
    "// The hook through which another crate adds lints (Isonomic addition).\n"
    '#[path = "../extension.rs"]\n'
    "pub mod extension;\n",
)
EXTENSION_LIST = (
    "    c2_lints().chain(c3::REGISTERED_LINTS)\n",
    "    c2_lints().chain(c3::REGISTERED_LINTS).chain(extension::lints())\n",
)
EXTENSION_REGISTRY = (
    "        c3::register_lints(&mut registry, &lint_specific);\n",
    "        c3::register_lints(&mut registry, &lint_specific);\n"
    "        extension::register(&mut registry, &lint_specific);\n",
)

PATCHES = {
    "crates/lint/src/sol/mod.rs": [
        C3_MODULE,
        EXTENSION_MODULE,
        ("fn all_lints() -> impl Iterator", "fn c2_lints() -> impl Iterator"),
        C3_LIST,
        EXTENSION_LIST,
        C3_REGISTRY,
        EXTENSION_REGISTRY,
        ("use super::{Severity, all_lints};", "use super::{Severity, c2_lints as all_lints};"),
        (
            'std::env::var_os("FOUNDRY_LINT_UI_TESTING").is_some()',
            "crate::host::ui_testing()",
        ),
        (
            WRITER,
            "            let writer: Box<dyn std::io::Write + Send> =\n"
            "                Box::new(std::io::BufWriter::new(crate::host::output()));\n",
        ),
    ],
    "crates/common/src/comments/mod.rs": [
        ("use crate::iter::IterDelimited;", "use crate::host::iter::IterDelimited;"),
    ],
    "crates/config/src/lint.rs": [
        ("use clap::ValueEnum;\n", ""),
        ("use yansi::Paint;\n", ""),
        ("PartialEq, Eq, ValueEnum)]", "PartialEq, Eq)]"),
        (
            NO_COLOUR,
            "        // The host prints no colour here; the CLI styles its own output.\n"
            "        message.to_owned()\n",
        ),
    ],
}

# (origin, destination under crates/sol, apply REFERENCES)
TREES = [
    ("crates/lint/src/linter", "src/linter", True),
    ("crates/lint/src/sol", "src/sol", True),
    ("crates/common/src/comments", "src/host/comments", False),
]
FILES = [
    ("crates/common/src/iter.rs", "src/host/iter.rs", False),
    ("crates/config/src/lint.rs", "src/host/lint.rs", False),
]
# Copied byte for byte.
PLAIN_TREES = [("crates/lint/testdata", "testdata"), ("crates/lint/docs", "docs")]
PLAIN_FILES = [
    ("crates/lint/README.md", "crates/sol/C2-README.md"),
    ("LICENSE-MIT", "licenses/C2-MIT.txt"),
    ("LICENSE-APACHE", "licenses/C2-Apache-2.0.txt"),
]


def header(origin, part=None):
    what = f"Part {part} of {origin}" if part else origin
    return (
        f"// Copied from C2 (THIRD_PARTY_NOTICES.md) at {PIN}: {what}\n"
        "// Copyright the C2 contributors.\n"
        "// SPDX-License-Identifier: MIT OR Apache-2.0\n"
    )


RAW = re.compile(r'b?r(#*)"')
CHAR = re.compile(r"'(\\.[^']*|[^\\'])'")


def line_depths(text):
    """(brace depth, paren depth) at the start of every line, skipping
    comments, strings and character literals."""
    starts = [0]
    for line in text.split("\n")[:-1]:
        starts.append(starts[-1] + len(line) + 1)
    at = {s: i for i, s in enumerate(starts)}
    out = [None] * len(starts)
    brace = paren = i = 0
    n = len(text)

    while i < n:
        if i in at:
            out[at[i]] = (brace, paren)
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if text.startswith("/*", i):
            depth, i = 1, i + 2
            while depth and i < n:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            continue
        raw = RAW.match(text, i)
        if raw and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            end = text.find('"' + raw.group(1), raw.end())
            i = end + 1 + len(raw.group(1))
            continue
        if c == '"':
            i += 1
            while text[i] != '"':
                i += 2 if text[i] == "\\" else 1
            i += 1
            continue
        if c == "'":
            ch = CHAR.match(text, i)
            i = ch.end() if ch else i + 1
            continue
        if c == "{":
            brace += 1
        elif c == "}":
            brace -= 1
        elif c in "([":
            paren += 1
        elif c in ")]":
            paren -= 1
        i += 1
    if brace or paren:
        raise SystemExit("unbalanced source; the scanner misread a token")
    return out


def size(lines):
    return sum(len(line.encode()) + 1 for line in lines)


def chunks(lines, depths, lo, hi, level):
    """Cuts lines[lo:hi] before every item that follows a blank line at the
    given brace depth."""
    cuts = [lo]
    for i in range(lo + 1, hi):
        if depths[i] == (level, 0) and lines[i - 1] == "" and lines[i] != "":
            cuts.append(i)
    cuts.append(hi)
    return list(zip(cuts, cuts[1:]))


def pack(pieces, budget):
    """Greedy grouping of line lists into groups no larger than budget."""
    groups, current = [], []
    for piece in pieces:
        if current and size(current) + size(piece) > budget:
            groups.append(current)
            current = []
        current = current + piece
    if current:
        groups.append(current)
    return groups


def split_impl(lines, depths, lo, hi, origin):
    """One oversized inherent `impl` block as several blocks with its header."""
    open_at = next(i for i in range(lo, hi) if lines[i].endswith("{") and depths[i][0] == 0)
    head = lines[lo : open_at + 1]
    first = next(i for i in range(lo, open_at + 1) if not lines[i].startswith(("#", "//")))
    if not lines[first].startswith("impl") or " for " in " ".join(lines[first : open_at + 1]):
        raise SystemExit(f"{origin}: line {lo + 1} is too large and is not an inherent impl")
    close_at = hi - 1
    while lines[close_at] == "":
        close_at -= 1
    if lines[close_at] != "}":
        raise SystemExit(f"{origin}: line {lo + 1}: the impl does not end with a brace")
    tail = lines[close_at + 1 : hi]
    methods = [lines[a:b] for a, b in chunks(lines, depths, open_at + 1, close_at, 1)]
    room = BUDGET - size(head) - 2
    for method in methods:
        if size(method) > room:
            raise SystemExit(f"{origin}: a method in the impl at line {lo + 1} is too large")
    out = []
    for group in pack(methods, room):
        while group and group[-1] == "":
            group = group[:-1]
        out.append(head + group + ["}", ""])
    out[-1] = out[-1][:-1] + tail
    return out


def split(text, origin, dest):
    """{destination: text} for one source file."""
    head = header(origin)
    if len((head + text).encode()) <= LIMIT:
        return {dest: head + text}
    if not text.endswith("\n"):
        raise SystemExit(f"{origin}: no final newline")
    lines = text.split("\n")[:-1]
    depths = line_depths(text)
    pieces = []
    for lo, hi in chunks(lines, depths, 0, len(lines), 0):
        if size(lines[lo:hi]) > BUDGET:
            pieces.extend(split_impl(lines, depths, lo, hi, origin))
        else:
            pieces.append(lines[lo:hi])
    groups = pack(pieces, BUDGET)
    parts_dir = dest.with_name(dest.stem + "_parts")
    out = {}
    main = groups[0]
    while main and main[-1] == "":
        main = main[:-1]
    main = main + [""]
    for n, group in enumerate(groups[1:], 1):
        main.append(f'include!("{parts_dir.name}/part{n}.rs");')
        body = "\n".join(group).rstrip("\n") + "\n"
        # A part sits one directory below the file it was cut from.
        body = body.replace('include_str!("../', 'include_str!("../../')
        out[parts_dir / f"part{n}.rs"] = header(origin, n) + body
    out[dest] = head + "\n".join(main) + "\n"
    for path, body in out.items():
        if len(body.encode()) > LIMIT:
            raise SystemExit(f"{path}: still over the limit after splitting")
    return out


def transform(checkout, origin, dest, references):
    text = (checkout / origin).read_text()
    if references:
        for old, new in REFERENCES:
            text = text.replace(old, new)
    for old, new in PATCHES.get(origin, []):
        if text.count(old) != 1:
            raise SystemExit(f"{origin}: patch does not apply exactly once: {old[:60]!r}")
        text = text.replace(old, new)
    return split(text, origin, dest)


def build(checkout):
    """{path relative to the repository: bytes}"""
    out = {}
    sources = list(FILES)
    for origin, dest, references in TREES:
        for path in sorted((checkout / origin).rglob("*.rs")):
            rel = path.relative_to(checkout / origin)
            sources.append((f"{origin}/{rel.as_posix()}", f"{dest}/{rel.as_posix()}", references))
    for origin, dest, references in sources:
        for path, body in transform(checkout, origin, Path("crates/sol") / dest, references).items():
            out[path] = body.encode()
    for origin, dest in PLAIN_TREES:
        for path in sorted((checkout / origin).rglob("*")):
            if path.is_file():
                rel = path.relative_to(checkout / origin)
                out[Path("crates/sol") / dest / rel] = path.read_bytes()
    for origin, dest in PLAIN_FILES:
        out[Path(dest)] = (checkout / origin).read_bytes()
    out[SYNTAX_LINTS] = syntax_lints(checkout).encode()
    return out


REGISTRATION = re.compile(r"\(\s*\w+\s*,\s*(early|late|project)\s*,\s*\(([^)]*)\)")
DECLARATION = re.compile(r"declare_forge_lint!\(\s*(\w+)\s*,[^,]+,\s*\"([^\"]+)\"")
SYNTAX_LINTS = Path("crates/sol/src/syntax_lints.rs")


def syntax_lints(checkout):
    """The IDs of the lints C2 registers as passes over the syntax tree
    alone; they still run on a file whose imports cannot be resolved."""
    ids, early = {}, []
    for path in sorted((checkout / "crates/lint/src/sol").rglob("*.rs")):
        text = path.read_text()
        ids.update(DECLARATION.findall(text))
        if "register_lints!(" in text and "macro_rules!" not in text:
            for kind, names in REGISTRATION.findall(text.split("register_lints!(", 1)[1]):
                if kind == "early":
                    early.extend(n.strip() for n in names.split(",") if n.strip())
    # A registration this does not read would silently shorten the list.
    if not early or len(set(early)) != len(early) or any(n not in ids for n in early):
        raise SystemExit("C2's lint registrations are not in the form this script reads")
    lines = "".join(f'    "{ids[name]}",\n' for name in sorted(early, key=lambda n: ids[n]))
    return (
        "// Copyright 2026 Anud Inc.\n"
        "// SPDX-License-Identifier: GPL-3.0-or-later\n\n"
        "//! Generated by `xtask/c2/vendor.py` from C2's lint registrations; do not\n"
        "//! edit. The lints C2 runs on the syntax tree alone.\n\n"
        f"pub const SYNTAX_LINTS: &[&str] = &[\n{lines}];\n"
    )


def owned():
    """Every file the copy owns in the tree now."""
    found = set()
    for _, dest, _ in TREES:
        found.update(p for p in (SOL / dest).rglob("*") if p.is_file())
    for _, dest in PLAIN_TREES:
        found.update(p for p in (SOL / dest).rglob("*") if p.is_file())
    for _, dest, _ in FILES:
        found.add(SOL / dest)
        found.update(p for p in (SOL / dest).with_name(Path(dest).stem + "_parts").glob("*"))
    for _, dest in PLAIN_FILES:
        found.add(REPO / dest)
    found.add(REPO / SYNTAX_LINTS)
    return {p.relative_to(REPO) for p in found if p.is_file()}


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
    have = owned()
    if "--check" in sys.argv:
        problems = [f"not in C2: {p}" for p in sorted(have - set(want))]
        for path, body in sorted(want.items()):
            file = REPO / path
            if not file.is_file():
                problems.append(f"missing: {path}")
            elif file.read_bytes() != body:
                problems.append(f"differs: {path}")
        if problems:
            raise SystemExit("\n".join(problems))
        print(f"{len(want)} files match C2 at {PIN}")
        return
    for path in have - set(want):
        (REPO / path).unlink()
    for path, body in want.items():
        file = REPO / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_bytes(body)
    for _, dest, _ in TREES:
        for directory in sorted((SOL / dest).rglob("*"), reverse=True):
            if directory.is_dir() and not any(directory.iterdir()):
                shutil.rmtree(directory)
    print(f"wrote {len(want)} files from C2 at {PIN}")


if __name__ == "__main__":
    main()
