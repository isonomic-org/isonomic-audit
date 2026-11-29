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
taken from its committed report on the test project the test reads,
restricted to those contracts; the count must agree with the copied one,
so a report that drifted from the tests, or a miscopied count, stops the
copy. SUPPRESSED adds back the instances the report leaves out because of
C3's inline suppression comment, which its unit tests do not apply. The contracts are copied byte for byte into crates/sol/testdata-c3/,
those of a project other than the main one under the project's name.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

PIN = "a902831fcb31"
REPO = Path(__file__).resolve().parents[2]
DEST = REPO / "crates" / "sol" / "testdata-c3"
PLAYGROUND = "tests/contract-playground/"
REPORT = "reports/playground-json-report.json"
# Test projects other than the main one: name -> (its directory, its
# committed Markdown report). That report names an issue by its title, so
# TITLES gives the title of each detector read from one.
PROJECTS = {"via-ir-enabled": ("tests/via-ir-enabled/", "reports/viair-report.md")}
TITLES = {
    "state-variable-init-order": (
        "State variable's initial value relies on constructor of another contract."
    ),
}

# detector: [(contracts under the test project's src/, count C3's test asserts,
# and the project when it is not the main one)]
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
    "storage-array-memory-edit": [(["StorageParameters.sol"], 1)],
    "incorrect-caret-operator": [(["IncorrectCaretOperator.sol"], 5)],
    "signed-integer-storage-array": [(["CompilerBugStorageSignedIntegerArray.sol"], 1)],
    "nested-struct-in-mapping": [
        (["nested_mappings/NestedMappings.sol"], 1),
        (["nested_mappings/LaterVersion.sol"], 0),
    ],
    "dynamic-array-length-assignment": [(["DynamicArrayLengthAssignment.sol"], 5)],
    "experimental-encoder": [(["ExperimentalEncoder.sol"], 1)],
    "constant-function-changes-state": [(["ConstFuncChangeState.sol"], 1)],
    "constant-function-contains-assembly": [(["ConstantFuncsAssembly.sol"], 3)],
    "push-zero-opcode": [
        (["inheritance/ExtendedInheritance.sol"], 1),
        (["CrazyPragma.sol"], 1),
        (["ArbitraryTransferFrom.sol"], 0),
        (["Counter.sol"], 1),
        (["inheritance/IContractInheritance.sol"], 1),
        (["PragmaRange.sol"], 0),
    ],
    "unspecific-solidity-pragma": [
        (["inheritance/IContractInheritance.sol"], 1),
        (["OnlyLibrary.sol"], 0),
    ],
    "state-variable-init-order": [(["SemanticOrdering.sol"], 1, "via-ir-enabled")],
    "unchecked-send": [(["UncheckedSend.sol"], 1)],
    "unsafe-erc20-operation": [(["DeprecatedOZFunctions.sol"], 5)],
    "block-timestamp-deadline": [
        (["*/*V2Swapper.sol"], 9),
        (["*/*V3Swapper.sol"], 8),
    ],
    "out-of-order-retryable": [(["OutOfOrderRetryable.sol"], 2)],
    "selfdestruct": [(["UsingSelfdestruct.sol"], 1)],
    "centralization-risk": [(["AdminContract.sol"], 3)],
    "yul-return": [(["YulReturn.sol"], 1)],
    "multiple-placeholders": [(["MultiplePlaceholders.sol"], 3)],
    "state-change-without-event": [(["StateVariablesChangesWithoutEvents.sol"], 8)],
    "empty-require-revert": [
        (["DeprecatedOZFunctions.sol"], 2),
        (["UnusedError.sol"], 0),
    ],
    "redundant-statement": [(["RedundantStatements.sol"], 6)],
    "dead-code": [(["DeadCode.sol"], 1)],
    "eth-send-unchecked-address": [
        (["SendEtherNoChecks.sol"], 3),
        (["SendEtherNoChecksLibImport.sol"], 0),
    ],
    "misused-boolean": [(["MisusedBoolean.sol"], 10)],
    "weak-randomness": [(["WeakRandomness.sol"], 9)],
    "reentrancy-state-change": [(["StateChangeAfterExternalCall.sol"], 4)],
    "unchecked-return": [(["UncheckedReturn.sol"], 2)],
    "state-no-address-check": [
        (["ZeroAddressCheck.sol"], 3),
        (["TestERC20.sol"], 0),
    ],
    "uninitialized-local-variable": [
        (["UninitializedLocalVariables.sol"], 12),
        # No unit test reads this one; the count is the report's. Its
        # pre-0.6 pragma means C3 sees no Yul assignment in it.
        (["ConstantFuncsAssembly.sol"], 2),
    ],
    "unused-public-function": [
        (["Counter.sol"], 1),
        (["AbstractContract.sol"], 0),
        (["PublicFunction.sol"], 0),
    ],
    "large-numeric-literal": [(["HugeConstants.sol"], 22)],
    "costly-loop": [(["CostlyOperationsInsideLoops.sol"], 1)],
    "empty-block": [(["EmptyBlocks.sol"], 7)],
}

# C3 detector -> the ID its port goes by, where C3's ID is also a C2 lint's
# ID. A case for one of these names the port's ID as `id`.
RENAMED = {
    "costly-loop": "loop-reaches-storage-write",
    "empty-block": "empty-block-in-function",
}

# (detector, contract as in CASES) -> lines that C3's unit test counts and
# its committed report leaves out, because the line carries C3's inline
# suppression comment for that line: the report applies it, the unit tests
# do not. Each line must carry the comment (`suppresses`) and be missing
# from the report.
SUPPRESSED = {
    ("block-timestamp-deadline", "*/*V2Swapper.sol"): [28],
}

# C3's inline suppression comment on the line it applies to: a word ending
# in `-ignore`, optionally followed by the detectors it is limited to. The
# form for the next line (`-ignore-next-line`) does not apply.
SUPPRESSION = re.compile(r"//.*?\b[\w]+-ignore(?![\w-])\s*(?:\(([^)]*)\))?")


def suppresses(line, detector):
    """Whether a source line carries C3's suppression comment for
    `detector`: bare, or with a list that names it."""
    m = SUPPRESSION.search(line)
    if not m:
        return False
    return m.group(1) is None or detector in [n.strip() for n in m.group(1).split(",")]


def resolve(src, contract):
    """A contract path as CASES writes it: literal, or a glob pattern
    under the project's src/ that must match exactly one file."""
    if not any(ch in contract for ch in "*?["):
        return contract
    found = sorted(p.relative_to(src).as_posix() for p in src.glob(contract))
    if len(found) != 1:
        raise SystemExit(f"{contract} matches {found} under {src}, not one file")
    return found[0]


def markdown_instances(text):
    """detector -> [(contract, line)] from a Markdown report, for the
    detectors in TITLES."""
    titles = {title: detector for detector, title in TITLES.items()}
    found, detector = {}, None
    for line in text.splitlines():
        if line.startswith("## "):
            detector = titles.get(line.split(": ", 1)[-1])
            if detector:
                found.setdefault(detector, [])
            continue
        m = re.match(r"- Found in src/(\S+) \[Line: (\d+)\]", line)
        if m and detector:
            found[detector].append((m.group(1), int(m.group(2))))
    return found


def build(checkout):
    report = json.loads((checkout / REPORT).read_text())
    found = {None: {}}
    for group in ("high_issues", "low_issues"):
        for issue in report[group]["issues"]:
            found[None][issue["detector_name"]] = [
                (i["contract_path"].removeprefix("src/"), i["line_no"]) for i in issue["instances"]
            ]
    for name, (_, md) in PROJECTS.items():
        found[name] = markdown_instances((checkout / md).read_text())
    files, cases = {}, []
    for detector, tests in sorted(CASES.items()):
        for patterns, count, *project in tests:
            project = project[0] if project else None
            src = checkout / (PROJECTS[project][0] if project else PLAYGROUND) / "src"
            prefix = f"{project}/" if project else ""
            contracts = [resolve(src, c) for c in patterns]
            expect = [
                [prefix + path, line]
                for path, line in found[project].get(detector, [])
                if path in contracts
            ]
            for pattern, c in zip(patterns, contracts):
                lines = (src / c).read_text().splitlines()
                for line in SUPPRESSED.get((detector, pattern), []):
                    if [prefix + c, line] in expect or not suppresses(lines[line - 1], detector):
                        raise SystemExit(f"{detector}: {c}:{line} is not a suppressed instance")
                    expect.append([prefix + c, line])
            expect.sort()
            if len(expect) != count:
                raise SystemExit(
                    f"{detector} on {contracts}: C3's report has {len(expect)}, its test {count}"
                )
            contracts = [prefix + c for c in contracts]
            case = {"detector": detector, "contracts": contracts, "expect": expect}
            if detector in RENAMED:
                case["id"] = RENAMED[detector]
            cases.append(case)
            for c in contracts:
                files[Path(c)] = (src / c.removeprefix(prefix)).read_bytes()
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
