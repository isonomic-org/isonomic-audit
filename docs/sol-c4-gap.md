# C4 gap list

Spec section 5.10 and track B3 (issue #34). C4 is pinned at
`97c1d10d8107e76a9426dd484c03c1afd846c186`; C2 is the copy in `crates/sol`
at the pin in `docs/reference.md`, and the C3 ports are those of
`docs/sol-c3-gap.md`. This list says which of C4's detectors C2 or a C3
port already covers and which ones B3 ports, in `crates/sol-extra`.

## Licence

C4 is under the GNU Affero General Public License, version 3, so
`crates/sol-extra` is too (`AGPL-3.0-only`); the rest of the workspace is
GPL-3.0-or-later, and version 3 of each licence allows the two to be
combined in one program (spec section 10). The ports are C4's detector
logic rewritten in Rust on C1's semantic model, with C4's test contracts
copied unchanged; each source file names the C4 file it ports. Nothing in
the workspace depends on the crate but the binary, which installs it
(`isonomic_audit_sol_extra::install`, through
`crates/sol/src/extension.rs`), so leaving it out is one dependency line
and one call. The licence question is with the attorney review the
licensing record requires (spec section 10).

## Method

- C4's detectors are the 104 classes its detector registry imports at the
  pin, each with its `ARGUMENT` (the detector ID) and `IMPACT`.
- C2's lints are the 94 in `crates/sol/docs/`; the C3 ports are the 42 of
  `docs/sol-c3-gap.md`.
- A detector counts as covered when a C2 lint or a C3 port reports the
  same pattern, judged from both sides' descriptions; 43 of C4's IDs are
  C2 lint IDs. Where the scopes differ, the later PRs read both sides'
  code before closing the list.
- Expected instances for each port come from C4's own detector tests: each
  `Test(...)` entry of its detector test file names a contract and a
  compiler version, and C4's committed snapshot for it holds the results.
  An instance is the file and first line of the first source element a
  result names, which is where C4 puts the result. `xtask/c4/vendor.py`
  copies the contracts, with the files they import, into
  `crates/sol-extra/testdata-c4/` and writes the instances to its
  `cases.json`; `tests/c4_parity.rs` checks every port against them.
  C4 itself is not run (it needs the compiler); its committed snapshots
  are the reference.

## Covered by C2 under the same ID (43)

arbitrary-send-erc20, arbitrary-send-erc20-permit, arbitrary-send-eth,
assert-state-change, boolean-cst, boolean-equal, cache-array-length,
calls-loop, controlled-delegatecall, costly-loop, cyclomatic-complexity,
delegatecall-loop, divide-before-multiply, encode-packed-collision,
external-function, function-init-state, incorrect-exp, incorrect-modifier,
incorrect-shift, incorrect-using-for, locked-ether, low-level-calls,
mapping-deletion, missing-inheritance, missing-zero-check, msg-value-loop,
protected-vars, reentrancy-balance, reentrancy-eth, reentrancy-events,
reentrancy-no-eth, return-bomb, rtlo, tautological-compare,
too-many-digits, tx-origin, uninitialized-local, uninitialized-state,
unused-import, unused-return, var-read-using-this, weak-prng,
write-after-write.

## Covered by C2 under another ID (16)

| C4 detector | C2 lint |
|---|---|
| assembly | inline-assembly |
| constable-states | could-be-constant |
| immutable-states | could-be-immutable |
| erc20-interface | incorrect-erc20-interface |
| erc721-interface | incorrect-erc721-interface |
| events-access | missing-events-access-control |
| events-maths | missing-events-arithmetic |
| incorrect-equality | incorrect-strict-equality |
| incorrect-unary | dangerous-unary-operator |
| naming-convention | mixed-case-function, mixed-case-variable, pascal-case-struct, screaming-snake-case-const, screaming-snake-case-immutable |
| pragma | pragma-inconsistent |
| tautology | type-based-tautology |
| timestamp | block-timestamp |
| unchecked-lowlevel | unchecked-call |
| unchecked-transfer | erc20-unchecked-transfer |
| unused-state | unused-state-variables |

## Covered by a C3 port (18)

| C4 detector | C3 port |
|---|---|
| constant-function-asm | constant-function-contains-assembly |
| constant-function-state | constant-function-changes-state |
| controlled-array-length | dynamic-array-length-assignment |
| dead-code | dead-code |
| multiple-constructors | multiple-constructors |
| name-reused | reused-contract-name |
| out-of-order-retryable | out-of-order-retryable |
| redundant-statements | redundant-statement |
| return-leave | yul-return |
| shadowing-builtin | builtin-symbol-shadowing |
| shadowing-local | local-variable-shadowing |
| shadowing-state | state-variable-shadowing |
| storage-array | signed-integer-storage-array |
| suicidal | selfdestruct |
| unchecked-send | unchecked-send |
| uninitialized-fptr-cst | function-pointer-in-constructor |
| variable-scope | pre-declared-local-variable-usage |
| void-cst | void-constructor |

## Gap (27)

22 matter for security and are ported in four PRs by theme. The other
five are informational and not ported as detectors: deprecated-standards
(constructs current compilers reject), the check of the compiler version a
pragma allows, unimplemented-functions and unindexed-event-address, and
erc20-indexed, which is taken up with the ERC conformance checks later in
B3.

Each port keeps C4's detector ID as its lint ID (candidate slug `sol-` plus
the ID) and C4's impact as its severity: high, medium and low as on C2's
scale. All six below still compile on current compilers, so a high one is
a live bug and the scan-job gate applies.

### PR 1: upgrades, entry points and contract structure (this crate's first)

| Detector | C4 | Ours | C4 tests | Instances |
|---|---|---|---|---|
| unprotected-upgrade | High | High | 25 | 15 |
| backdoor | High | High | 4 | 4 |
| domain-separator-collision | Medium | Med | 15 | 15 |
| msg-value-in-nonpayable | High | High | 1 | 2 |
| incorrect-return | High | High | 1 | 2 |
| shadowing-abstract | Medium | Med | 4 | 3 |

All 50 of C4's tests for these six match. `tests/c4_cases.rs` adds a
vulnerable and a remediated case for each, and the edges of C4's rules its
tests do not reach (inherited functions, virtual dispatch, protection in
the constructor, `onlyProxy`, the name rule for upgradeability, modifiers
that read `msg.value`, a call at the end of a branch).

### PR 2: compiler bugs

abiencoderv2-array, array-by-reference, enum-conversion,
public-mappings-nested, reused-constructor, uninitialized-storage.

### PR 3: re-entrancy

token-reentrancy, reentrancy-benign, reentrancy-unlimited-gas.

### PR 4: price feeds, randomness and chain deprecations

Seven detectors, each for one outside service: a feed registry that exists
only on the main chain; the deprecated predeploys and functions of an L2
stack; one oracle's deprecated functions, its unchecked confidence
interval and its unchecked publish time; another oracle's unchecked price;
a randomness service's unprotected request. Their IDs, and the interface
names they match, are the services' names, which this repository writes
only in `THIRD_PARTY_NOTICES.md`; how the ports are named is settled in
that PR.

## How the ports read C4's model

C4 runs its detectors on an intermediate representation of its own. The
ports take the notions they need from C1's semantic model
(`crates/sol-extra/src/model.rs`): derived contracts, a contract's
functions with shadowing, its entry points, a function's internal,
library, low-level and builtin calls, and the recursive versions C4
computes by exploring internal calls, library calls and modifiers from
every function reached. Where that differs from C4:

- A function C4 reports once for each derived contract that has it is
  reported once (backdoor, msg-value-in-nonpayable).
- C4 resolves an internal call in a copy of the function for each
  contract; the ports resolve it in the derived contract being analysed,
  which is the same target.
- A call to a base constructor, which C4 records as an internal call, is
  not followed.
- A constructor counts as public. C4 gives one declared `internal`
  (allowed before 0.7) internal visibility, so for such a constructor
  msg-value-in-nonpayable and the entry points can differ.
- unprotected-upgrade does not see `suicide(...)`, the name `selfdestruct`
  had before 0.5, since C1 has no builtin for it; `selfdestruct` is seen.
- incorrect-return needs to know which calls C4's control flow graph
  gives a successor. The port reads it from the statement structure: none
  for a `return` or the last statement of the body outside any branch or
  loop, one for everything else (the end of a branch or loop is a node
  of its own in C4's graph).
- shadowing-abstract: compilers from 0.6 on reject a state variable that
  redeclares a visible one, and C1 rejects it whatever the version. Where
  the base's variable is private, the port reads the semantic model;
  where it is not, C1 rejects the file and the port reads the syntax tree,
  resolving bases by name among the contracts of the same file. A base
  whose own bases are not all in the file is left out there, since the
  port cannot tell whether they implement anything. C4's two tests at
  0.4 and 0.5 are of that kind and match.
- domain-separator-collision reads selectors and signatures from C1's
  list of a contract's external functions, getters included. C4 reports
  the first hit in the run and nothing more; the port reports the first
  hit in the project's own sources, so that one in a library does not
  hide one in the project.
