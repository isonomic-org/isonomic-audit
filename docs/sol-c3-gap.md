# C3 gap list

Spec section 5.10 and track B2 (issue #33). C3 is pinned at
`a902831fcb31a83e97c62e0b7c3a2794f2f2f9a2`; C2 is the copy in `crates/sol`
at the pin in `docs/reference.md`. This list says which of C3's detectors
C2 already covers and which ones B2 ports onto C2's framework.

## Method

- C3's detectors are the variants of its detector registry at the pin
  (`detect/detector.rs` in its core crate), 88 in all: 39 high and 49 low.
- C2's lints are the 94 in `crates/sol/docs/`.
- A detector counts as covered when a C2 lint reports the same pattern,
  checked by reading both sides' descriptions and, where they differ in
  scope, their code. A name match alone was not enough.
- Expected instances for each port come from C3's own committed output on
  its test project at the pin (`reports/playground-json-report.json`),
  which gives file and line for every instance, and from each detector's
  unit test, which gives the count on its own test contract. A unit test
  that reads another of C3's test projects is checked against C3's
  committed report on that project (state-variable-init-order: its
  via-IR project and `reports/viair-report.md`).
- C3's report honours its own inline suppression comment; its unit tests
  do not. A line the report leaves out for that reason is added back to
  the expected instances (`SUPPRESSED` in `xtask/c3/vendor.py`):
  block-timestamp-deadline on its test contract for the second router
  version, line 28, which makes the report's 8 the unit test's 9.
- Where the report counts more than the unit test, the report covers the
  whole test project and the unit test one contract; restricted to the
  unit test's contracts, the report gives the test's count
  (state-change-without-event 8 of 115, empty-require-revert 2 and 0 of
  31, dead-code 1 of 12).

## Covered by C2 (46)

| C3 detector | C2 lint |
|---|---|
| abi-encode-packed-hash-collision | encode-packed-collision |
| arbitrary-transfer-from | arbitrary-send-erc20 |
| contract-locks-ether | locked-ether |
| dangerous-unary-operator | dangerous-unary-operator |
| delegate-call-unchecked-address | controlled-delegatecall |
| delete-nested-mapping | mapping-deletion |
| enumerable-loop-removal | enumerable-loop-removal |
| function-selector-collision | function-selector-collision |
| incorrect-erc20-interface | incorrect-erc20-interface |
| incorrect-erc721-interface | incorrect-erc721-interface |
| incorrect-shift-order | incorrect-shift |
| msg-value-in-loop | msg-value-loop |
| rtlo | rtlo |
| strict-equality-contract-balance | incorrect-strict-equality |
| tautological-compare | tautological-compare |
| tautology-or-contradiction | type-based-tautology |
| tx-origin-used-for-auth | tx-origin |
| unchecked-low-level-call | unchecked-call |
| unprotected-initializer | unprotected-initializer |
| unsafe-casting | unsafe-typecast |
| assert-state-change | assert-state-change |
| boolean-equality | boolean-equal |
| delegatecall-in-loop | delegatecall-loop |
| deprecated-oz-function | deprecated-oz-function |
| division-before-multiplication | divide-before-multiply |
| ecrecover | ecrecover |
| function-initializing-state | function-init-state |
| inconsistent-type-names | inconsistent-type-names |
| incorrect-use-of-modifier | incorrect-modifier |
| internal-function-used-once | internal-function-used-once |
| literal-instead-of-constant | literal-instead-of-constant |
| missing-inheritance | missing-inheritance |
| modifier-used-only-once | modifier-used-only-once |
| non-reentrant-not-first | non-reentrant-not-first |
| require-revert-in-loop | require-revert-in-loop |
| return-bomb | return-bomb |
| solmate-safe-transfer-lib | solmate-safe-transfer-lib |
| state-variable-could-be-constant | could-be-constant |
| state-variable-could-be-immutable | could-be-immutable |
| state-variable-read-external | var-read-using-this |
| storage-array-length-not-cached | cache-array-length |
| todo | todo-comment |
| unsafe-oz-erc721-mint | unsafe-oz-erc721-mint |
| unused-error | unused-error |
| unused-import | unused-import |
| unused-state-variable | unused-state-variables |

## Partly covered by C2 (11)

The C2 lint reports part of what the C3 detector reports. C2's copy is not
changed (re-pinning stays a diff), so each of these is ported as C3's whole
detector under its own ID, in PR 5. Where both fire on one line the finding
appears under both slugs and revalidation marks one a duplicate.

Two of them, costly-loop and empty-block, have the same ID as their C2
lint, and lint IDs must be unique (`c3::tests`), so they are ported under
IDs of their own that name what C3 checks: costly-loop as
`loop-reaches-storage-write` (a loop that writes state itself or in a
function its calls reach) and empty-block as `empty-block-in-function`
(any empty block in a function, nested ones included). The other nine
keep C3's ID. `xtask/c3/vendor.py` (`RENAMED`) keeps C3's ID for each case
and names the port's.

| C3 detector | C2 lint | What C2 does not report |
|---|---|---|
| eth-send-unchecked-address | arbitrary-send-eth | C2 reports caller-controlled destinations only; C3 any ETH-sending entry point without an address check or owner modifier |
| misused-boolean | boolean-cst | C2 handles boolean literals only; C3 also `constant bool` variables |
| weak-randomness | weak-prng | C2 reports direct use in a modulo or hash; C3 any `block.prevrandao` read and use through a local variable |
| reentrancy-state-change | reentrancy-eth, reentrancy-no-eth | C2 reports a variable read before the external call and written after it; C3 any state write after an external call in a public or external function |
| uninitialized-local-variable | uninitialized-local | C2 reports a local read before it is assigned; C3 also one declared without a value and never assigned, read or not |
| costly-loop | costly-loop | C2 counts direct state writes in the loop body; C3 follows calls inward |
| empty-block | empty-block | C2 reports a whole empty body only and exempts virtual, modified and payable functions; C3 reports nested empty blocks too, and in constructors, `receive` and `fallback` |
| large-numeric-literal | too-many-digits | C2 needs five trailing zeros; C3 four |
| state-no-address-check | missing-zero-check | C2 covers public and external functions and constructors, `address` only; C3 also internal and private functions and contract-typed state variables |
| unchecked-return | unused-return | C2 excludes internal calls; C3 includes them |
| unused-public-function | external-function | C2 needs a `memory` reference parameter; C3 reports every public function not used internally, not virtual and not an override |

## Gap: ported in B2 (31, plus the 11 above)

Each port keeps C3's detector ID as its lint ID (candidate slug `sol-` plus
the ID). "C3" is the severity C3 gives it; "Ours" is the one it gets on
C2's scale, which sets the noise tier and, for high, the CI gate (see
below). "Report" is the number of instances in C3's committed output on its
test project; "Unit" is the count its own unit test expects.

### PR 1: shadowing, declarations and constructors

| Detector | C3 | Ours | Report | Unit |
|---|---|---|---|---|
| state-variable-shadowing | High | Med | 1 | 1 |
| local-variable-shadowing | Low | Low | 10 | 3 |
| builtin-symbol-shadowing | Low | Low | 4 | 4 |
| pre-declared-local-variable-usage | High | Med | 1 | 1 |
| reused-contract-name | High | Med | 26 | 2 |
| multiple-constructors | High | Med | 1 | 1 and 0 |
| void-constructor | Low | Low | 1 | 1 |
| function-pointer-in-constructor | Low | Low | 1 | 1 |

### PR 2: storage, types and compiler versions

| Detector | C3 | Ours | Report | Unit |
|---|---|---|---|---|
| storage-array-memory-edit | High | High | 1 | 1 |
| incorrect-caret-operator | High | High | 5 | 5 |
| signed-integer-storage-array | High | Med | 1 | 1 |
| nested-struct-in-mapping | High | Med | 1 | 1 and 0 |
| dynamic-array-length-assignment | High | Med | 5 | 5 |
| experimental-encoder | High | Med | 1 | 1 |
| constant-function-changes-state | High | Med | 1 | 1 |
| constant-function-contains-assembly | Low | Low | 3 | 3 |
| push-zero-opcode | Low | Low | 45 | 1, 1, 0, 1, 1, 0 |
| unspecific-solidity-pragma | Low | Info | 36 | 1 and 0 |
| state-variable-init-order | Low | Low | 0 | 1 (its own test project) |

### PR 3: calls, tokens and chain behaviour

| Detector | C3 | Ours | Report | Unit |
|---|---|---|---|---|
| unchecked-send | High | High | 1 | 1 |
| unsafe-erc20-operation | Low | Low | 20 | 5 |
| block-timestamp-deadline | Low | Low | 17 | 9 and 8 |
| out-of-order-retryable | High | Med | 2 | 2 |
| selfdestruct | High | Med | 1 | 1 |
| centralization-risk | Low | Info | 23 | 3 |

### PR 4: control flow and hygiene

| Detector | C3 | Ours | Report | Unit |
|---|---|---|---|---|
| yul-return | High | High | 1 | 1 |
| multiple-placeholders | Low | Low | 3 | 3 |
| state-change-without-event | Low | Low | 115 | 8 |
| empty-require-revert | Low | Info | 31 | 2 and 0 |
| redundant-statement | Low | Info | 6 | 6 |
| dead-code | Low | Info | 12 | 1 |

### PR 5: C3's whole detector where C2 covers part

| Detector | C3 | Ours | Report | Unit |
|---|---|---|---|---|
| eth-send-unchecked-address | High | Med | 27 | 3 and 0 |
| misused-boolean | High | Med | 10 | 10 |
| weak-randomness | High | Med | 9 | 9 |
| reentrancy-state-change | High | Med | 7 | 4 |
| unchecked-return | Low | Low | 35 | 2 |
| state-no-address-check | Low | Low | 12 | 3 and 0 |
| uninitialized-local-variable | Low | Low | 15 | 12 |
| unused-public-function | Low | Info | 72 | 1, 0 and 0 |
| large-numeric-literal | Low | Info | 27 | 22 |
| costly-loop (as loop-reaches-storage-write) | Low | Low | 19 | 1 |
| empty-block (as empty-block-in-function) | Low | Info | 56 | 7 |

Restricted to the unit tests' contracts the report gives the tests' counts
for all eleven. C3's test of empty-block imports a library contract that
does not resolve here; the port reads the syntax tree, so it runs on it. C3's test of eth-send-unchecked-address that expects
none imports two library contracts that do not resolve here, so only the
syntax-level ports run on it; the modifier names it tests are checked by a
review case (`tests/c3_review_partial.rs`).

B2 is complete: all 42 detectors are ported.

## Severity

C3 has two levels, C2 has six, and in this tool high on a changed contract
fails the scan job. C3's high level holds both live bugs and checks that
only matter on compilers older than 0.5 or 0.6, or on one other chain. The
rule used above:

- High for a bug that still compiles on current compilers, that the
  check finds from the code alone, and that C3 rates high:
  storage-array-memory-edit (a write that compiles and does nothing),
  incorrect-caret-operator (`^` meant as a power; C2's narrower
  incorrect-exp is high too), unchecked-send (the class of C2's high
  unchecked-call) and yul-return (`return` in assembly ends the whole call,
  not the function).
- Med for C3's other highs, for one of three reasons: the check only
  matters on older compilers (state variable shadowing has been a compile
  error since 0.6, and the other compiler-version checks); the name or
  instruction is risky rather than broken (reused-contract-name,
  selfdestruct, out-of-order-retryable); or the check is broad and fires on
  much correct code, so a person reads each hit (eth-send-unchecked-address,
  misused-boolean, weak-randomness, reentrancy-state-change).
- Low stays low; checks that are about style or hygiene go to Info, which
  is off by default, as C2 does with its own.

C3's own severity is kept in this list (the tables above), which each
port's help text points to. Changing a port's level is a one-line change.

## Close calls

These C3 detectors are listed as gaps although a C2 lint looks related:

| C3 detector | Related C2 lint | Why it is still a gap |
|---|---|---|
| unchecked-send | unchecked-call | C2 checks `call`, `delegatecall` and `staticcall` only, not `send` |
| unsafe-erc20-operation | erc20-unchecked-transfer | C2 reports an unchecked `bool` result; C3 reports every direct `transfer`, `transferFrom` and `approve` |
| block-timestamp-deadline | block-timestamp | C2 reports comparisons with `block.timestamp`; C3 reports it passed as a swap deadline |
| state-change-without-event | missing-events-access-control, missing-events-arithmetic | C2 covers two kinds of state change; C3 covers every one |
| unspecific-solidity-pragma | pragma-inconsistent | C2 compares pragmas across files; C3 reports a floating one |
| void-constructor | redundant-base-constructor-call | C2 reports `()` on a base that takes no arguments; C3 reports a call to a base constructor that does not exist |

## Risks for the ports

- C1 parses C3's old-version test contracts. Checked by hand on 29 Nov
  with `isonomic-audit scan --matchers sol` over copies of six of them (constructors
  named after the contract, `constant` functions, `.length` assignment,
  nested structs in mappings, signed storage arrays, the experimental
  encoder): all parse, and one, the old-style constructor, fails semantic
  analysis, so it gets syntax-level lints only.
- Several gap detectors are about Solidity older than 0.5 or 0.6 (old-style
  constructors, `constant` functions, assignment to `.length`, nested
  structs in mappings, signed storage arrays). If C1 does not parse that
  syntax, the detector cannot fire on C3's test contract; it is then
  listed in `docs/sol-not-ported.md` (created with the first such case)
  with the reason, as the spec says,
  rather than approximated.
- C3 resolves types through the compiler's AST and C2 through C1's
  semantic model. Where they differ the instance lines may differ; each
  difference is listed in the port's PR and in `docs/parity.md`.
- C3's test project is GPL-3.0; the contracts each port needs are copied
  byte for byte into `crates/sol/testdata-c3/` by `xtask/c3/vendor.py`,
  with a C3 entry in `THIRD_PARTY_NOTICES.md`.

## How the ports run

- The ports live in `crates/sol/src/c3/`, outside C2's copy. Five patches
  in `xtask/c2/vendor.py` wire them in: a child module of C2's `sol`
  module, added to the lint list and the registry, with C2's own
  documentation tests kept on C2's lints. Re-pinning C2 stays a diff.
- A port that reads only the syntax tree is listed in
  `c3::SYNTAX_LINTS`, so it also runs on a file whose imports do not
  resolve or that fails semantic analysis.
- `tests/c3_parity.rs` lints each of C3's unit-test cases as a scan does
  (every lint on, the syntax-level fallback when the run fails) and
  compares the detector's instances, file and line, with C3's. The test
  that checks C2's own test contracts against C2's expected output leaves
  the ports out.

## Differences from C3

Where a port does or reads something other than C3 does, on purpose, the
difference is recorded in `docs/sol-c3-differences.md`, one row per
detector or group of detectors.
