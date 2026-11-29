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
  unit test, which gives the count on its own test contract.

## Covered by C2 (48)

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
| reentrancy-state-change | reentrancy-eth, reentrancy-no-eth |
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
| uninitialized-local-variable | uninitialized-local |
| unsafe-oz-erc721-mint | unsafe-oz-erc721-mint |
| unused-error | unused-error |
| unused-import | unused-import |
| unused-state-variable | unused-state-variables |

## Partly covered by C2 (10)

The C2 lint reports part of what the C3 detector reports. C2's copy is not
changed (re-pinning stays a diff), so each of these is ported as C3's whole
detector under its own ID, in PR 5. Where both fire on one line the finding
appears under both slugs and revalidation marks one a duplicate.

| C3 detector | C2 lint | What C2 does not report |
|---|---|---|
| eth-send-unchecked-address | arbitrary-send-eth | C2 reports caller-controlled destinations only; C3 any ETH-sending entry point without an address check or owner modifier |
| incorrect-caret-operator | incorrect-exp | Not covered: C2 needs both operands to be literals and the base 2 or 10; C3 reports `^` with any decimal literal or constant operand (0 of C3's 5 test instances) |
| misused-boolean | boolean-cst | C2 handles boolean literals only; C3 also `constant bool` variables |
| weak-randomness | weak-prng | C2 reports direct use in a modulo or hash; C3 any `block.prevrandao` read and use through a local variable |
| costly-loop | costly-loop | C2 counts direct state writes in the loop body; C3 follows calls inward |
| empty-block | empty-block | C2 reports a whole empty body only and exempts virtual, modified and payable functions; C3 reports nested empty blocks too, and in constructors, `receive` and `fallback` |
| large-numeric-literal | too-many-digits | C2 needs five trailing zeros; C3 four |
| state-no-address-check | missing-zero-check | C2 covers public and external functions and constructors, `address` only; C3 also internal and private functions and contract-typed state variables |
| unchecked-return | unused-return | C2 excludes internal calls; C3 includes them |
| unused-public-function | external-function | C2 needs a `memory` reference parameter; C3 reports every public function not used internally, not virtual and not an override |

## Gap: ported in B2 (30, plus the 10 above)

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
| state-variable-init-order | Low | Low | 0 | 1 (its own test project) |

### PR 2: storage, types and compiler versions

| Detector | C3 | Ours | Report | Unit |
|---|---|---|---|---|
| storage-array-memory-edit | High | High | 1 | 1 |
| signed-integer-storage-array | High | Med | 1 | 1 |
| nested-struct-in-mapping | High | Med | 1 | 1 and 0 |
| dynamic-array-length-assignment | High | Med | 5 | 5 |
| experimental-encoder | High | Med | 1 | 1 |
| constant-function-changes-state | High | Med | 1 | 1 |
| constant-function-contains-assembly | Low | Low | 3 | 3 |
| push-zero-opcode | Low | Low | 45 | 1, 1, 0, 1, 1, 0 |
| unspecific-solidity-pragma | Low | Info | 36 | 1 and 0 |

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
| yul-return | High | Med | 1 | 1 |
| multiple-placeholders | Low | Low | 3 | 3 |
| state-change-without-event | Low | Low | 115 | 8 |
| empty-require-revert | Low | Info | 31 | 2 and 0 |
| redundant-statement | Low | Info | 6 | 6 |
| dead-code | Low | Info | 12 | 1 |

### PR 5: C3's whole detector where C2 covers part

The ten detectors in "Partly covered" above, at C3's severity on C2's
scale: incorrect-caret-operator, eth-send-unchecked-address,
misused-boolean and weak-randomness Med; unchecked-return,
state-no-address-check and costly-loop Low; unused-public-function,
empty-block and large-numeric-literal Info.

## Severity

C3 has two levels, C2 has six, and in this tool high on a changed contract
fails the scan job. C3's high level holds both live bugs and checks that
only matter on compilers older than 0.5 or 0.6, or on one other chain. The
rule used above:

- High only for a bug that still compiles on current compilers and that C3
  rates high: unchecked-send (the class of C2's high unchecked-call) and
  storage-array-memory-edit (a write that compiles and silently does
  nothing).
- Med for C3's other highs: checks that only matter on older compilers
  (state variable shadowing has been a compile error since 0.6), a reused
  name, an instruction that is deprecated rather than broken.
- Low stays low; checks that are about style or hygiene go to Info, which
  is off by default, as C2 does with its own.

C3's own severity is kept in each lint's documentation page. Changing a
port's level is a one-line change.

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

- C1 parses C3's old-version test contracts: of six tried (constructors
  named after the contract, `constant` functions, `.length` assignment,
  nested structs in mappings, signed storage arrays, the experimental
  encoder) all parse, and one, the old-style constructor, fails semantic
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
  into `crates/sol/testdata/c3/` with their headers and a C3 entry in
  `THIRD_PARTY_NOTICES.md`, in the first port PR.
