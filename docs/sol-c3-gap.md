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

The eleven detectors in "Partly covered" above, on C2's scale:
eth-send-unchecked-address, misused-boolean, weak-randomness and
reentrancy-state-change Med; unchecked-return, state-no-address-check,
uninitialized-local-variable and costly-loop Low; unused-public-function,
empty-block and large-numeric-literal Info.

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

| Detector | Difference |
|---|---|
| multiple-constructors | C1's syntax tree keeps a pre-0.5 constructor (a function named after its contract) a function; the port counts it as a constructor, as the compiler C3 reads does |
| pre-declared-local-variable-usage | C1 resolves names with today's block scoping, so the port works on the syntax tree and only in files whose first pragma allows a compiler before 0.5, the only ones where such a use compiles |
| pre-declared-local-variable-usage (scope) | The version gate is the port's own: C3 has none, but on 0.5 and later its resolver binds such a name to an outer declaration, so C3 reports nothing there. With a wide pragma such as `>=0.4.0 <0.9.0` the port reports the use, since some allowed compiler accepts it |
| Ports with a version test | The version test reads the first `pragma solidity`. C3 reads the first pragma of any kind, so a file that opens with `pragma experimental` fails its version parse and is skipped; the port checks it |
| state-variable-shadowing | C1 rejects such a file in semantic analysis, so the port resolves bases by name among the contracts of the same file; a base in another file is not seen |
| Late ports on old files | storage-array-memory-edit, incorrect-caret-operator, signed-integer-storage-array, nested-struct-in-mapping, dynamic-array-length-assignment, constant-function-changes-state, constant-function-contains-assembly, state-variable-init-order, unchecked-send, out-of-order-retryable, state-change-without-event and dead-code read types or resolved names, so they run on C1's semantic model. C3's test contracts for them all pass C1's analysis; a pre-0.5 file that does not (an old-style constructor, for one) gets the syntax-level ports only |
| constant-function-changes-state, constant-function-contains-assembly | C1 does not parse the pre-0.5 `constant` function keyword, so a file that marks a function `constant` is not analysed at all; a function marked `view` or `pure` is. C3's test contracts use `view` and `pure` |
| storage-array-memory-edit | Named arguments are matched to parameters by name; C3 pairs the argument types with the parameters by position |
| push-zero-opcode | C3 reports only when the build targets Shanghai or later. The lints are given no build settings (the project's `evm_version` is not passed to them), so the port applies C3's pragma test alone, as C3 writes it. With one comparator it reports `^` or `~` on 0.8 or later, any `>` or `>=`, and exactly `0.8.20`, so `0.8.24` is not reported. With two it reports a second bound `<` or `<=` above 0.8.19, whatever the first, so `>=0.8.0 <0.8.20` is reported. A `\|\|` or a hyphen range is not |
| push-zero-opcode (other pragmas) | The port reads each `pragma solidity` and no other pragma. C3 parses every pragma as a version, so a `pragma experimental` or `pragma abicoder` fails the parse and stops the detector for the whole compilation unit |
| C3's suppression comment | C3 drops an instance on a line that carries its own inline suppression comment. The ports do not read that comment; C2's suppression comments apply to them as to C2's lints |
| unsafe-erc20-operation | C3's test contract imports a token library that does not resolve here, so the port reads the syntax tree. `approve` and `transfer` need no type (C3 reports every member access so named, an `address`'s `transfer` too). For `transferFrom`, whose base's type C3 reads from the compiler, the port guesses the type from the declarations it can see: for a name, the parameter or local declared in scope at the use (innermost block, nearest earlier declaration) or else a state variable of the contract or of its bases in the same file; the enclosing contract for `this` and `super`; for a member or a call, a struct field, the first return of a function or the getter of a public variable of that name in the same file; for an index, the array's element type or the mapping's value type; and the text of any other name (`IERC20(a)`, `IERC20.transferFrom.selector`), an import alias standing for the name it imports. Fields, functions and public variables are matched by name across the file, so one of the same name elsewhere in the file can stand in for the right one; a declaration in another file is not seen; and a pre-0.5 file, where a local is in scope in its whole function, is read with today's block scoping |
| block-timestamp-deadline | C3's test contract for the second router version imports interfaces that do not resolve here, so the port reads the syntax tree. For the four parameter structs C3 checks that the call is a struct constructor; the port goes by the name, so a function or error called `ExactInputParams` and so on would be reported too |
| out-of-order-retryable, state-change-without-event | C3 resolves a modifier invocation only when the compiler's syntax tree names it by a path, which the 0.8 compilers do; with a compiler that names it by a plain identifier C3 follows no modifier in its per-contract graph, so a write or an `emit` in a modifier is not seen. The port follows modifiers whatever the pragma |
| yul-return | C3 reads Yul from the compiler's AST, which compilers before 0.6 do not give (they export an assembly block as a string). The port reports in a file whose first `pragma solidity` allows a 0.6 or later release, or that has none; with a pragma that also allows older releases, such as `>=0.5.0 <0.7.0`, C3 reports only if it built the file with 0.6 or later |
| empty-require-revert | C3's test contract imports a library that does not resolve here, so the port reads the syntax tree: a call whose callee is the bare name `require` with one argument or `revert` with none. C3 reads the argument types the compiler records on the identifier, which it records for a callee; a `require` or `revert` named without being called stops C3, which expects them, and is not reported by the port |
| state-variable-init-order | C3 runs it only on a project built through the IR pipeline. The lints are given no build settings (the project's `via_ir` is not passed to them), so the port runs on every project; the difference it reports matters once the code is built that way |
