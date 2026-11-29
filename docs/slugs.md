# Solidity slug catalogue

C7's vulnerability classes are Solidity `vulnSlug` values: `sol-` and the
class's file name at the pin (`c3f75317fca76bbd40471a89ec8024d7c2298286`).
C7 holds 38 class files at that commit; the architecture's count of 39 is
one more than the checkout has. `xtask/c7/slugs.py` writes:

- `crates/agent/prompts/slug-notes/c7.json`: one note per slug, in R1's
  slug-notes format, read with R1's notes (a batch whose candidates carry
  the slug gets its note, as in R1);
- `crates/agent/prompts/lenses/sol-slugs.md`: the slugs with C7's class
  title and the note, appended to every Solidity lens after the shared
  rules, so that a lens finding uses them as the known slugs;
- `crates/core/data/sc-labels.json`: each slug's SC label.

The notes are ours, written from C7's text; only the class titles are
C7's. `python3 -I xtask/c7/slugs.py <C7 checkout> --check` compares the
three files with what C7 at the pin gives; the pin is the SHA-256 of C7's
licence and of each class file.

## SC labels

Each slug carries one identifier, `SC01` to `SC10`, of the smart contract
top-ten list (2025 edition) named in `THIRD_PARTY_NOTICES.md`. Only the
identifiers are used: that list's text is under a non-commercial licence
and none of it is copied. The label is shown in `report.md` (`SC label`),
as an export label (`sc:SC05`), and in SARIF as a rule tag and as each
result's `scLabel` property. Slugs outside the catalogue have no label.

The entries, in our words: SC01 permission checks, SC02 price feed
manipulation, SC03 flawed business logic, SC04 unchecked inputs, SC05
re-entrant calls, SC06 ignored external call results, SC07 attacks funded
by flash loans, SC08 integer wrap-around, SC09 predictable randomness,
SC10 blocking a contract's use. No C7 class is about price feeds or flash
loans, so SC02 and SC07 are unused.

How a class is placed: by the defect a finding of it names, not its
worst impact (most classes can end in lost funds). A flaw in how a
contract decides who may act, signatures included, is SC01. A defect in
the contract's own reasoning, or code-quality classes with no closer
entry, is SC03; these are the weakest fits and are marked below.

| Slug | Label | Why |
|---|---|---|
| `sol-arbitrary-storage-location` | SC04 | A caller-chosen index or slot reaches a write unchecked |
| `sol-assert-violation` | SC03 | An invariant the code assumes does not hold |
| `sol-asserting-contract-from-code-size` | SC01 | A code-size test used to decide who may call |
| `sol-authorization-txorigin` | SC01 | Authorization by the wrong caller identity |
| `sol-default-visibility` | SC01 | A function callable by anyone through a default |
| `sol-delegatecall-untrusted-callee` | SC01 | An untrusted party picks code run with the contract's authority |
| `sol-dos-gas-limit` | SC10 | Unbounded work blocks the function |
| `sol-dos-revert` | SC10 | One failing call or state blocks the function for everyone |
| `sol-floating-pragma` | SC03 | Weak fit: build drift, no closer entry |
| `sol-hash-collision` | SC03 | Ambiguous encoding makes distinct inputs equal |
| `sol-inadherence-to-standards` | SC03 | Behaviour differs from what integrators rely on |
| `sol-incorrect-constructor` | SC01 | A constructor left public lets anyone take ownership |
| `sol-incorrect-inheritance-order` | SC03 | The resolved function is not the one intended |
| `sol-insufficient-access-control` | SC01 | A missing caller check |
| `sol-insufficient-gas-griefing` | SC10 | A relayer can make relayed calls fail for their sender |
| `sol-lack-of-precision` | SC03 | Arithmetic order or rounding gives wrong amounts (not a wrap) |
| `sol-missing-protection-signature-replay` | SC01 | A signature authorizes more than once |
| `sol-msgvalue-loop` | SC03 | The same payment is counted more than once |
| `sol-off-by-one` | SC03 | A boundary is wrong |
| `sol-outdated-compiler-version` | SC03 | Weak fit: known compiler bugs, no closer entry |
| `sol-overflow-underflow` | SC08 | Integer wrap-around |
| `sol-reentrancy` | SC05 | Re-entry before state is settled |
| `sol-requirement-violation` | SC04 | An input check too strict or too loose |
| `sol-shadowing-state-variables` | SC03 | Code reads or writes a different variable than intended |
| `sol-signature-malleability` | SC01 | A second form of a signature passes a used-signature check |
| `sol-timestamp-dependence` | SC03 | Logic trusts a value the block producer can shift |
| `sol-transaction-ordering-dependence` | SC03 | Logic assumes an order it does not control |
| `sol-unbounded-return-data` | SC10 | A callee's return data can make a must-succeed path revert |
| `sol-unchecked-return-values` | SC06 | A call's failure flag is ignored |
| `sol-unencrypted-private-data-on-chain` | SC01 | A secret that gates access is readable by all |
| `sol-unexpected-ecrecover-null-address` | SC01 | A zero signer passes a signature check |
| `sol-uninitialized-storage-pointer` | SC03 | A local silently aliases state slots |
| `sol-unsafe-low-level-call` | SC06 | Low-level call results or targets not checked |
| `sol-unsecure-signatures` | SC01 | Signature checks that let the wrong party act |
| `sol-unsupported-opcodes` | SC03 | Code behaves differently on the target chain |
| `sol-unused-variables` | SC03 | Weak fit: dead code that may hide a missing step |
| `sol-use-of-deprecated-functions` | SC03 | Weak fit: built-ins whose behaviour changed or went |
| `sol-weak-sources-randomness` | SC09 | Predictable randomness |

`sol-transaction-ordering-dependence` has no entry of its own in the 2025
list; SC03 is used rather than SC02, since most such findings are about
missing slippage, deadline or commit-reveal logic, not a price feed.
