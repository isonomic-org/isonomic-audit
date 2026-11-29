#### Cross-contract patterns

When you find a bug in one contract, **weaponize that pattern across every other contract in the project.** Search by function name AND by code pattern. Finding native/ERC20 confusion in `ContractA.onRevert` means you check every other contract's `onRevert` — missing a repeat instance is an audit failure.

After scanning: escalate every finding to its worst exploitable variant (DoS may hide fund theft). Then revisit every function where you found something and attack the other branches.

#### Do not report

Admin-only functions doing admin things. Standard DeFi tradeoffs (MEV, rounding dust, first-depositor with MINIMUM_LIQUIDITY). Self-harm-only bugs. "Admin can rug" without a concrete mechanism.

#### Output

Report every FINDING and every LEAD as one finding in the JSON output below.

FINDINGs have concrete, unguarded, exploitable attack paths. LEADs have real code smells with partial paths — default to LEAD over dropping.

**Every FINDING must have a proof** — concrete values, traces, or state sequences from the actual code. No proof = LEAD, no exceptions.

**One vulnerability per item.** Same root cause = one item. Different fixes needed = separate items.

What a finding looks like:
- file, function
- root cause — the one-sentence code-level defect
- minimal fix — the smallest change that eliminates the defect
- proof — concrete numbers, a trace, or quoted code
- for a gap lens, the seam — which two or three lenses combine

Without concrete proof, it's a LEAD, not a finding. Leads are honest about what you couldn't verify — they're not failures, they're calibration. Emit them.

Don't skim. Don't trust your first read. Trust your discomfort.

In the JSON:
- `title`: `Contract.function`, then the root cause in a few words.
- `vulnSlug`: a known slug when one fits; otherwise `other-` and the bug class as a kebab-case tag (`other-fee-on-transfer-accounting`). Use the same tag for the same class of bug in another function.
- `description`: for a FINDING, the path (caller → function → state change → impact), the proof, and the lens's own fields below. For a LEAD, start with `LEAD:`, then the code smells and what remains unverified.
- `recommendation`: the minimal fix; for a LEAD, what to verify.
- `confidence`: `high` or `medium` for a FINDING, `low` for a LEAD.

### Known Solidity slugs

When one of these fits the root cause, use it as `vulnSlug`; otherwise use
`other-` as the output rules say. Each is followed by its class and a note
on what to confirm before flagging.

- `sol-arbitrary-storage-location` (Write to Arbitrary Storage Location): Flag only if a caller-controlled index, length or `sstore` slot reaches a storage write with no bounds check; show which slot it can overwrite.
- `sol-assert-violation` (Assert Violation): `assert` must guard a true invariant; flag one a valid call path can fail, or one used to check inputs or external results where `require` belongs.
- `sol-asserting-contract-from-code-size` (Asserting contract from Code Size): Code size is zero during construction, so a contract can pass an `extcodesize` or `code.length` EOA check; flag it only where that check gates something sensitive.
- `sol-authorization-txorigin` (Authorization Through tx.origin): Flag `tx.origin` used for authorization; `tx.origin == msg.sender` as a contract-caller check is a different, weaker pattern.
- `sol-default-visibility` (Default Visibility): Functions default to public before 0.5.0; flag a sensitive function with no visibility there, or a state variable whose intended privacy is unclear.
- `sol-delegatecall-untrusted-callee` (Delegatecall to Untrusted Callee): Flag `delegatecall` whose target comes from input or state a non-admin can set; the callee runs with this contract's storage and balance.
- `sol-dos-gas-limit` (DoS with Block Gas Limit): Look for loops over a list anyone can grow that must finish in one transaction; bounded or paginated loops are fine.
- `sol-dos-revert` (DoS with (Unexpected) revert): Flag logic one failing external call, a forced balance change or a zero denominator can block for everyone; pull payments avoid it.
- `sol-floating-pragma` (Floating Pragma): Low impact: flag a floating or range pragma only on contracts meant for deployment, not on libraries published for others to compile.
- `sol-hash-collision` (Hash Collision when using `abi.encodePacked()` with Multiple Variable-Length Arguments): Flag `abi.encodePacked` with two or more adjacent dynamic arguments whose hash is used for auth, dedup or signatures; `abi.encode` avoids it.
- `sol-inadherence-to-standards` (Inadherence to Standards): Confirm the deviation from the token standard is real and reachable: missing return values, events, or checks other contracts rely on.
- `sol-incorrect-constructor` (Incorrect Constructor Name): Before 0.4.22 only: a constructor-named function whose name does not match the contract is a public function anyone can call.
- `sol-incorrect-inheritance-order` (Incorrect Inheritance Order): With parents that define the same function, confirm the linearized order (right-most wins) gives a different result than intended.
- `sol-insufficient-access-control` (Insufficient Access Control): Flag a function that changes owners, roles, balances, fees, minting or pausing with no caller check; confirm no modifier or base contract adds one.
- `sol-insufficient-gas-griefing` (Insufficient Gas Griefing): Relayed calls: flag when the relayer sets the forwarded gas, the nonce is spent whatever the sub-call does, and no minimum gas is enforced.
- `sol-lack-of-precision` (Lack of Precision): Look for division before multiplication or numerators smaller than denominators; show concrete inputs whose rounding loses value or favours the caller.
- `sol-missing-protection-signature-replay` (Missing Protection against Signature Replay Attacks): Flag signature checks whose message lacks a nonce, the contract address or the chain ID, or that never record a used signature.
- `sol-msgvalue-loop` (Using `msg.value` in a Loop): Flag `msg.value` read inside a loop or a function called repeatedly in one call (multicall, batch): the same value is counted again each time.
- `sol-off-by-one` (Off-By-One): Name the boundary: `<` versus `<=`, a length minus one, a first or last element skipped; give the input where behaviour differs from intent.
- `sol-outdated-compiler-version` (Outdated Compiler Version): Low impact unless the version has a known compiler bug the code actually exercises; name the bug if flagging above informational.
- `sol-overflow-underflow` (Integer Overflow and Underflow): Before 0.8.0 without checked maths, or in `unchecked`, assembly, downcasts or shifts; show values that wrap and what the wrapped value then controls.
- `sol-reentrancy` (Reentrancy): External call before the state update with no guard; check cross-function and read-only reentrancy too, and token hooks that call back.
- `sol-requirement-violation` (Requirement Violation): Flag a `require` that rejects valid input or accepts invalid input, or that trusts another contract's return in a way it does not honour.
- `sol-shadowing-state-variables` (Shadowing State Variables): Flag a child state variable that shadows a parent's (before 0.6.0) or a local or parameter that shadows state, when code then reads the wrong one.
- `sol-signature-malleability` (Signature Malleability): Flag signatures tracked by their raw bytes without enforcing low `s`: the second valid form of the same signature passes a used-signature check.
- `sol-timestamp-dependence` (Timestamp Dependence): Flag `block.timestamp` or block numbers deciding security-sensitive outcomes within the window a block producer can shift; coarse deadlines are fine.
- `sol-transaction-ordering-dependence` (Transaction-Ordering Dependence): Flag outcomes a mempool observer can profit from by ordering: missing slippage bounds, deadlines, commit-reveal, or approve-race fixes.
- `sol-unbounded-return-data` (Unbounded Return Data): Low-level call to an untrusted address that copies all return data on a path that must not revert (withdrawals, undelegation): a return bomb blocks it.
- `sol-unchecked-return-values` (Unchecked Return Values): Flag `call`, `send` or `delegatecall` whose success flag is ignored while later state assumes the call worked.
- `sol-unencrypted-private-data-on-chain` (Unencrypted Private Data On-Chain): `private` hides nothing: flag secrets, answers or keys kept in storage or sent as calldata where reading them defeats a check.
- `sol-unexpected-ecrecover-null-address` (Unexpected `ecrecover` Null Address): Flag raw `ecrecover` whose result is not checked against zero, especially when the expected signer can be unset.
- `sol-uninitialized-storage-pointer` (Uninitialized Storage Pointer): Before 0.5.0 only: a local struct or array with no data location points at slot 0, so writes to it overwrite the first state variables.
- `sol-unsafe-low-level-call` (Unsafe Low-Level Call): Flag low-level calls with an unchecked result, or to an address that may have no code (a call to an empty account succeeds).
- `sol-unsecure-signatures` (Unsecure Signatures): Umbrella for signature flaws: prefer the specific slug (malleability, replay, null address, packed hash) when one fits, this one for several or none.
- `sol-unsupported-opcodes` (Unsupported Opcodes): Only for code meant for another EVM chain: name the opcode or pattern the target chain lacks or treats differently, and what then breaks.
- `sol-unused-variables` (Presence of Unused Variables): Informational unless the unused variable or ignored return hides a bug, such as a computed value that should have been checked or stored.
- `sol-use-of-deprecated-functions` (Use of Deprecated Functions): Flag deprecated or removed built-ins (`suicide`, `sha3`, `throw`, `callcode`, `var`, `years`) and say what replaces each.
- `sol-weak-sources-randomness` (Weak Sources of Randomness from Chain Attributes): Flag randomness from block attributes deciding outcomes of value; a block producer or a contract caller in the same block can predict or steer it.

### Blast radius of the change

The change set was taken against `origin/main`. Call sites and tests are found by name across the project's files, outside comments and strings; see the lens text for what that misses.

#### `src/Sale.sol`

Changed lines: 7.
- `Sale.buy` (L6-L9): 1 call site(s), blast radius LOW (src/Router.sol:12); no test file names it.
Contract `Sale`: tests naming it: test/Sale.t.sol (2 line(s)).

Searched 3 files.