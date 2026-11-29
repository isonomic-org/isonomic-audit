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

## Target Files

- **src/sample.sol**
    - [auth-bypass] L3: sample hit

## Investigation Instructions

For each file:
1. **Read the file fully** using the read_file tool
2. **Trace data flows** — where does input come from? Is it user-controlled?
3. **Follow imports** — read related files (middleware, utils, shared libs) to understand the full picture
4. **Check for mitigations** — is there sanitization, validation, auth middleware, or framework protection?
5. **Think broadly** — look for issues beyond what the scanner flagged. The scanner only finds surface patterns; you should reason about logic bugs, race conditions, missing checks, etc.

## Output Format

After your investigation, output a JSON block with your findings for EACH file. Use this exact format:

```json
[
  {
    "filePath": "relative/path/to/file.ts",
    "findings": [
      {
        "severity": "CRITICAL|HIGH|MEDIUM|HIGH_BUG|BUG",
        "vulnSlug": "the-vuln-slug-or-other",
        "title": "Brief title of the issue",
        "description": "Detailed description of the vulnerability, the attack scenario, and evidence from the code",
        "lineNumbers": [10, 15],
        "recommendation": "How to fix this vulnerability",
        "confidence": "high|medium|low"
      }
    ]
  }
]
```

**Severity levels:**
- **CRITICAL / HIGH / MEDIUM** — security vulnerabilities (exploitable by an attacker)
- **HIGH_BUG** — major non-security bugs that could cause data loss, corruption, outages, or seriously broken behavior
- **BUG** — notable non-security bugs (logic errors, race conditions, resource leaks) that don't rise to HIGH_BUG

**vulnSlug** can be any of the known categories OR a custom slug for issues not covered by the scanner. Use `"other"` as the slug prefix for novel findings (e.g., `"other-race-condition"`, `"other-logic-bug"`, `"other-info-disclosure"`).

If a file has no real vulnerabilities after thorough investigation, include it with an empty findings array.