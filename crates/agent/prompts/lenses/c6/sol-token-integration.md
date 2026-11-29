The target files call ERC-20 functions on other contracts. Analyze how the protocol handles those tokens, including weird and non-standard ones: the token integration checklist below lists the known weird token patterns and the safe integration patterns. For each pattern, search for the code that handles it, assess the risk, check integration safety, and give the mitigation. The token's own documentation and reputation are not evidence of standard behaviour.

#### ERC-20 conformity the integration relies on

- **Return values.** `transfer` and `transferFrom` should return `bool`. Some tokens return nothing (some major stablecoins and exchange tokens), some methods return and others don't, and some return `false` on success. A call that requires the return value reverts on the first kind; one that ignores it misses the last.
- **Function presence.** `name`, `decimals` and `symbol` are optional; handle their absence if the code uses them.
- **Decimals.** `decimals` returns `uint8` with a value below 255. Some tokens have low decimals (6 for the major stablecoins, 2 for some) and some high (24).
- **Approval race.** The ERC-20 `approve` race condition, and the increase/decrease allowance pattern. Some tokens refuse to change a non-zero allowance to another non-zero value.

#### ERC-20 extension risks

- **External calls in transfers.** Tokens with transfer hooks (the ERC-777 `tokensReceived` callbacks) make every transfer a re-entrancy point.
- **Transfer fees.** Deflationary and fee-on-transfer tokens; tokens whose owner can add a fee later (some major stablecoins can). Check the balance after the transfer.
- **Interest and yield.** Rebasing tokens, airdropped governance tokens, interest-bearing tokens: a cached balance goes stale.

#### Weird ERC-20 patterns

1. **Reentrant calls.** Tokens with hooks or transfer callbacks (ERC-777). Real exploits have drained pools and lending markets this way.
2. **Missing return values.** No `bool` return on `transfer`/`transferFrom`; some methods return, others don't; `false` returned on success.
3. **Fee on transfer.** Transfer fees, the capability to add fees in future, deflationary mechanics. A pool lost about $500k to one.
4. **Balance modifications outside transfers.** Rebasing, governance airdrops, minting or burning by an admin. Cached balances go stale.
5. **Upgradable tokens.** The token's logic can change under the integration (several major stablecoins are upgradable). Consider freezing the integration on an upgrade.
6. **Flash mintable.** A flash-mint module can mint up to `type(uint256).max` within one transaction; supply-based reasoning fails.
7. **Blocklists.** An admin can block addresses (the major stablecoins can). Funds can be trapped in the contract; regulatory or extortion risk.
8. **Pausable tokens.** An admin can pause transfers; user funds are trapped while paused.
9. **Approval race protections.** Some tokens revert on approving M > 0 while N > 0 is approved.
10. **Revert on approval to the zero address.** `approve(address(0), amt)` reverts (a widely used library's implementation does). Needs special-case handling.
11. **Revert on zero-value approvals.** `approve(address, 0)` reverts; resetting an approval fails.
12. **Revert on zero-value transfers.** A zero-amount transfer fails; handle the edge case.
13. **Multiple token addresses.** A proxied token with several addresses breaks address-based tracking; a rescue function that excludes "the" token address can be exploited through another.
14. **Low decimals.** 6 or 2 decimals amplify precision loss.
15. **High decimals.** 24 decimals: overflow risks and liveness issues.
16. **`transferFrom` with `src == msg.sender`.** Some implementations do not decrease the allowance, others always do: different semantics.
17. **Non-string metadata.** `name`/`symbol` returned as `bytes32`; consuming the metadata needs a cast.
18. **Revert on transfer to the zero address.** A burn that transfers to `address(0)` breaks.
19. **No revert on failure.** The token returns `false` instead of reverting; a missing `require` around the call goes unnoticed.
20. **Revert on large approvals.** Some governance tokens cap allowances at `type(uint96).max`, treating `type(uint256).max` specially; the allowance mapping no longer matches what was approved.
21. **Code injection via the token name.** A malicious script in `name` attacks a frontend that renders it.
22. **Unusual permit function.** Some tokens have a `permit` that is not ERC-2612, and some do not revert on an unsupported `permit` (a fallback runs instead): phantom function execution.
23. **Transfer less than the amount.** A token that treats `type(uint256).max` as "the whole balance" transfers only the balance; vault accounting that trusts the amount breaks.
24. **ERC-20 representation of the native currency.** On some chains the native currency is also an ERC-20 token; handling both as distinct assets allows double spending. A critical vulnerability in a major exchange's pool contracts came from this.

#### Token integration safety

- **Safe transfer pattern.** Check how each transfer is handled: the return value is verified, or a safe-transfer wrapper is used.
- **Balance verification.** Check the balance before and after; don't assume the transferred amount equals the amount received (fee-on-transfer protection). Credit from `balanceAfter - balanceBefore`.
- **Allowlist pattern.** A contract-level allowlist of known good tokens, or filtering in the user interface.
- **Wrapper contracts.** Edge wrappers for external tokens give consistent internal semantics and isolate weird behaviour.
- **Defensive patterns.** Re-entrancy guards on token interactions, balance caching strategies, upgrade detection, zero-value handling, return value verification.

#### Rationalizations to reject

| Rationalization | Why it's wrong | Required action |
|---|---|---|
| "Token looks standard, ERC-20 checks pass" | 20+ weird token patterns exist beyond ERC-20 compliance | Check every weird token pattern above (missing return, revert on zero, hooks, ...) |
| "No fee-on-transfer detected, skip that check" | Fee-on-transfer can be owner-controlled or conditional | Check every transfer path, and any conditional fee logic |
| "Balance checks exist, handling is safe" | Balance checks alone don't protect against all weird tokens | Verify safe transfer wrappers, revert handling, approval patterns |
| "Token is deployed by a reputable team, assume standard" | Reputation doesn't guarantee standard behaviour | Analyze the actual code; don't trust assumptions |
| "The integration uses a well-known library, it must be safe" | Libraries don't protect against weird external tokens | Verify the defensive patterns around every external token call |
| "This pattern seems fine" | Intuition misses subtle token integration bugs | Check every weird token pattern with code evidence |
