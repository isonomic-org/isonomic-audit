## Threat highlights for this repo's tech stack

### Solidity
- Every `external` / `public` function is callable by anyone — check access control (`onlyOwner`, roles) on state-changing and fund-moving paths, and on `initialize` in upgradeable contracts
- External calls before state updates (`call`, token `transfer`, hooks in ERC-777/721/1155 receivers) enable re-entrancy — expect checks-effects-interactions or a guard
- Prices from a single pool's spot reserves or an unchecked oracle (stale round, zero answer) are manipulable within one transaction
- `delegatecall`, `selfdestruct` and storage-layout changes in upgradeable proxies can hand over or brick the contract
- Signatures need a nonce, deadline, chain ID and domain separator; `ecrecover` returning `address(0)` must be rejected

### Protocol threat profile: DEX / AMM
Protocol classified as: **DEX / AMM**.

**Primary adversaries** (ranked):
1. **MEV searcher / sandwich attacker** — The dominant threat to DEX users. Monitors mempool for pending swaps, inserts transactions before and after to extract value. Every swap without adequate slippage protection is a guaranteed extraction opportunity.
2. **Flash loan price manipulator** — Uses flash-loaned capital to move pool prices within a single transaction.
3. **Malicious first LP / empty pool attacker** — Manipulates pool initialization or empty-state transitions. In concentrated liquidity: can set initial tick to a manipulated price. In constant-product: can inflate LP share price through donation before the first real deposit.
4. **Liquidity manipulation attacker** — Adds and removes liquidity strategically to extract value from other LPs.
5. **Compromised admin** — Can change fee structures, pause trading, modify routing, or whitelist malicious pools.

**Dominant attack patterns:**
- Sandwich attacks: front-run swap to move price → victim swaps at worse price → back-run to capture difference
- LP share inflation on empty/new pools (donate assets to inflate share price before real deposits)
- Reentrancy through token callbacks (ERC-777, ERC-1155 hooks) during swap execution when pool state is inconsistent
- Price oracle exploitation: other protocols read AMM spot price, attacker manipulates pool in same tx, other protocol uses wrong price
- Concentrated liquidity tick manipulation: force price through tick boundaries to trigger stop-loss-like behavior in other positions
- Fee-on-transfer token accounting errors: pool receives fewer tokens than expected, invariant breaks

**Critical invariants:**
- Pool invariant holds before and after every operation (k = x * y, or curve-specific)
- LP share value is monotonically non-decreasing from fees (absent impermanent loss)
- No tokens can be extracted without proportional LP burn or valid swap math
- Swap output amount matches the invariant-derived calculation exactly (no rounding exploitation)
- Reserves tracked in contract state match actual token balances (no donation attack surface)

**What to look for first:**
1. Swap math: is the invariant correctly maintained? Are there rounding errors that consistently favor one direction?
2. LP mint/burn math: what happens at totalSupply == 0? Is there minimum liquidity enforcement?
3. Does the pool expose `getPrice()`, `observe()`, or similar that other contracts call? If yes, it's an oracle and manipulation has external blast radius.
4. Slippage protection: is it enforced at the router level? Can it be bypassed? What's the default?
5. Reentrancy guards: does the swap update state before making external calls (token transfers)?
