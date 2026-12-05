## Threat highlights for this repo's tech stack

### Solidity
- Every `external` / `public` function is callable by anyone — check access control (`onlyOwner`, roles) on state-changing and fund-moving paths, and on `initialize` in upgradeable contracts
- External calls before state updates (`call`, token `transfer`, hooks in ERC-777/721/1155 receivers) enable re-entrancy — expect checks-effects-interactions or a guard
- Prices from a single pool's spot reserves or an unchecked oracle (stale round, zero answer) are manipulable within one transaction
- `delegatecall`, `selfdestruct` and storage-layout changes in upgradeable proxies can hand over or brick the contract
- Signatures need a nonce, deadline, chain ID and domain separator; `ecrecover` returning `address(0)` must be rejected

### Protocol threat profile: Derivatives / Perps
Protocol classified as: **Derivatives / Perps**.

**Primary adversaries** (ranked):
1. **Oracle manipulator** — In derivatives, oracle errors are amplified by leverage. A 1% oracle manipulation on a 50x leveraged position creates a 50% PnL swing.
2. **Liquidation MEV searcher** — Extracts value from liquidation events. In perps, positions can be large and leverage amplifies the liquidation bonus. May also manipulate price to trigger liquidations, then capture the liquidated collateral.
3. **Funding rate manipulator** — Skews open interest to force favorable funding rate payments. With enough capital, can make the funding rate so extreme that opposing positions are forced to close, then reverse to capture the funding.
4. **Position size attacker** — Opens positions larger than the protocol can pay out, or opens positions across multiple accounts to circumvent limits. If the protocol's liquidity pool cannot cover max payout, insolvency results.
5. **Compromised admin** — Can change max leverage, funding rate parameters, liquidation thresholds, or oracle addresses. Can also pause liquidations (creating bad debt) or enable instant position changes that bypass risk checks.

**Dominant attack patterns:**
- Oracle manipulation → cascade liquidation → profit from liquidated positions
- Funding rate manipulation through concentrated one-sided open interest
- Position size exceeding protocol's payout capacity (adversary opens at max leverage, market moves in their favor, protocol can't pay)
- Delayed/stale oracle → risk-free directional bet (see current price off-chain, trade at stale on-chain price)
- Cross-margin exploitation: loss in one position affecting collateral of another, creating liquidation cascades within a single account
- ADL (auto-deleveraging) manipulation: force ADL on profitable opposing positions by creating insolvency conditions

**Critical invariants:**
- Sum of all PnL = 0 (zero-sum between longs and shorts, minus fees)
- Available liquidity >= maximum payout of all open positions under worst-case price movement
- Liquidation triggers before any position can cause bad debt to the system
- Funding rate converges open interest imbalance over time (doesn't diverge)
- Mark price cannot deviate from index price beyond safety bounds

**What to look for first:**
1. PnL calculation: is it correct under all conditions (positive, negative, at leverage limits)?
2. Liquidation threshold vs. actual execution: is there enough margin between liquidation trigger and insolvency?
3. Oracle: mark price vs. index price. How is mark price calculated? Can it be manipulated within a block?
4. Max open interest / position size limits: are they enforced? What happens if total payouts exceed pool?
5. Funding rate: can it be manipulated? What's the maximum rate? Can it drain margin faster than expected?
