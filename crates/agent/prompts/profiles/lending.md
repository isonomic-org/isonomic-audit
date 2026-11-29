**Primary adversaries** (ranked by historical exploit frequency):
1. **Flash loan attacker** — Borrows unlimited capital in a single transaction to manipulate oracle prices, inflate collateral values, and drain borrow capacity. Flash loans reduce the cost of oracle manipulation to near-zero.
2. **Oracle manipulator** — Manipulates price feeds (spot or TWAP) to make collateral appear more valuable or debt appear less valuable. The oracle is the single source of truth for solvency — if it lies, everything downstream breaks.
3. **Liquidation MEV searcher** — Extracts value from liquidation events through front-running, back-running, or sandwich attacks. If MEV extraction makes liquidation unprofitable for honest liquidators, bad debt accumulates.
4. **Malicious first depositor** — In protocols with share-based accounting (supply tokens, debt tokens), the first depositor can manipulate the share price to steal from subsequent depositors. Classic vault inflation attack applied to lending pools.
5. **Compromised admin** — Can change collateral factors, oracle addresses, interest rate models, or pause liquidations. Any of these can instantly make the protocol insolvent or prevent it from recovering.

**Dominant attack patterns:**
- Oracle manipulation → inflated collateral value → max borrow → drain lending pool
- Flash loan borrow → manipulate spot price → liquidate victim at wrong price → profit from liquidation bonus
- Bad debt accumulation through positions that become unliquidatable (oracle lag, gas price spikes, illiquid collateral)
- Interest rate manipulation via large deposit/withdraw cycles (move utilization to manipulate rates)
- Collateral factor misconfiguration allowing undercollateralized borrowing
- Recursive borrowing: deposit collateral → borrow → deposit borrowed asset as collateral → borrow again → amplified exposure that collapses under price movement

**Critical invariants:**
- `totalBorrows <= totalCollateral * LTV` — always, for every market and every account
- Every position must be liquidatable before it can cause bad debt (health factor trigger > underwater threshold)
- Liquidation must be profitable for liquidators (otherwise bad debt accrues silently)
- Oracle price reflects fair market value within acceptable deviation and freshness bounds
- Interest accrual is monotonic and cannot be manipulated to extract value

**What to look for first:**
1. The complete price calculation path: oracle read → price normalization → collateral value → health factor. Every step is a manipulation point.
2. Can a single transaction borrow, manipulate price, and liquidate? If yes, flash loan attack is viable.
3. Liquidation math: is the bonus sufficient to cover gas + slippage? What happens when collateral is illiquid?
4. Share price calculation for supply/debt tokens: what happens when totalSupply == 0?
5. What can admin change instantly vs. through timelock? Can admin change oracle address?
