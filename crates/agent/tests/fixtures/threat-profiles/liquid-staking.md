## Threat highlights for this repo's tech stack

### Solidity
- Every `external` / `public` function is callable by anyone — check access control (`onlyOwner`, roles) on state-changing and fund-moving paths, and on `initialize` in upgradeable contracts
- External calls before state updates (`call`, token `transfer`, hooks in ERC-777/721/1155 receivers) enable re-entrancy — expect checks-effects-interactions or a guard
- Prices from a single pool's spot reserves or an unchecked oracle (stale round, zero answer) are manipulable within one transaction
- `delegatecall`, `selfdestruct` and storage-layout changes in upgradeable proxies can hand over or brick the contract
- Signatures need a nonce, deadline, chain ID and domain separator; `ecrecover` returning `address(0)` must be rejected

### Protocol threat profile: Liquid Staking
Protocol classified as: **Liquid Staking**.

**Primary adversaries** (ranked):
1. **Exchange rate manipulator** — The derivative token's value depends on an exchange rate (the staking derivative against ETH). If this rate can be manipulated (through rewards reporting, slashing events, or direct donation), attackers can buy/sell the derivative at wrong prices against protocols that use it as collateral.
2. **Validator set attacker** — Compromises or controls validators that the protocol delegates to. Can trigger slashing events, withhold rewards, or censor transactions. The trust model around validator selection is critical.
3. **Withdrawal queue attacker** — Exploits timing or ordering in the unstaking queue. May front-run large unstake requests to exit first, or manipulate queue mechanics to delay others' withdrawals.
4. **Oracle/rate arbitrageur** — Exploits lag between the on-chain exchange rate and real underlying value. When a slashing event occurs, the on-chain rate may not update immediately — attacker sells derivative at stale (higher) rate before the slash is reflected.
5. **Compromised admin** — Can change validator set, fee parameters, oracle addresses, or withdrawal mechanisms. Can also pause withdrawals, trapping user funds.

**Dominant attack patterns:**
- Rewards/slashing reporting manipulation: report fake rewards to inflate exchange rate, or delay slashing report to exit at stale rate
- Withdrawal queue griefing: spam small unstake requests to delay large withdrawals
- Rebasing token integration bugs: protocols that integrate the liquid staking derivative may not handle rebasing correctly
- Validator collusion: validators withhold blocks or MEV to reduce rewards below expected rate
- Share price manipulation through direct ETH/token transfer to the contract

**Critical invariants:**
- Exchange rate reflects true underlying value (staked assets + rewards - slashing)
- Total derivative supply * exchange rate <= total underlying staked
- Withdrawal queue processes in fair order (no priority manipulation)
- Validator performance doesn't systematically disadvantage stakers
- Slashing events are reflected in exchange rate before any user can exit at stale rate

**What to look for first:**
1. Exchange rate calculation: who reports rewards/slashing? How often? Can it be manipulated?
2. Withdrawal mechanism: is there a queue? What's the delay? Can it be griefed?
3. Validator selection: who chooses validators? Can a malicious validator be added?
4. Does the derivative token rebase or use shares? How do integrating protocols handle this?
5. What happens if a massive slashing event occurs? Is the loss socialized fairly?
