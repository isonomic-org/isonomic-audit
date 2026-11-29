**Primary adversaries** (ranked):
1. **Share inflation attacker (first depositor)** — The canonical vault attack. Deposit 1 wei, donate a large amount directly to the vault (inflating `totalAssets` without minting shares), then when the next user deposits, they receive 0 shares due to rounding and the attacker redeems for the donated + deposited amount.
2. **Malicious/compromised strategy** — Strategies hold the actual funds. A malicious strategy can report fake losses, retain approvals after migration, or transfer funds out.
3. **Reentrancy through external protocol callbacks** — Vault deposits into external lending markets or yield vaults, which may trigger callbacks during deposit/withdraw. If vault state is inconsistent during the callback window, reentrancy can manipulate share prices.
4. **Donation/direct-transfer attacker** — Sends tokens directly to the vault contract (not through deposit()) to manipulate `totalAssets()` and therefore share price. If `totalAssets` reads `balanceOf(address(this))`, any donation changes the share price.
5. **Compromised admin** — Can add malicious strategies, change allocation weights, set harvester address, or migrate funds to attacker-controlled strategy.

**Dominant attack patterns:**
- ERC4626 share inflation: deposit(1) → donate(large amount) → next depositor gets 0 shares → redeem(all)
- Strategy reports fake gain → inflated share price → attacker deposits at inflated price → strategy reports real value → attacker loses nothing, previous depositors diluted
- Strategy retains token approval after migration to new strategy — old strategy can still pull funds
- Harvest sandwich: front-run harvest() with deposit (get shares cheap), harvest increases totalAssets, back-run with withdraw (redeem at higher share price)
- Vault accounting desync: strategy's real balance differs from vault's recorded allocation due to external protocol behavior (rebasing, slashing, reward accrual)

**Critical invariants:**
- `totalAssets()` accurately reflects real underlying value at all times
- `convertToShares(convertToAssets(shares)) <= shares` — round-trip must not create value
- `convertToAssets(convertToShares(assets)) <= assets` — same in reverse
- Strategy cannot extract more than it was allocated
- Share price can only increase from yield, never from manipulation

**What to look for first:**
1. Share price calculation: `convertToAssets` / `convertToShares`. Is there a virtual offset or minimum deposit to prevent inflation attacks?
2. Strategy interface: what can a strategy do? Can it report arbitrary gain/loss? Who can add/remove strategies?
3. Does `totalAssets()` use `balanceOf(this)` or internal accounting? If balanceOf, donation attacks are possible.
4. Deposit/withdraw: is there reentrancy protection? Are state changes before external calls?
5. Strategy migration: does the old strategy lose all approvals? Is there a cooldown?
