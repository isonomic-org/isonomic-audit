## Threat highlights for this repo's tech stack

### Solidity
- Every `external` / `public` function is callable by anyone — check access control (`onlyOwner`, roles) on state-changing and fund-moving paths, and on `initialize` in upgradeable contracts
- External calls before state updates (`call`, token `transfer`, hooks in ERC-777/721/1155 receivers) enable re-entrancy — expect checks-effects-interactions or a guard
- Prices from a single pool's spot reserves or an unchecked oracle (stale round, zero answer) are manipulable within one transaction
- `delegatecall`, `selfdestruct` and storage-layout changes in upgradeable proxies can hand over or brick the contract
- Signatures need a nonce, deadline, chain ID and domain separator; `ecrecover` returning `address(0)` must be rejected

### Protocol threat profile: Governance
Protocol classified as: **Governance**.

**Primary adversaries** (ranked):
1. **Flash loan governance attacker** — Borrows governance tokens via flash loan, votes on a proposal, and returns tokens in the same transaction. Only possible if voting power is measured at current block rather than a snapshot.
2. **Governance capture attacker** — Gradually accumulates voting power (buying tokens, borrowing from lending protocols, receiving delegations) to pass malicious proposals. Patient, multi-block attack with potentially massive payoff.
3. **Proposal spam / griefing attacker** — Submits many proposals to exhaust voter attention, or submits proposals that appear benign but have hidden malicious effects (e.g., "update parameter to X" where X causes insolvency).
4. **Timelock exploitation attacker** — Monitors queued proposals and positions to exploit parameter changes the instant they execute.
5. **Compromised admin/guardian** — Can cancel proposals, pause governance, or execute emergency actions that bypass normal governance flow.

**Dominant attack patterns:**
- Flash loan → vote → return: instant governance control if no snapshot
- Bribe attacks: pay token holders to delegate or vote for malicious proposals (via vote-bribe marketplaces)
- Proposal obfuscation: malicious calldata hidden in a seemingly-benign proposal
- Timelock front-running: position before queued proposal executes to profit from parameter changes
- Guardian abuse: emergency powers used to bypass governance for non-emergency purposes

**Critical invariants:**
- Voting power is snapshotted at proposal creation (not measured at vote time)
- Quorum requirements prevent minority capture
- Timelock provides sufficient delay for users to exit before parameter changes take effect
- No single role can bypass governance unilaterally for non-emergency actions
- Proposal calldata matches its description (can be verified on-chain)

**What to look for first:**
1. Voting power: snapshot or current balance? If current, flash loan attack is trivial.
2. Quorum and threshold: are they high enough to prevent capture? What's the token distribution?
3. Timelock: is the delay nonzero? Is it long enough for users to react?
4. What can governance control? List every parameter/action that goes through governance.
5. Emergency powers: who has them? What can they do? Can they drain funds?
