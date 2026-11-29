## Threat highlights for this repo's tech stack

### Solidity
- Every `external` / `public` function is callable by anyone — check access control (`onlyOwner`, roles) on state-changing and fund-moving paths, and on `initialize` in upgradeable contracts
- External calls before state updates (`call`, token `transfer`, hooks in ERC-777/721/1155 receivers) enable re-entrancy — expect checks-effects-interactions or a guard
- Prices from a single pool's spot reserves or an unchecked oracle (stale round, zero answer) are manipulable within one transaction
- `delegatecall`, `selfdestruct` and storage-layout changes in upgradeable proxies can hand over or brick the contract
- Signatures need a nonce, deadline, chain ID and domain separator; `ecrecover` returning `address(0)` must be rejected

### Protocol threat profile: Bridge
Protocol classified as: **Bridge**.

**Primary adversaries** (ranked):
1. **Validator/relayer set attacker** — Compromises the threshold of validators/relayers needed to approve cross-chain messages. This is the #1 bridge exploit vector by total value lost.
2. **Message replay attacker** — Replays a valid cross-chain message on a different chain or replays the same message multiple times to mint/unlock tokens repeatedly.
3. **Race condition exploiter** — Exploits timing gaps between source and destination chain finality. Initiates action on source chain, front-runs the relay on destination chain, or exploits reorgs to reverse source chain action after destination chain has already processed it.
4. **Fake message crafter** — Crafts a cross-chain message that passes validation but contains malicious data. Exploits weaknesses in message encoding, proof verification, or chain ID validation.
5. **Compromised admin** — Can change validator set, pause bridge (trapping funds), or upgrade contracts to drain locked funds. Bridge admin keys are the highest-value targets in DeFi.

**Dominant attack patterns:**
- Validator key compromise → forge cross-chain messages → mint unbacked tokens on destination
- Message replay: same message processed twice (missing nonce check or nonce overflow)
- Proof verification bypass: merkle proof or signature check has edge case that passes invalid proofs
- Chain ID confusion: message valid on chain A gets processed on chain B
- Reorg exploitation: deposit confirmed on source chain → relayed to destination → source chain reorgs → deposit reversed but destination tokens already minted

**Critical invariants:**
- Locked tokens on source chain = minted tokens on destination chain (1:1 backing)
- Every cross-chain message is processed exactly once (no replay)
- Message cannot be forged without validator threshold consensus
- Bridge accounting is consistent across chains (no cross-chain double-spend)

**What to look for first:**
1. Validator/relayer trust model: how many validators? What's the threshold? Can they be changed?
2. Message replay protection: is there a nonce? Is it checked correctly? Can it overflow?
3. Proof verification: merkle proof, signature scheme. Are there edge cases?
4. Finality assumptions: does the bridge wait for finality on source chain?
5. What can the admin do? Can they drain locked funds? Change validators instantly?
