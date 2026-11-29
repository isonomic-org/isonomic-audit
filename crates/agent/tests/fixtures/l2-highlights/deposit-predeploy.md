## Threat highlights for this repo's tech stack

### Solidity
- Every `external` / `public` function is callable by anyone — check access control (`onlyOwner`, roles) on state-changing and fund-moving paths, and on `initialize` in upgradeable contracts
- External calls before state updates (`call`, token `transfer`, hooks in ERC-777/721/1155 receivers) enable re-entrancy — expect checks-effects-interactions or a guard
- Prices from a single pool's spot reserves or an unchecked oracle (stale round, zero answer) are manipulable within one transaction
- `delegatecall`, `selfdestruct` and storage-layout changes in upgradeable proxies can hand over or brick the contract
- Signatures need a nonce, deadline, chain ID and domain separator; `ecrecover` returning `address(0)` must be rejected

### L2 deployment
- Durations counted in blocks (`block.number` deltas, blocks-per-day constants) assume one chain's block time; L2 blocks come at another rate that can change — expect `block.timestamp` for deadlines, vesting, auctions and rate limits
- On a rollup with a sequencer, a price read must first check the oracle's sequencer uptime feed (down, or back up within a grace period); otherwise stale prices are used while the sequencer is down
- Feeds, token and protocol addresses, token `decimals`, a pair's `token0`/`token1` order and a token's behaviour (return values, upgradeability, hooks) can differ per chain — check each hardcoded one against every deployed chain
- Opcodes and globals can behave differently from L1 (`block.coinbase`, `block.difficulty`/`prevrandao`, `block.basefee`, `blockhash`) and precompiles sit at chain-specific addresses — check each one the code relies on
- Solidity >= 0.8.20 emits `PUSH0` unless the EVM version is pinned lower — confirm the chain supports it, or deployment and calls fail
- An L1 contract's address arrives aliased (L1 address plus an offset) on rollups that alias; an EOA's does not, and some message services do not alias at all — sender checks must undo the alias where there is one; `tx.origin == msg.sender` proves no EOA
- Cross-chain message handlers must check both the bridge or messenger contract and the original sender on the other chain, and cope with replay, reordering and failed or late delivery
- Cheap gas makes spam, dust griefing, filling bounded arrays, loop DoS and many-transaction attacks economical — re-weigh attacks that would be too costly on L1
- Rollups with deposit transactions and predeploys: the L1 block number and fee parameters come from system contracts at fixed addresses, `block.coinbase` returns an L2 value, `block.prevrandao` is the L1 origin block's value as the sequencer sets it, and `PUSH0` works only since a later network upgrade
- Rollups with deposit transactions and predeploys: an L1 contract's deposit runs with its aliased address as both `msg.sender` and `tx.origin`, so `tx.origin == msg.sender` passes for it; an EOA's deposit keeps its own address
- Rollups with deposit transactions and predeploys: the sequencer keeps a private mempool, so public-mempool frontrunning is unlikely but transaction order is the sequencer's — weigh MEV findings accordingly
