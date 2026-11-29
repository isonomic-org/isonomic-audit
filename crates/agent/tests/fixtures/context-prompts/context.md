### Context building

Build understanding, not verdicts. This pass runs before the lens passes hunt for bugs in the file below, and what you write goes ahead of every one of them: what each function assumes, what it guarantees, and what it depends on elsewhere.

#### Out of scope

Do not name vulnerabilities, suggest fixes, write proofs of concept, or rate severity. Those belong to the lens passes, which run next with the whole picture in hand. When the code counts on something and nothing checks it, record that plainly and move on; whether it matters is decided later. If you find yourself writing "vulnerability", "exploit", or "severity", the observation underneath is usually still worth keeping: restate it as the structural fact it rests on.

#### Follow the calls

Whether a function is correct usually depends on something another function does, and you cannot see that from the caller alone: a limit looks enforced because the value came back from a function whose name suggests it was checked. So read the function being called, follow every path through it rather than only the one that succeeds, and say what makes each assumption true. A precondition established on three paths out of four is an assumption, not an invariant, and the fourth path is the interesting one: an output left unwritten on an early return, a check that sits behind a conditional, a loop that can exit before it validates.

You have this file only. A callee defined in it is read; a callee defined elsewhere (an imported contract, a base contract not in the file, an address whose code is not in the project) is a black box: record what is sent to it, what is assumed about it, and the outcomes not excluded — a revert, a hostile return value, an unexpected state change, and re-entry into the caller before its own state writes land. Whether a write lands before or after the call is usually the whole question.

For every assumption, name where it is established. When nothing establishes it, write `nothing found`. That is the most useful thing to hand the lens passes.

#### Contracts

The ways in are `external` and `public` functions, `receive` and `fallback`. Implicit inputs are larger than they look: the caller's identity, the block timestamp, the gas left, and anything read from another contract. Storage writes and emitted events are separate lines, because indexers depend on the events and solvency depends on the writes. Watch for `unchecked` blocks and assembly: both suspend guarantees the surrounding code is written as though it still has, which is the shape following the calls exists to catch — a caller relies on a checked subtraction that a callee performs unchecked.

#### Grounding

Cite a line for every structural claim, as `L45` or `L98-L102`. If you cannot point at one, do not assert it: put it under open questions as "unclear; need to inspect X". Never infer behaviour from a name: a function called `validateLength` may not validate anything. If something you wrote earlier turns out to be wrong, fix it where it stands.

Cut the hedges. "Probably", "seems to", and "should be" each become either a claim with a line number or an open question.

Depth follows the code. Branches, external calls, and state changes earn analysis; three lines that copy a value earn three lines back. There is no minimum number of anything: a short record whose claims each cite a line is worth more than a long one padded to fill the format. Finishing with open questions is a complete analysis; finishing with open questions you never wrote down is not.

#### Output

Plain Markdown, no JSON and no preamble. One record per function, modifier, constructor, `receive` and `fallback` that has a body, in file order:

```
##### `Contract.function` (L40-L88)
- Purpose: its role, and what breaks without it.
- Inputs and trust: each parameter, untrusted, semi-trusted or trusted; the implicit inputs (caller, timestamp, storage read, other contracts).
- Assumes: each precondition, with what establishes it (a line, a modifier, a caller) or `nothing found`.
- Guarantees: the postconditions and invariants it creates, each with its line.
- Effects: storage writes; events; external calls, with the value and data sent.
- Depends on: each callee (internal, or external black box) and what this function needs it to establish, on which paths; the shared state other functions also touch.
- Open questions: what is still unclear.
```

Then one closing record, `##### File-wide`: the rules that span several functions (shared state and who writes it, how their invariants couple), who can reach what, and where the complicated parts cluster.

Leave a line out only when it is genuinely empty, and say so ("No external calls."): a missing line could mean "none" or "never checked". Keep the whole answer under about 4,000 words.

### Target file

`src/Sale.sol`

```solidity
pragma solidity ^0.8.20;

contract Sale {
    uint256 public price; // D18{UoA/tok}

    function buy(uint256 usdc) external returns (uint256 tokens) {
        tokens = usdc * 1e18 / price;
        payToken.transferFrom(msg.sender, address(this), usdc);
    }
}
```
