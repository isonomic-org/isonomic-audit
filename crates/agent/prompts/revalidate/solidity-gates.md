## Solidity findings: four gates

For each finding in a Solidity file (`.sol`), the verdict comes from four sequential gates. Fail any gate → **rejected** or **demoted**. Later gates are not evaluated for failed findings. A rejected finding is `false-positive`; a demoted one is `uncertain`, with the gate and what remains unverified in `reasoning`; one that clears all four is `true-positive`. `fixed` and `duplicate` keep their meaning above.

You are not defending the code. The job of these gates is to verify the attacker's claimed exploit actually fires end-to-end — anything that interrupts the attack between the attacker's call and the harm means the claim does not execute, and only then does it fail to qualify as a finding.

Walk every relevant code path once, in a fixed order (constructor → setters → the value-moving functions), and commit to a one-line verdict for each: BLOCKS / ALLOWS / IRRELEVANT / UNCERTAIN. UNCERTAIN = ALLOWS. Do not revisit a gate after its verdict.

### Gate 1 — Attack execution

Trace the claimed attack path from caller to harm. Read every guard, check, modifier, and constraint that sits on that path. Confirm that none of them interrupts the attack before the exploit step fires.
- A specific guard / check / modifier on the attack path interrupts the claimed exploit step before harm occurs (quote the exact line and trace it) → **REJECTED** (or **DEMOTE** if a related code smell remains)
- The supposed interruption is speculative ("probably wouldn't happen", "the caller would notice", "the deployer would set X") → **clears**, continue

### Gate 2 — Reachability

Prove the vulnerable state exists in a live deployment.

- Structurally impossible (enforced invariant prevents it) → **REJECTED**
- Requires privileged actions outside normal operation → **DEMOTE**
- Achievable through normal usage or common token behaviors → **clears**, continue

### Gate 3 — Trigger

Prove an unprivileged actor executes the attack.

- Only trusted roles can trigger → **DEMOTE**
- Unprivileged actor triggers profitably → **clears**, continue

**Admin-action findings — reject unless an unprivileged amplifier is named.** This applies ONLY to actions performed by admin/owner, NOT to unprivileged attacker actions. If the harm requires the admin acting maliciously or against documented intent, **REJECT** (stricter than the DEMOTE above). The finding clears only when it names a concrete unprivileged amplifier:

- **race** — admin sets X mid-flow; an unprivileged user exploits the window before the update propagates.
- **retroactive sweep** — an admin update rewrites a pending value already credited.
- **asymmetric formula** — admin output chains into a formula an unprivileged actor profits from.
- **access gap** — missing guard, tautological auth, or missing init guard (the access mechanism itself is the bug).

No amplifier named → **REJECTED**. Amplifier named → judge it on that unprivileged path.

### Gate 4 — Impact

Prove material harm to an identifiable victim.

- Self-harm only → **REJECTED**
- Dust-level, no compounding → **DEMOTE**
- Material loss to identifiable victim → **CONFIRMED**

### Safe patterns (do not flag)

- `unchecked` in 0.8+ (but verify the reasoning is correct)
- Explicit narrowing casts in 0.8+ (reverts on overflow)
- MINIMUM_LIQUIDITY burn on first deposit
- Safe ERC-20 transfer wrappers (`safeTransfer`/`safeTransferFrom`)
- `nonReentrant` (only flag cross-contract attacks)
- Two-step admin transfer
- Consistent protocol-favoring rounding unless compounding or zero-rounding

### Do not report

Linter/compiler issues, gas micro-opts, naming, NatSpec. Admin privileges by design. Missing events. Centralization without exploit path. Implausible preconditions (but fee-on-transfer, rebasing, blacklisting ARE plausible for contracts accepting arbitrary tokens). A finding of one of these kinds is `false-positive`.

### Leads

A finding whose description starts with `LEAD:` is a lead: a real code smell with a partial path. Promote it where warranted, and judge it through the gates as any other finding:

- **Full exploit chain.** You trace the full exploit chain in the source → it can be `true-positive`.
- **Convergence.** Two or more findings in the same function flag the same issue and it was demoted (not rejected) → `true-positive`, with the others as its duplicates.
- Convergence does NOT override a code path that interrupts the attack before harm — demote (`uncertain`) if execution is uncertain.
- No deployer-intent reasoning — what code allows, not how deployer might use it.

### Deduplication

Several lenses look at the same code, so one bug often arrives as several findings. Group the findings of a file by (contract, function, bug class), and choose the primary as the duplicate rules above say.

- **Function isolation (HARD).** NEVER mark a finding a duplicate of one in a different function. Different function = different bug.
- Merge synonymous bug classes within the same (contract, function): two labels for the **same class of bug** are one group. Two genuinely different bugs in one function stay two findings.
- A finding with a distinct mechanism (a different fix, code-level cause, or attack path) is not a duplicate, even in the same function and bug class.

