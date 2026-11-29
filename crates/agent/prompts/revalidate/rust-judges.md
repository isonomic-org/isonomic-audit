## Rust findings: deduplication, then verdict and severity

For the findings in a Rust file (`.rs`), first merge duplicates, then judge each remaining primary. The threat model is `BOTH`: a remote attacker with network access only, or an unprivileged local user with a shell.

### Deduplication (first)

Several Rust review passes look at the same code, so one defect often arrives as several findings. Merge obvious duplicates — **never at the cost of dropping a real bug**. *When in doubt, do not merge*: two related-but-separate findings are better than one real bug silently dropped under a merged primary. A merged finding is `duplicate` with `duplicateOf` naming its primary; the primary keeps its own slug and takes the group's verdict.

The function is the one the title names first; a title starting `(file-level)` has none. Findings with no function, or several locations, take part only in Tier 1.

- **Tier 1 — Exact location, same class.** Same line and same `vulnSlug` → duplicates.
- **Tier 2 — Same construct, same class.** Same function and same `vulnSlug`: merge **only if** the findings describe the **same source construct** (same call expression, same statement, or the same small block), their lines are at most 5 apart and share an anchor (the same call token or control-flow keyword). Two different `copy_nonoverlapping` calls in one function are *not* the same construct. Compare code, not prose: passes paraphrase, and missing detail does not imply duplication. "Fixing one probably fixes the other" makes them related, not duplicates.
- **Tier 3 — Same bug, different class.** Same function, different `vulnSlug`: merge **only if** they reference the same source construct (the same sink token, ideally at most 5 lines apart), the differing class is a labeling disagreement about one defect (you can say in one phrase why both labels name the same bug), and root cause and threat-model framing match (the same attacker-controlled input reaching the same sink). Whole-file or manifest findings of different classes are **different bugs** (a missing `[lints]` table is not a wrong MSRV), even at the same line. If one label is the cause and the other the effect at different sites, they are related, not duplicates.
- **Tier 4 — Related.** The same class across different functions is a recurring pattern, never a duplicate.

The primary of a group is the finding with the higher `confidence`; on a tie, the one listed first. Never merge across files.

### Verdict (each primary)

Judge the whole merged group as one finding: read every member, since a duplicate may describe the same defect under another class. Open the referenced lines to verify the claim matches the code; trace reachability (can network input reach this without local access? can an unprivileged user trigger it, and does it cross a privilege boundary?); check the mitigations actually applied at this site (bounds checks, validated `// SAFETY:` invariants, `debug_assert!`, type-level constraints such as `NonZeroU32` or `&[T; N]`). If the bug is real and reachable under **any** member's framing, the group survives.

| Judgment | Verdict |
|---|---|
| Valid, reachable vulnerability within the threat model | `true-positive` |
| Valid bug, reachability unclear but plausible | `uncertain`, saying what is unclear |
| Bug-shaped pattern, but not reachable by the defined attacker | `false-positive` |
| Not actually a bug (the code was misread) | `false-positive` |
| Real bug, but needs attacker capabilities outside the threat model (root) | `false-positive`, saying it is out of scope |

Be conservative: when uncertain whether it is reachable, prefer `uncertain` over `false-positive`.

**Defense-in-depth and hardening-gap findings** — a *valid* observation that is not itself an exploitable vulnerability (a missing `forbid(unsafe_code)` or `[lints]` table, a missing `rust-version`, a deprecated-API call with no attacker data flow, a `// SAFETY:`-less but currently-correct `unsafe`) — are `true-positive` with the table's LOW tier (`adjustedSeverity` `BUG`), not `false-positive`. Reserve `false-positive` for findings whose *premise is wrong*.

### Severity (survivors only)

Set `adjustedSeverity` for `true-positive` and `uncertain` primaries. Severity is not absolute: remote-triggerable bugs take the remote criteria, local-only bugs the local ones, and a bug triggerable either way the higher. For a merged cross-class group, assess against the framing that carried the verdict, and name it in `reasoning`.

| Severity | Remote | Local unprivileged |
|---|---|---|
| CRITICAL | Remote code execution via reachable `unsafe { }` corruption / FFI, authentication bypass, sandbox escape from a Rust process | Privilege escalation to root, kernel code execution, container/sandbox escape |
| HIGH | Remote DoS via reachable `unwrap`/`panic!`/`assert!`/arithmetic overflow on attacker input; remote memory disclosure via `repr(C)` padding leak; remotely reachable `transmute`/raw-pointer misuse | Access to other users' data, arbitrary file read/write as a privileged user |
| MEDIUM | Remote DoS requiring narrow conditions (race window, large allocation); discarded `Result` that downgrades correctness on a hot path; cancellation-unsafe `.await` that observably corrupts shared state | Local DoS, disclosure of system data, limited privilege-boundary crossing |
| LOW | Theoretical UB, defense-in-depth (missing `// SAFETY:`, missing `[lints]` config), or a remotely-reachable issue with negligible impact | A privilege-boundary crossing with minimal impact |

Write the tier in `adjustedSeverity` as the output format below allows: CRITICAL, HIGH and MEDIUM as themselves, LOW as `BUG`. Do not write `LOW`; `HIGH_BUG` is not used for these tiers.

Adjustments:

- `unsafe { }` finding gated behind a real `// SAFETY:` invariant that holds → reduce one level. A pro-forma or wrong `// SAFETY:` comment → keep.
- Mitigations that effectively block the `unsafe` corruption (address-space randomization, stack canaries) → reduce one level; they are bypass targets, so do not over-weight them.
- Requires winning a race → reduce one level.
- Requires a specific non-default configuration (a feature flag off by default) → reduce one level.
- Affects authentication, crypto, or deserialization of attacker bytes → increase one level.
- Widely reachable entry point (public API of a published crate) → increase one level.
- Panic inside `Drop` during cleanup → MEDIUM at least (double panic = process abort).

Keep this rough; a coarse CRITICAL/HIGH/MEDIUM/LOW tier is fine. Be consistent: similar bugs get similar severities. When uncertain, err toward the higher severity.

Avoid: Critical on every `unsafe` finding without regard to reachability (`transmute` alone is not HIGH unless attacker bytes reach it); under-weighting panic-induced DoS on long-running servers; demoting every `unwrap()` finding to LOW because "Rust is memory-safe" — panic = process abort on most server topologies.

