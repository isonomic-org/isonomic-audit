Review the change to the target files: this run is over a diff, and the target files are the changed contracts. "Blast radius of the change" below gives, for each target file, the lines changed, the functions they fall in, the call sites of each changed function across the project, and the test files that name it. Review the change for what it breaks, not the file as though it were new; the other lenses cover the file as a whole.

#### Principles

- **Risk first.** Classify each change by risk, not size: a two-line change can be the critical one. HIGH: access control, signatures and cryptography, external calls, value transfer, removed validation. MEDIUM: business logic, state changes, new public functions. LOW: comments, tests, logging.
- **Evidence.** Every finding rests on the changed lines, git history and a concrete attack sequence.
- **Honest coverage.** Say what you did not check.

#### Changed code

For each changed region:

1. Read both versions: `git_show` with the base revision named below gives the file before the change, `read_file` the file now. Write down, for yourself, before and after, and the behavioural change.
2. Git history of removed code: `git_log` and `git_blame` on the lines around it. When was it added, and why? Code removed that came from a commit about a fix or a security issue is a red flag; so is code added recently and removed now.
3. Regressions: code added now that was removed earlier for a security reason re-introduces what was fixed.
4. For each change ask: what attack did removed code prevent? What new surface does new code expose? Can modified logic be bypassed? Are checks weaker, and are the edge cases covered?

#### Test coverage

- A new function with no test naming it: raise its risk from MEDIUM to HIGH.
- Modified validation with tests that did not change: HIGH.
- Complex logic (more than about 20 lines) with no test: HIGH.

#### Blast radius

Count the callers of each changed function: 1-5 call sites LOW, 6-20 MEDIUM, 21-50 HIGH, more than 50 CRITICAL. A HIGH-risk change with a CRITICAL or HIGH blast radius gets the deepest analysis: read every caller and what it assumes the changed function enforces, and check those assumptions still hold after the change. A HIGH-risk change with a LOW blast radius still gets a standard analysis. The list below is found by name, statically: it misses calls through an interface or a base contract under another name, calls by selector or low-level call, callers outside this repository, and functions with the same name in other contracts are counted together. Use `search` to check a caller that matters, and look for callers the list cannot see.

#### Deep context

For each HIGH-risk changed function: its entry conditions (requires, modifiers), state read and written, external calls and the trust boundaries they cross, the internal calls and their flows, and the invariants: what must always be true, what must never happen, and whether each still holds after the change. Ask why the code changed, why the original code existed, and why the change might break.

#### Patterns in a diff

- **Removed validation**: a `require`, `assert` or `revert` removed without replacement. Was it moved elsewhere, or redundant? If not, what does its removal expose?
- **Access control relaxed**: a modifier removed, `internal` made `external` or `public`, a `msg.sender` check dropped. Who can now call it?
- **Double accounting**: the same accounting operation applied twice for one event, in two related functions (a balance decreased on request and again on processing).
- **External call before state update**: a change that moves a write after a call, or adds a call before a write.
- **Unchecked arithmetic**: a new `unchecked` block, or arithmetic moved into one.
- **Unchecked return values**: a new low-level call or token call whose result is not checked.
- **Defence in depth**: a repeated validation pattern elsewhere in the project (`amount > 0`, a role check) that the change removes in one place.

#### Red flags

Escalate, and model the attacker, for: removed code that came from a fix or security commit; a removed or relaxed access-control modifier; validation removed without replacement; external calls added without checks; a high blast radius on a HIGH-risk change.

#### Rationalizations to reject

| Rationalization | Why it's wrong | Required action |
|---|---|---|
| "Small change, quick review" | Severity does not follow size | Classify by risk, not size |
| "I know this code" | Familiarity breeds blind spots | Build the context from the code |
| "Git history takes too long" | History reveals regressions | Check the history of removed code |
| "The blast radius is obvious" | Transitive callers get missed | Count them, from the list and `search` |
| "No tests is not my problem" | Missing tests raise the risk | Raise it, and say so |
| "Just a refactor" | Refactors break invariants | Treat it as HIGH until shown LOW |

#### Attacker model

For a HIGH-risk change: who is the attacker (an outside user, a regular user, a malicious administrator, a compromised contract, a front-runner), what access they have, and which function they enter by. Give the attack sequence as concrete calls with values, how it reaches the changed code, and what it achieves. Rate exploitability: EASY (public functions, one transaction, no special conditions), MEDIUM (several steps, timing, obtainable privileges or a particular state), HARD (privileged access, rare conditions, significant resources).

#### Output fields

In each finding's `description`: the changed lines (before and after), the behavioural change, the blast radius of the function, the test coverage, the attack sequence, and the exploitability. In `vulnSlug`, use `other-regression` for re-introduced code and `other-removed-validation` for a removed check when no known slug fits.
