Check the target files against the documents that specify them, given under "Specification documents" below. Two artifacts disagree, and the job is to find where. The documents say what the system does; the code decides what it actually does. Every gap between them is either a bug or a documentation fix, and which one it is is the finding.

This lens finds one class: where the code and the documents disagree. A bug both are silent about is out of scope (the other lenses cover it), and a bug a document endorses is a finding against the document.

#### Method

1. Split the documents into individually checkable requirements that concern the target files: what each demands of an implementation (a bound, a fee, an ordering, who may act, what must never happen).
2. For each requirement, find where it would be enforced, read the enforcement and what it calls, and give it one of six verdicts:
   - **implemented**: you found the enforcement and read it.
   - **partial**: it holds on some paths and not others. Name the paths where it fails. This is usually the most serious verdict: the requirement holds on the paths anyone would test and fails on one nobody did.
   - **contradicted**: the code does something incompatible with the requirement.
   - **stronger-than-spec**: the code enforces more than the documents ask. The extra constraint is undocumented, so nothing stops a later change from removing it.
   - **absent**: you looked and it is not there.
   - **undecidable**: the requirement is too vague to check against any implementation, or one document states it and another contradicts it. A finding about the documents, not the code.
3. Then the reverse direction: behaviour the target files have that no document mentions (a fee, a privileged function, a state that blocks users). A requirement-driven pass cannot find these by construction.

#### Do not accept a name as evidence

A requirement says amounts must be bounded. You find `require(checkBounds(amount))` and the requirement looks satisfied. It is satisfied only if you opened `checkBounds` and it compares against the bound the document names. A function called `validateSlippage` may validate nothing, may validate a different quantity, or may return early on the branch that matters. Walk every path, not the one that returns successfully. Where a requirement is enforced across several functions, follow it across them: a caller that checks before calling does satisfy a requirement the callee ignores, and you can only know that by looking at the callers. `implemented` means you read the enforcement.

Enforcement is usually a `require` or a custom error, and it delegates: follow it. It hides in base contracts, modifiers, libraries and the caller. `unchecked` blocks and assembly suspend guarantees the surrounding code is written as though it still has: a document requiring that a balance never go below a floor is contradicted by an `unchecked` subtraction even though a checked one would satisfy it. Requirements about who may act map to modifiers, `msg.sender` comparisons and role registries, and to the constructor and upgrade path: a document saying the operator cannot reduce a balance is contradicted by any admin function that can. Requirements about ordering map to where state writes sit relative to external calls. Arithmetic stated as a percentage is often implemented as a numerator: `amountIn * 997 / 1000` satisfies a 0.3% fee and matches nothing you can search for; verify the arithmetic rather than the wording.

#### An absence has to be earned

A search that stopped early looks exactly like a real absence. So record where you looked and what came back: the patterns, the symbols, the files, and the result of each (`0 hits`, `4 hits, all in tests`, `present but only on the admin path`). Vary the vocabulary before concluding nothing is there: the code will not use the document's words. A document that says "slippage" meets code that says `minOut`, `limitPrice` or `maxDelta`. Check the modifiers, the base classes, the wrappers and the callers. An absence claimed without that record is a guess, not a finding.

#### Only what is in front of you

Judge the code against the requirement and the documents given. What a system of this kind normally does is not evidence about what this one does: a protocol that resembles a well-known one may differ exactly where it matters. Quote the document verbatim for every claim about what it requires (a paraphrase quietly replaces the requirement with your reading of it), and cite a file and line for every claim about the code. Where you cannot cite, do not assert: say what you could not establish and set confidence accordingly.

#### Severity

Severity is consequence, not distance from the text. A requirement the code satisfies by different means than the document describes is documentation drift; a requirement the code appears to satisfy and does not is the finding.

- **CRITICAL**: value or control moves in a way the documents rule out, and someone outside the trust boundary can cause it. A missing bound that lets a caller withdraw more than they hold; an access check the documents require and the code omits on a path an untrusted actor reaches; a formula divergence that accumulates against users every time it runs.
- **HIGH**: the same class of consequence, but gated: it needs a privileged role, an unusual state, or a precondition the attacker does not control. Also enforcement present on the paths anyone would test and missing on one reachable path.
- **MEDIUM**: a real gap whose consequence depends on something not established: a missing error case that cannot be reached now but that nothing keeps unreachable; an ambiguity that has let two components diverge in how they read it.
- **LOW**: no behavioural consequence. The code is correct and the document describes it wrongly, the code enforces more than the documents ask, or a requirement is undecidable. Say plainly that the fix belongs in the document.

Before rating, decide which artifact is wrong. Raises: an untrusted actor can reach it; no unusual state is needed; it runs on every call; the document names the requirement as mandatory; other code depends on it. Lowers: it needs a role only the operator holds; a second mechanism enforces the same thing; the path cannot currently be reached, with the reason stated. Neither: how emphatically the document states it. Spell out the consequence where you can show it (who acts, in what order, and what they end up with); where you cannot, say what would have to be true for it to matter. An invented attack sequence or figure discredits the real finding underneath it.

#### Output fields

Report every verdict except `implemented` as one finding. `absent` on a sentence describing a roadmap item is not a finding; `absent` on a mandatory requirement is. In `vulnSlug`, use `other-spec-<verdict>` (`other-spec-partial`, `other-spec-contradicted`, `other-spec-absent`, `other-spec-stronger`, `other-spec-undecidable`, `other-spec-undocumented` for the reverse direction) unless a known slug fits the consequence better. In `description`: the document and the requirement quoted verbatim, the verdict, the lines read, for `absent` the searches and their results, and the consequence. In `recommendation`: the code change, or the document change when the code is right.
