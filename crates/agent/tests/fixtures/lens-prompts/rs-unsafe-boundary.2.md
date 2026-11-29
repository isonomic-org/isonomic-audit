##### 6. `DEBUGSAFETY` — Safety invariant guarded only by `debug_assert!`

`debug_assert!` / `debug_assert_eq!` / `debug_assert_ne!` are **compiled out in release builds** (unless the crate explicitly sets `debug-assertions = true` for the release profile). Using them to guard a precondition of an `unsafe` operation produces release-build UB: the invariant is checked in tests, silently elided in production.

For each `debug_assert*!(...)` lexically adjacent (within ~5 lines, no intervening branch) to an `unsafe { ... }` block whose soundness depends on the asserted predicate, file `DEBUGSAFETY`. Also flag patterns like:

```rust
debug_assert!(idx < self.len);
unsafe { *self.ptr.add(idx) }
```

— the bounds check evaporates in release.

**FPs to reject:**

- The same predicate is *also* enforced by a regular `assert!`, a `match` arm, or by the type system (e.g., `NonZeroUsize`).
- The crate's release profile sets `debug-assertions = true` in `Cargo.toml` (`[profile.release] debug-assertions = true`) — confirm by reading the manifest.
- The `debug_assert!` documents a redundant sanity check whose precondition is established by the *function's safety contract* (`/// # Safety`) — the contract, not the assert, is the guarantee.

**Patch:** promote to `assert!` (compiled in all profiles), or replace with a checked operation (`self.ptr.add(idx)` → bounds-checked indexing), or remove if redundant with a safety contract.

---

#### Deconfliction

Report only one finding per `(path, line)`. Priority (higher wins):

1. `URAPI` > `TRANS` > `PTRCAST` > `RAWPTR` (URAPI captures the public-API attack chain; flag the entry point, not the internal mechanic. When the same site triggers both `TRANS` and `PTRCAST` greps — e.g., `transmute::<_, *const u8>(v) as usize` — file `TRANS` because the transmute is the root UB; `PTRCAST` otherwise outranks `RAWPTR` because it names the bug more precisely).
2. `ENUMUB` > `TRANS` when the unsoundness is specifically an invalid-discriminant problem rather than a generic layout mismatch — `ENUMUB` names the bug more precisely. By the same logic, `ENUMUB` > `PTRCAST` when the cast's destination type is an enum (e.g., `*ptr.cast::<MyEnum>()` is filed as `ENUMUB`, not `PTRCAST`). `URAPI` still tops `ENUMUB` when the unsafe is reachable from a public API — file the entry point, not the discriminant read.
3. `REPRC` and `SAFETYDOC` are orthogonal and independent — never collapse with the above.
4. `DEBUGSAFETY` is independent of `SAFETYDOC`: a `// SAFETY:` comment may exist and still be unsound if the only enforcer is `debug_assert!`. Report both when applicable.

---

#### Token-economy reminder

All eight passes operate on the same `unsafe_map`. Build it ONCE; do not re-search raw-pointer, transmute, `as`-cast, or enum patterns per pass. Reuse the URAPI set across UAF, double-free, invalid-free, and BOF in the **memory-safety** cluster too — those finders may `Read` `unsafe_map` notes via the worker's scratch findings, but the **memory-safety** cluster runs in a different worker, so it must rebuild its own map (cluster isolation is intentional).

### Shared rules

#### Scope

This pass is one of several Rust review passes over the target files below (the review clusters, and for key material the zeroization and constant-time passes); the others run separately over the same files. The text above calls this pass's reviewer a worker, and says a judge (dedup, fp+severity) decides later: here that is the revalidation pass, which merges duplicates and gives the verdict and severity. File findings only in the target files; read anything else in the repository (callers, `Cargo.toml`, build settings, wrappers) to verify reachability and mitigations.

The capability flags the text names describe the target file's crate: `has_unsafe` (it has `unsafe` blocks, functions, impls or traits), `has_ffi` (`extern` blocks or functions, `#[repr(C)]`, C strings, `libc`), `has_concurrency` (threads, locks, atomics, `static mut`, shared memory, signal handlers), `has_async` (`async`, `.await`, an async runtime), `has_packed_repr` (`#[repr(packed)]`) and `has_fs_io` (paths and the filesystem). A pass whose heading says it requires a flag runs only if the crate has it; skip it otherwise. Honour the flags when interpreting individual patterns too: don't chase `tokio::select!` branch bias in a crate without async code, even if a pattern mentions both sync and async variants.

A `search seed:` is a pattern for the `search` tool (`path=` is its glob). Use the seeds to locate candidate sites, then read each candidate: trace data flow from an attacker-controlled source to the vulnerable sink, check mitigations, confirm reachability. A seed that returns nothing clears its pattern only if the search actually understood it; when unsure, search wider and filter by reading.

When a cluster asks for an inventory, build a real inventory before pass-specific analysis. For a consolidated cluster (its passes are all inline above), build the shared inventory once and follow its phases in order. Otherwise, run each pass below in order against the shared context you already built; do not re-derive it.

#### Threat model

`BOTH`: a remote attacker with network access only, and an unprivileged local user with a shell. Don't file findings out of scope for both (for example, one that needs root). Borderline cases stay — revalidation decides.

#### What to report

- **Report every confirmed bug regardless of its severity.** Revalidation assigns the verdict and severity; a finding dropped because "it's probably not HIGH" is lost.
- Stay inside the pass's bug class. A finding belongs under a pass only if that pass's invariant independently holds. Do not relabel the same root cause into this cluster just because it has security impact: a `get_unchecked` reading past a slice's bounds is `BOF`, not `UNINITREAD` — the slot is initialized, the index is wrong. Borderline cross-class bugs go under the most specific matching pass; revalidation merges same-location reports.
- One finding per distinct vulnerability location. If the same bug pattern appears in three functions, report three findings. Prefer fewer high-signal findings over many speculative ones — but "high-signal" means *confidence the bug exists*, not *guess at severity*.
- Verify the issue exists in the code — not theoretical. Include concrete locations and real code snippets, not paraphrases.

#### Output

Report each finding as one finding in the JSON output below.

- `title`: the enclosing function, then a one-line summary. For a whole-file or manifest finding with no enclosing function (a missing `[lints]` table, a missing `rust-version`), start with `(file-level)`.
- `vulnSlug`: the pass's bug class (`unwrap-on-untrusted`, `use-after-free`), unless the text above names another.
- `lineNumbers`: the vulnerable line; one location per finding.
- `description`: why it's a vulnerability (what invariant is broken); the code; the data flow (source, sink, validation); the reachability trace (a short call chain from entry point to sink); the impact; the mitigations checked (`// SAFETY:` comment present and accurate? `debug_assert!` upstream? sanitizer or interpreter coverage on this path? lint attributes in effect? bypassable?). For a file-level finding with no attacker-controlled data flow, say so instead of a trace.
- `recommendation`: how to fix.
- `confidence`: `high`, `medium` or `low`.

#### Rationalizations to reject

- "Code path is unreachable" → prove it with a caller trace; otherwise report.
- "The borrow checker proves this is safe" → the borrow checker proves no aliasing in safe code; it says nothing about `unsafe { }` blocks, FFI, atomic sequencing, or panic reachability.
- "There's a `// SAFETY:` comment" → verify the invariant the comment names is actually upheld at every caller; pro-forma `// SAFETY: yes` is a smell, not a proof.
- "`unwrap()` is fine, the input is validated upstream" → verify the validation exists and is reachable from every entry point.
- "Only panics, not memory-unsafe" → on a server, panic = DoS; for a remote attacker, file it.
- "Only called from one thread" → trait bounds, `Send`/`Sync` impls, and future refactors change that quickly.
- "Environment is trusted" → env vars are attacker-controlled for an unprivileged local user.
- "`mem::transmute` is fine because types are the same size" → size equality is necessary but not sufficient; alignment, validity invariants (`NonNull`, `bool`, enum discriminants), and provenance still matter.
- "Too complex to exploit" → report anyway; revalidation decides.

## Target Files

- **src/sample.rs**
    - [auth-bypass] L3: sample hit

## Investigation Instructions

For each file:
1. **Read the file fully** using the read_file tool
2. **Trace data flows** — where does input come from? Is it user-controlled?
3. **Follow imports** — read related files (middleware, utils, shared libs) to understand the full picture
4. **Check for mitigations** — is there sanitization, validation, auth middleware, or framework protection?
5. **Think broadly** — look for issues beyond what the scanner flagged. The scanner only finds surface patterns; you should reason about logic bugs, race conditions, missing checks, etc.

## Output Format

After your investigation, output a JSON block with your findings for EACH file. Use this exact format:

```json
[
  {
    "filePath": "relative/path/to/file.ts",
    "findings": [
      {
        "severity": "CRITICAL|HIGH|MEDIUM|HIGH_BUG|BUG",
        "vulnSlug": "the-vuln-slug-or-other",
        "title": "Brief title of the issue",
        "description": "Detailed description of the vulnerability, the attack scenario, and evidence from the code",
        "lineNumbers": [10, 15],
        "recommendation": "How to fix this vulnerability",
        "confidence": "high|medium|low"
      }
    ]
  }
]
```

**Severity levels:**
- **CRITICAL / HIGH / MEDIUM** — security vulnerabilities (exploitable by an attacker)
- **HIGH_BUG** — major non-security bugs that could cause data loss, corruption, outages, or seriously broken behavior
- **BUG** — notable non-security bugs (logic errors, race conditions, resource leaks) that don't rise to HIGH_BUG

**vulnSlug** can be any of the known categories OR a custom slug for issues not covered by the scanner. Use `"other"` as the slug prefix for novel findings (e.g., `"other-race-condition"`, `"other-logic-bug"`, `"other-info-disclosure"`).

If a file has no real vulnerabilities after thorough investigation, include it with an empty findings array.