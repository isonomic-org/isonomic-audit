**Why it matters:** stack overflow is uncatchable — `catch_unwind` does **not** trap it. The **entire process** aborts (a stack overflow in any thread aborts the whole process via the runtime's SIGSEGV handler — never just the offending thread), regardless of `panic` strategy. `serde_json` enforces a 128-deep recursion limit on **parse**, but **no** symmetric limit exists on `Serialize`/`Debug`/`Display`. A deep value therefore reaches a formatting sink only when a parse cap did **not** bound it: a value decoded by a codec with no default limit (`bincode`, `postcard`), a value decoded by a codec whose default recursion limit was raised/disabled (`serde_json::Deserializer::disable_recursion_limit()`, `ron::Options::without_recursion_limit`, `toml`'s `unbounded` feature — note `serde_json`/`serde_yaml`/`toml`/`ron`/`ciborium` all default-cap at ~128/128/~80/128/256), or a value built programmatically (repeated `push`/`clone`). A value parsed by *default* `serde_json` is ≤128 deep — too shallow to overflow on re-emit — so the format-side hazard does **not** apply to it (see `RECURSEDES` for the parse-side cap). Error chains (`anyhow`, `eyre`, `thiserror` with `#[source]`) compound the risk: a Display of one error transitively formats every wrapped cause.

**FPs (reject):**

- The type is recursive in definition but the codebase provably bounds depth at construction (e.g., a parser that rejects depth > N before insertion, *and* the same type is not constructed by any other path).
- The formatting site is statically unreachable from untrusted input (constants, build-script-time values, `#[cfg(test)]`).
- A hand-written `impl Debug`/`impl Display` already implements depth limiting (read the body — recursion guarded by an explicit counter or `f.precision()`).
- The recursive field is behind a `Lazy`/`OnceCell` populated only from trusted config.

**Patch:**

- Wrap the sink in a truncating display: implement `Debug` manually with a depth counter that bails to `…` past a threshold, or pass through a `Truncated<&T, N>` newtype that does the same.
- For `serde_json`/etc. re-emission of untrusted values, route through `serde_stacker::Serializer` (grows heap-allocated stack frames) or precompute a depth check and refuse > N.
- For log lines, drop `{:?}` of recursive values and emit shape summaries (`len`, `kind`, top-level keys) instead of the full structure.
- For error chains, render with `anyhow::Chain` / explicit iteration rather than nested `Display` recursion.

#### Pass: recursive-drop-stack-overflow (RECURSEDROP)

**Finding ID Prefix:** `RECURSEDROP`.

**Gates:**

1. Type `T` is in `rec_map` from Phase A — recursive via `Box<Self>`, `Option<Box<Self>>`, `Vec<Self>`, `HashMap<_, Self>`, or equivalent. Recursive *enums* with a `Box<Self>` variant (linked-list / cons-cell / AST shape) are the canonical case.
2. `T` does **not** have a hand-written `impl Drop` that performs **iterative** teardown of the recursive chain. The default derived/elided `Drop` recurses one frame per node.
3. `T` is reachable from an untrusted source (Phase B) — direct deserialization, programmatic construction in a loop fed by request data, or accumulation across requests.
4. The path producing `T` does not itself cap depth before storage (e.g., parser-side depth limit applies on insert).

**Why it matters:** dropping a `Box<Node>`-chained list of depth `N` consumes `N` stack frames *after* the function returns. The overflow happens at `}` — frequently at the end of a request handler, far from any visible recursion in source. Stack overflow is **not** catchable: `catch_unwind` does not trap it, and `panic = "unwind"` does not help. A single oversized request — even one that was rejected and returned an error — can crash the process during cleanup. This is the canonical Rust footgun (`rust-lang/rust#58068`, "Recursive Drop causes stack overflow even for object trees", still open).

**FPs (reject):**

- `T` has a manual `impl Drop` that converts the recursive chain into an iterative walk (typical pattern: take ownership of children into a `Vec` worklist, drop in a loop). Verify by reading the body.
- `T` is bounded at construction by a depth cap that is enforced on **every** path that builds `T` (not just the parser). Note: caps on `serde_json::Value` deserialization (128) do **not** translate to caps on user types built from `Value`.
- Recursion is "wide but shallow" by construction (e.g., a `Vec<Self>` where vector length is large but nesting depth is statically `O(1)`).
- The type is only constructed in `#[cfg(test)]`.

**Patch:**

Implement `Drop` manually with iterative teardown. For a linked list:

```rust
impl Drop for List {
    fn drop(&mut self) {
        let mut cur = self.head.take();
        while let Some(mut node) = cur {
            cur = node.next.take();
            // node drops here at depth 1
        }
    }
}
```

For tree/AST shapes, drain children into a `Vec` worklist and pop in a loop. Cap input depth at the trust boundary as a defense-in-depth measure even when iterative `Drop` is in place.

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