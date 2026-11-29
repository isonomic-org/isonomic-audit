1. **Closure→C call:** Rust closure (`|...| { ... }`, `Box::new(|...| ...)`, `Box<dyn Fn(...)>`) converted to a function-pointer-typed argument of an `extern "C" fn(..)` or registered through a `*mut c_void` + trampoline pattern (`extern "C" fn trampoline(... user_data: *mut c_void)`).
2. **For the panic hazard, no `catch_unwind` guard:** the trampoline (or the closure body itself if directly `extern "C"`) does not wrap the call in `std::panic::catch_unwind` and convert the result to an error code / safe-default return. (This gate scopes the *panic* sub-case only — the capture-UAF and leak derivatives in gate 3 are independent of `catch_unwind` and are filed regardless of whether a guard exists.)
3. **A hazard is present — at least one of:** *(panic)* the closure body calls into Rust code that *can* panic — `unwrap`/`expect`/indexing/`assert!`/arithmetic on untrusted inputs/allocations (the unwind-across-FFI hazard); *(capture-UAF, derivative (a))* the closure captures `&'a T` references whose lifetime the C side can outlive; or *(leak, derivative (b))* a `Box<dyn Fn*>` is `into_raw`'d / handed over as user-data with no paired `from_raw` on a deregister path. If the body is provably panic-free (`no_std` arithmetic in `wrapping_*` form, no allocs, no `unwrap`/`expect`/indexing/`assert!`) **and** neither derivative (a) nor (b) applies, do not file. Do not assign or lower a severity yourself — that is the fp+severity judge's job; your decision here is file / don't-file on whether any of these hazards is reachable.

**FPs to reject:**

- Trampoline already uses `catch_unwind` and converts to a C-friendly error code.
- The trampoline body is provably panic-free (gate 3 already covers this), or the callback runs in a non-server / non-DoS-relevant context. (Note: `#[unwind(abort)]` is **not** a valid guard — that attribute was removed years ago and does not compile. And `-C panic=abort` is **not** a mitigation: under it a panic in the callback still aborts the whole process — the same DoS the bug shape warns about — and `catch_unwind` becomes a no-op.)
- The callback is registered for `signal()` and the issue is signal-safety (covered by `REENTRANT`).

**Search patterns:**

```
extern\s+"C"\s*\{
\bextern\s+"(C|C-unwind|system)"\s*fn\b
\bBox::into_raw\b
\bdyn\s+Fn(Once|Mut)?\b
catch_unwind
```

The first pattern matches only the `extern "C" {` block opener — the `search` tool is line-oriented, so a body-spanning `extern "C" \{[^}]*fn...fn...\)` cannot match a multi-line block; read the located block to enumerate its function-pointer callback params instead.

For each hit, find the trampoline and check for `catch_unwind`.

**Patch:** wrap the closure body inside the `extern "C"` trampoline with `std::panic::catch_unwind(AssertUnwindSafe(|| { ... }))` and translate `Err` to a C error code (or to the C library's documented failure return). For `Box<dyn FnMut>` user-data, ensure the deregister path calls `Box::from_raw` exactly once.

#### Pass: dyn-trait-ffi (DYNFFI)

**Finding ID Prefix:** `DYNFFI`.

**Bug shape:** `&dyn Trait`, `&mut dyn Trait`, `*const dyn Trait`, `*mut dyn Trait`, and `Box<dyn Trait>` are **fat pointers** — two-word values containing a data pointer and a vtable pointer. The layout of this pair is not part of Rust's ABI guarantees: it is `#[repr(Rust)]`, can change between compiler versions, can change between toolchain builds with different vtable optimizations, and cannot be reconstructed on the C side. Passing a fat pointer through `extern "C" fn` or storing one in a `#[repr(C)]` struct that crosses FFI is unsound.

The same applies to `&[T]` / `&mut [T]` / `&str` (also fat pointers — `(data, len)`), but those are usually flagged by ABI-mismatch tooling; this finder focuses on `dyn` specifically because it is the layout most likely to silently change.

**Verification gates (ALL must pass):**

1. **`dyn` at FFI boundary:** an `extern "C" fn` signature, a `#[repr(C)]` struct field, or an FFI-bound trait object — `&dyn Trait`, `&mut dyn Trait`, `*const dyn Trait`, `*mut dyn Trait`, `Box<dyn Trait>`, `Arc<dyn Trait>`, `Rc<dyn Trait>` — appears as parameter, return, or field.
2. **Crosses the boundary:** the fat pointer is the in-Rust representation of a value handed to or received from C (look for `extern "C" {` blocks declaring the function, or `#[no_mangle] pub extern "C" fn`).
3. **Not an opaque-pointer pattern:** the value is *not* a `*mut c_void` plus a vtable struct passed separately (which is the sound idiom — covered as the correct pattern, not flagged).

**FPs to reject:**

- `*mut c_void` paired with a `#[repr(C)]` `Vtable` struct holding function pointers — sound pattern.
- Internal trait objects inside the Rust side, not exposed in `extern "C"` signatures.
- C-side opaque handle (`*mut OpaqueT`) that just happens to point at a Rust trait object — sound *if* C only ever passes it back to Rust.

**Search patterns:**

```
extern\s+"C"\s*\{
\bextern\s+"C"\s*fn\b[^{]*\bdyn\b
#\[repr\([^]]*\bC\b
\bBox<\s*dyn\s+\w
\bdyn\s+\w
```

The `search` tool is line-oriented, so a body-spanning `extern\s+"C"\s*\{[^}]*\bdyn\b` or `#\[repr\(C\)\][\s\S]{0,200}\bdyn\b` does **not** match across a multi-line `extern` block or struct definition (the `{` / attribute and the `dyn` land on different lines). Match the `extern "C" {` / `#[repr(C)]` opener and **read** the block to enumerate its `dyn`-typed parameters, returns, and fields.

**Patch:** replace `&dyn Trait` with a `*mut c_void` + `#[repr(C)] struct Vtable { f1: extern "C" fn(...), ... }` pair; or with a single concrete `#[repr(C)]` struct type when the trait has one implementation worth exposing. Document the layout contract in a `// SAFETY:` comment.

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