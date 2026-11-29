**Bug shape (from research):** `ptr::read` creates a bitwise copy WITHOUT moving the source. If the type owns heap memory (`String`, `Vec`, `Box`, `Rc`, custom `Drop`), the runtime now has two owners. When both go out of scope, the destructor runs twice on the same allocation.

**Verification gates (ALL must pass):**

1. **Duplication site:** `ptr::read`, `ptr::read_unaligned`, or `ptr::read_volatile` on a value.
2. **Owning type:** the read type contains heap allocations OR implements a non-trivial `Drop`.
3. **No suppression:** neither the original nor the duplicate is passed to `mem::forget`, wrapped in `ManuallyDrop`, or otherwise neutralized before falling out of scope.
4. **Both reachable Drop:** both variables actually reach a Drop point on a feasible control-flow path.

**FPs to reject:**

- Type is `Copy` — `ptr::read` is semantically a copy, not a duplication issue.
- Original is in uninitialized memory (`MaybeUninit`) — no original Drop to fire.
- Source is overwritten via `ptr::write` immediately after the read.

**Search patterns:**

```
ptr::read(_unaligned|_volatile)?\s*\(
\.read(_unaligned|_volatile)?\s*\(\s*\)
mem::forget\b
ManuallyDrop::
```

The second pattern catches the idiomatic raw-pointer **method** form `p.read()` / `p.read_unaligned()`, which the `ptr::read(...)` free-function pattern misses (verify each hit is a raw-pointer read, not `io::Read`).

**Patch:** wrap the duplicate in `ManuallyDrop::new(...)`, or call `mem::forget(original)` after the read.

#### Pass: buffer-overflow-unsafe (BOF)

**Finding ID Prefix:** `BOF`.

**Bug shape (from research):** 17/21 production Rust buffer overflows fit this shape — safe code computes an offset/size/index, then passes it into `get_unchecked(_mut)`, `copy_nonoverlapping`, `ptr::write`, or a raw-pointer `.offset()`/`.add()`/`.sub()` method call. The unsafe block trusts the safe boundary; the safe arithmetic is wrong. (`offset`/`add`/`sub` are **methods** on raw pointers, not `ptr::` free functions.)

**Verification gates:**

1. **Unchecked sink:** the unsafe block contains one of `get_unchecked(_mut)`, `copy_nonoverlapping`, `ptr::write`, or a raw-pointer `.offset()`/`.add()`/`.sub()` method call.
2. **Index from safe code:** the offset / index / size parameter is computed in safe Rust.
3. **No sound bounds proof:** the safe arithmetic does NOT prove `index < len()` of the slice/Vec the unsafe op indexes — the `get_unchecked` family's safety contract is `index < len`, **not** capacity (indices in `len..capacity` are uninitialized and reading them is UB; `&[T]` has no `capacity()` at all). Account for `usize` overflow, `as` truncation, and signed/unsigned mixing in that proof.
4. **Attacker reachability:** the safe input flows from a `pub fn` or trait-impl method invokable by an attacker (file the URAPI in cross-cluster references but the finding location is the unsafe block).

**FPs:**

- Index is a hardcoded constant statically less than the indexed slice/array's **length** (for a fixed-size `[T; N]`, `len == N`, so a constant `< N` is safe). A constant that is `< capacity` but `>= len` is **not** an FP — `len..capacity` is uninitialized (see gate 3 and the `.capacity()` note below).
- Bounds check uses `checked_*` / `saturating_*` arithmetic AND is compared against `.len()` of the same slice/Vec the unsafe op indexes. (A guard against `.capacity()` is **not** an FP — it admits uninitialized `len..capacity` indices, so REPORT it.)
- Caller is private (`fn`, not `pub fn`, no exposed trait impl) and all internal callsites pass safe constants.

**Search patterns:**

```
\bget_unchecked(_mut)?\s*\(
copy_nonoverlapping\s*\(
ptr::write\s*\(|\.(offset|add|sub)\s*\(
\bas\s+(usize|u32|u16|u8|i32|isize)
```

**Patch:** replace `get_unchecked(i)` with `.get(i)` (returns `Option`), or validate `i < <indexed slice>.len()` with `checked_*` arithmetic before the unsafe block. `capacity` is the wrong bound for the `get_unchecked` family — only the spare-capacity write pattern (`len..capacity` before `set_len`) involves capacity, and only once those slots are initialized.

#### Pass: union-ub (UNIONUB)

**Finding ID Prefix:** `UNIONUB`.

**Bug shape:** Rust `union` types are bitwise overlays. Reading a field other than the most recently written one returns the bit pattern of the active variant *reinterpreted* as the read type — UB if the bits do not form a valid value of that type (e.g., reading a `&T` field after writing a `u64` produces a possibly-dangling reference). A secondary shape: taking a reference to one union field while another holds an owned value extends the owned value's lifetime in ways the borrow checker cannot reason about, producing aliasing UB.

**Verification gates (ALL must pass):**

1. **Union declared:** `union <Name> { ... }` in the scope. `#[repr(C)]` does **not** exempt a union — it fixes field *layout*, not field *validity*. Reading an inactive field whose type carries validity invariants (`&T`, `&mut T`, `NonNull`, `bool`, `char`, a niche-optimized enum) is UB regardless of `repr`, and `REPRC` (which only audits *struct* layout reprs) will never catch it. Let gate 4 below — the read field's type — be the discriminator; a `#[repr(C)]` union read only as `u8`/`[u8; N]`/`MaybeUninit` bytes is correctly cleared there and by the FP list.
2. **Read site inside `unsafe { }`:** field access `u.field` on a union value (Rust forces this inside `unsafe`).
3. **No matching write proof:** the most recent statement that fully assigns `u` (e.g., `u = U { other: ... }`, `u.field = ...`, `ptr::write(&raw mut u, ...)`) wrote a *different* field than the one now being read. Heuristic for grep-driven review without full dominator analysis: if the immediately preceding statement in the same block is not an assignment to the *same* field being read, OR the read is reached across a function boundary (the union is a struct field or function argument), flag the site and request reviewer confirmation rather than skipping.
4. **Read type has validity invariants:** the field type is a reference (`&T`, `&mut T`), `NonNull<T>`, `bool`, `char`, an enum with niche optimization, or a `#[repr(Rust)]` struct/enum. Skip if the read field is `u8`/`[u8; N]`/`MaybeUninit<T>` — any bit pattern is valid.

For the lifetime-extension variant: a `&u.a` or `&mut u.b` is taken while another field `u.c` holds an owned `Drop` value, and the reference is used (read/passed) past a point where `u` is reassigned or goes out of scope.

**FPs to reject:**

- Union accessed only through `MaybeUninit::write`/`assume_init` discipline equivalent to a tagged-union state machine documented in a `// SAFETY:` comment that names the active variant.
- C-FFI struct unions where only `u8`/`MaybeUninit` payloads are read.
- Test-only `#[cfg(test)]` modules.

**Search patterns:**

```
\bunion\s+\w+\b
```

This pre-filter has known false hits: `.union(`/`::union(` method calls (e.g., `HashSet::union`), and `union` used as a non-reserved identifier. Reject those at inspection time. Then for each *real* union declaration, grep its type name to find construction and field-access sites, and check gates per-site.

**Patch:** replace the union with an `enum` if the tag is statically known; or use `ManuallyDrop<T>` fields and document the active-variant invariant with a `// SAFETY:` comment naming the responsible writer at each read site; or, when the access truly is reinterpretation, use `MaybeUninit::<T>::assume_init` only after a proof that the bytes form a valid `T`.

#### Pass: panic-unwind-unsafe (PANICUNWIND)

**Finding ID Prefix:** `PANICUNWIND`.

**Bug shape:** A safe-facing type owns buffer state (`len`, `capacity`, initialized element count) updated through `unsafe` (`ptr::write`, `drop_in_place`, manual grow). A panic during the mutation body unwinds while the invariants still describe the *pre-mutation* layout. A later `Drop`, `clear`, `into_iter` drop, or retry of the same method revisits already-freed slots, causing double-free (CWE-415) or UAF (CWE-416). The canonical fix commits `len` before the drop loop or guards the unwind; see Patch.

**Verification gates (ALL must pass):**

1. **Unsafe container:** custom `Vec`-like / growable buffer / `clear` / `push` / `insert` / iterator `Drop` with `unsafe { }` touching element storage (not merely wrapping `std::vec::Vec` without custom drop loops).
2. **Panic point before invariant commit:** between the last durable metadata update (`set_len`, `self.len =`, `capacity =`) and the end of the operation, a step can unwind — `drop_in_place`, `Drop` of moved values, allocation (`reserve`, `grow`, `alloc`), fallible `Clone`, indexing, or `.unwrap()` on the mutation path.
3. **Late metadata update:** `len` / initialized count / "logical empty" flag is updated **after** that panic point (e.g., `for i in 0..len { drop_in_place(...); }` then `self.len = 0`; or `self.len += 1` before `ptr::write` completes).
4. **Second free reachable:** another `Drop` / `clear` / partial consume on the same value can run after a caught panic (`catch_unwind`) or during unwind (same-function retry, `Drop` on `self`, closure epilogue).

**FPs to reject:**

- `len` / capacity / guard state is committed **before** any panic-prone step (e.g. `let len = self.len; self.len = 0;` then drop loop).
- `ManuallyDrop`, `mem::forget`, or `ptr::read` + `forget` removes the second `Drop` path.
- Operation is provably panic-free (only `Copy` types, no custom `Drop`, no allocation).
- Entire mutation runs under `abort` (no unwinding) — note in narrative, do not file as memory corruption.
- Covered by `CLOSUREPANIC` (user `Fn` between two `ptr::read`/`write` pairs) or `DROPPANIC` (panic inside `impl Drop` itself, not container bookkeeping).

**Search patterns:**

```
drop_in_place
\bself\.len\s*=
set_len\s*\(
\bfor\s+\w+\s+in\s+0\.\.(\w+\.)?len
\.clear\s*\(
into_iter|IntoIter
catch_unwind
```

**Patch:** commit `len = 0` (or the target length) before dropping; wrap the panic-prone tail in `scopeguard::guard` / a private `DropGuard` that restores or zeroes `len` on unwind; or delegate storage to `std::vec::Vec` when custom drop loops are unnecessary.

Distinct from `UAF` (raw pointer outlives source `Drop`) and `DFREE` (`ptr::read` duplicates ownership without a panic): `PANICUNWIND` requires **stale container metadata across unwind**, not a dangling pointer or bitwise duplicate alone.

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