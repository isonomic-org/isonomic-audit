**Patch:** wrap the region in `UnsafeCell<MaybeUninit<T>>` and access it exclusively through atomic primitives with documented orderings AND an inter-process lock or lock-free protocol; add a `// SAFETY:` comment naming the peer process. For pure data exchange, prefer message-passing IPC (Unix socket, pipe) over shared memory.

#### Pass: static-mut-race (STATICMUT), requires `has_unsafe`

**Finding ID Prefix:** `STATICMUT`.

**Bug shape:** `static mut` is a single process-wide alias with no borrow-checker protection, so any concurrent read/write without a `Mutex`/`RwLock`/`Atomic*`/`Once` (or other documented happens-before) is a data race and immediate UB. This includes raw-pointer access via `&raw mut` / `addr_of_mut!` / `ptr::read` / `ptr::write` that never forms a reference. Rust 2024's `static_mut_refs` lint (`deny` by default) only blocks `&FOO` / `&mut FOO` (including autoref from method calls); it does not make raw or direct `unsafe` access sound.

**Verification gates (ALL must pass):**

1. **`static mut` site:** `static mut <NAME>: <T> = ...` in scope (including inside nested items).
2. **Read or write access:** direct assignment/read in `unsafe`, `*(&raw mut NAME)`, `addr_of_mut!(NAME)` + deref, or `ptr::read`/`ptr::write`/`copy` targeting the static's address. Do not require a `&T`/`&mut T` — those are usually `static_mut_refs` violations in 2024.
3. **No synchronization on the access path:** not mediated by `Atomic*::{load,store,fetch_*}` with documented orderings; not behind `Mutex`/`RwLock`/`spin::Mutex` on an **immutable** static; not gated by `Once` / `OnceLock::get_or_init` so all mutating paths happen-before publication; no `// SAFETY:` naming an external happens-before.
4. **Concurrent reachability:** at least one other context can touch the same static without ordering — `thread::spawn`, `tokio::spawn` / runtime workers, `rayon`, thread pools, `#[no_mangle]` / `extern "C"` callbacks from other threads, or signal handlers.

**FPs to reject:**

- `static mut` is only written during `main` before any thread/task spawns and never touched afterward (prove from call graph).
- All post-init access goes through an **immutable** static wrapping `Mutex`/`Atomic*`/`OnceLock` (the `static mut` is dead code — suggest deleting, do not file).
- Access is confined to one OS thread by API contract **and** a `// SAFETY:` names the invariant.
- `#[allow(static_mut_refs)]` with a `// SAFETY:` documenting real synchronization; still file if it does not explain happens-before against every other accessor.

**Search patterns:**

```
\bstatic\s+mut\b
&raw\s+(const|mut)\s+|addr_of_mut!
ptr::(read|write|copy|swap)(_nonoverlapping)?
\b(Atomic\w+|Mutex|RwLock|OnceLock|LazyLock|Once)\b
thread::spawn|tokio::spawn|rayon::spawn|extern\s+"C"
```

For each `static mut` hit, enumerate all access sites and check gates.

**Patch:** replace `static mut` with an immutable `static NAME: AtomicT` / `Mutex<T>` / `OnceLock<T>` (use `fetch_add` for counters). If low-level access is required, use `&raw mut` only while holding a lock, with a `// SAFETY:` naming the lock and every concurrent accessor.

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