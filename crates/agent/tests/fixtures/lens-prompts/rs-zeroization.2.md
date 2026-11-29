**Why it's dangerous**: The `Debug` trait formats all fields into a string. Any logging framework, panic handler, or `dbg!()` call will print the secret bytes in plaintext. This is a common source of credential leaks in logs.

```rust
// BAD: {key:?} or panic prints the raw bytes
#[derive(Debug)]
pub struct DebugSecret {
    secret: Vec<u8>,
}
```

**Fix**: Remove `#[derive(Debug)]`. Implement `Debug` manually to show a redacted placeholder: `write!(f, "DebugSecret([REDACTED])")`.

---

##### A12 — `#[derive(Serialize)]` on Sensitive Type

**Category**: `SECRET_COPY` | **Severity**: low

**Why it's dangerous**: Serialization creates a representation of the secret in the serialization output (JSON, msgpack, etc.). If the output buffer is not itself zeroed after use, the secret bytes leak into the serialized payload.

```rust
use serde::Serialize;

// BAD: serde may write secret bytes to an uncontrolled buffer
#[derive(Serialize)]
pub struct SerializableSecret {
    secret: Vec<u8>,
}
```

**Fix**: Remove `Serialize`. If serialization is required, implement it manually to skip or encrypt sensitive fields, and ensure the output buffer is zeroed after use.

#### Section B — Dangerous API patterns

These patterns are calls to APIs that prevent or bypass zeroization. A call within about 15 lines of a sensitive name is likely a finding; elsewhere it needs review.

---

##### B1 — `mem::forget(secret)`

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: critical

**Why it's dangerous**: `mem::forget` leaks the value without running its destructor. If the type has a `Drop` impl that calls `zeroize`, `mem::forget` bypasses it entirely. The heap allocation is leaked and never zeroed.

```rust
use std::mem;

struct SecretKey(Vec<u8>);
impl Drop for SecretKey { fn drop(&mut self) { self.0.zeroize(); } }

fn bad(key: SecretKey) {
    // BAD: Drop is never called — bytes leak forever
    mem::forget(key);
}
```

**Fix**: Never call `mem::forget` on values containing secrets. Use explicit zeroing before consuming the value if early release is needed.

---

##### B2 — `ManuallyDrop::new(secret)` Call

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: critical

**Why it's dangerous**: Wrapping a value in `ManuallyDrop` suppresses its destructor. The secret bytes will not be zeroed when the `ManuallyDrop` wrapper is dropped unless `ManuallyDrop::drop()` is called explicitly.

```rust
use std::mem::ManuallyDrop;

struct SecretKey(Vec<u8>);
impl Drop for SecretKey { fn drop(&mut self) { self.0.zeroize(); } }

fn bad(key: SecretKey) {
    // BAD: Drop never runs for the inner SecretKey
    let _md = ManuallyDrop::new(key);
}
```

**Fix**: If `ManuallyDrop` is required for FFI or unsafe code, explicitly call `key.zeroize()` before passing into `ManuallyDrop::new`, or ensure the surrounding code calls `ManuallyDrop::drop()`.

---

##### B3 — `Box::leak(secret)`

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: critical

**Why it's dangerous**: `Box::leak` produces a `'static` reference by preventing the `Box` from ever being dropped. The secret allocation persists for the entire program lifetime and is never zeroed.

```rust
struct SecretKey(Vec<u8>);

fn bad(key: SecretKey) -> &'static SecretKey {
    // BAD: key is never dropped or zeroed
    Box::leak(Box::new(key))
}
```

**Fix**: Avoid `Box::leak` for secrets. Use `Arc<SecretKey>` with proper `Drop` if shared ownership is needed, ensuring the last reference is dropped before program exit.

---

##### B4 — `mem::uninitialized()`

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: critical

**Why it's dangerous**: `mem::uninitialized` returns memory with undefined contents — which in practice means prior stack or heap bytes are exposed as the return value. It is unsound (deprecated since Rust 1.39) and may expose sensitive data from prior use of that memory region.

```rust
use std::mem;

struct SecretKey([u8; 32]);

unsafe fn bad() -> SecretKey {
    // BAD: may return bytes from prior sensitive allocations
    mem::uninitialized()
}
```

**Fix**: Use `MaybeUninit<T>::zeroed().assume_init()` for zero-initialized memory, or `MaybeUninit::uninit()` only when you will fully initialize before reading.

---

##### B5 — `Box::into_raw(secret)`

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: high

**Why it's dangerous**: `Box::into_raw` consumes the `Box` and returns a raw pointer, preventing the destructor from running. The caller is responsible for zeroing and deallocating, but this is often forgotten.

```rust
struct SecretKey(Vec<u8>);
impl Drop for SecretKey { fn drop(&mut self) { self.0.zeroize(); } }

fn bad(key: SecretKey) -> *mut SecretKey {
    // BAD: Drop is suppressed; raw pointer escapes
    Box::into_raw(Box::new(key))
}
```

**Fix**: If raw pointer access is required for FFI, zero the value before converting: call `key.zeroize()` (if applicable), then use `Box::into_raw`. Document the requirement for the caller to `Box::from_raw` and drop the value.

---

##### B6 — `ptr::write_bytes` Without Volatile

**Category**: `OPTIMIZED_AWAY_ZEROIZE` | **Severity**: high

**Why it's dangerous**: `ptr::write_bytes` is a non-volatile write. The compiler's dead-store elimination pass can and will remove it if the memory is not read afterwards. Use of this function as a zeroization primitive is unreliable at optimization levels O1 and above.

```rust
use std::ptr;

struct SecretKey([u8; 32]);

fn wipe(key: &mut SecretKey) {
    // BAD: may be eliminated by DSE at -O1/-O2
    unsafe { ptr::write_bytes(key as *mut SecretKey, 0, 1); }
}
```

**Fix**: Use `zeroize::Zeroize` (which uses volatile writes internally) or add `std::sync::atomic::compiler_fence(Ordering::SeqCst)` after the write.

---

##### B7 — `mem::transmute::<SensitiveType, _>`

**Category**: `SECRET_COPY` | **Severity**: high

**Why it's dangerous**: `mem::transmute` performs a bitwise copy of the value into the target type. If the target type does not implement `ZeroizeOnDrop`, the transmuted copy is a secret that will never be zeroed.

```rust
use std::mem;

struct SecretKey([u8; 32]);
impl Drop for SecretKey { fn drop(&mut self) { /* zeroize */ } }

fn bad(key: SecretKey) -> [u8; 32] {
    // BAD: bytes escape into a plain array with no zeroing
    unsafe { mem::transmute::<SecretKey, [u8; 32]>(key) }
}
```

**Fix**: Avoid transmuting sensitive types. If raw byte access is needed, use `as_ref()` or slice operations that keep the secret in a `Zeroizing<>` wrapper.

---

##### B8 — `mem::take(&mut sensitive)`

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: medium

**Why it's dangerous**: `mem::take` replaces the target with `Default::default()`, which for `Vec<u8>` is an empty `Vec` — not a zeroed one. The taken value is returned to the caller, which may not zero it. The original location now contains the default value without evidence of the prior secret.

```rust
use std::mem;

struct SecretKey(Vec<u8>);

fn bad(key: &mut SecretKey) -> Vec<u8> {
    // BAD: original bytes copied out; neither location is zeroed
    mem::take(&mut key.0)
}
```

**Fix**: Call `self.key.zeroize()` before using `mem::take`, or use a wrapper that zeroes on `Default`. Ensure the returned value is also properly zeroed after use.

---

##### B9 — `slice::from_raw_parts` Over Secret Buffer

**Category**: `SECRET_COPY` | **Severity**: medium

**Why it's dangerous**: Creating a slice alias over a secret buffer using raw pointers bypasses Rust's ownership and lifetime tracking. The resulting slice can be passed to functions that copy the bytes or retain a reference beyond the owning struct's lifetime.

```rust
struct SecretKey([u8; 32]);

fn bad(key: &SecretKey) -> &[u8] {
    // BAD: aliased reference — bytes may escape or be copied by caller
    unsafe { std::slice::from_raw_parts(key.0.as_ptr(), 32) }
}
```

**Fix**: Use safe slice references (`key.0.as_ref()` or `&key.0[..]`) which are subject to normal lifetime rules. Avoid unsafe aliasing of secret memory.

---

##### B10 — `async fn` with Secret Local Across `.await`

**Category**: `NOT_ON_ALL_PATHS` | **Severity**: high

**Why it's dangerous**: Rust async functions compile to state machines. Any local variable live across an `.await` point is stored in the generated `Future` struct, which resides in heap memory. If the `Future` is cancelled (dropped mid-poll), the state machine drops without running the normal destructor sequence, leaving the secret in heap memory.

```rust
async fn bad() {
    let secret_key = SecretKey([0u8; 32]);  // stored in Future state machine
    some_async_op().await;  // secret_key is live here
    drop(secret_key);       // may never reach here if Future is cancelled
}
```

**Fix**: Zero the secret before every `.await` point: call `secret_key.zeroize()` before `.await`, or use `Zeroizing<>` wrapper (which zeroes on drop). Alternatively, place the secret in a separate non-async function scope.

---

#### Section D — Patterns no automated check covers

No automated check detects these patterns, so read for them. Each entry explains the hazard.

---

##### D1 — `Arc<SensitiveType>` / `Rc<SensitiveType>` Deferred Drop

**Category**: `NOT_ON_ALL_PATHS` | **Gap type**: inter-procedural alias/ownership analysis

**Why it's dangerous**: `Drop`/`ZeroizeOnDrop` only runs when the *last* reference is dropped. Any clone of an `Arc<SecretKey>` holds the bytes alive and unzeroed until the reference count reaches zero. If an Arc clone escapes a security boundary (e.g., is passed to a background task), the secret persists until that task completes.

```rust
use std::sync::Arc;

let key = Arc::new(SecretKey::new());  // ZeroizeOnDrop
let clone = Arc::clone(&key);         // reference count = 2
pass_to_background_task(clone);       // may live arbitrarily long
drop(key);                            // count = 1, NOT dropped here
// secret stays in heap until background task finishes
```

---

##### D2 — `#[repr(C)]` Struct Padding Bytes Not Zeroed

**Category**: `PARTIAL_WIPE` | **Gap type**: struct layout analysis

**Why it's dangerous**: `zeroize()` on a `#[repr(C)]` struct zeros all *declared* fields, but the Rust compiler may insert alignment padding between or after fields. `Zeroize` does not touch padding bytes. An attacker with heap inspection capabilities may recover the secret from pad regions.

```rust
#[repr(C)]
struct MixedSecret {
    flag: u8,      // 1 byte
    // 7 bytes padding here (for alignment of `key`)
    key: [u8; 32],
}
// zeroize() zeros flag and key but NOT the 7 padding bytes
```

---

##### D3 — `static` / `LazyLock<SensitiveType>` Secret Never Dropped

**Category**: `MISSING_SOURCE_ZEROIZE` | **Gap type**: static item analysis

**Why it's dangerous**: Rust does not call `Drop` on `static` variables at program exit. A `static KEY: LazyLock<ApiKey>` or `static mut SEED: [u8; 32]` is never zeroed, regardless of any `ZeroizeOnDrop` impl.

```rust
use std::sync::LazyLock;

static GLOBAL_KEY: LazyLock<ApiKey> = LazyLock::new(|| ApiKey::generate());
// Drop is never called at program exit — bytes remain in memory until OS reclaim
```

---

##### D4 — `async fn` Future Cancellation: State-Machine `Drop` Lacks `ZeroizeOnDrop`

**Category**: `NOT_ON_ALL_PATHS` | **Gap type**: coroutine MIR analysis

**Why it's dangerous**: B10 covers secret locals live across `.await` / yield points. The remaining gap is *cancellation safety*: when a `Future` is dropped mid-poll (e.g., by `tokio::select!` dropping the losing branch), any secrets stored in the compiler-generated state-machine struct are freed without zeroing. The generated struct type is anonymous — not written in source.

```rust
async fn process_secret() {
    let key = SecretKey::new();     // stored in coroutine state machine
    phase_one().await;              // suspension point
    phase_two().await;              // another suspension point
    drop(key);
}

// If the Future is cancelled at phase_one().await:
//   - The coroutine struct is dropped
//   - The compiler-generated Drop for the coroutine does NOT zero `key`
//   - Unless the coroutine struct's Drop impl explicitly zeroes captured fields
```

---

##### D5 — `Cow<'_, [u8]>` or `Cow<'_, str>` Silently Cloning a Secret

**Category**: `SECRET_COPY` | **Gap type**: type-taint tracking

**Why it's dangerous**: `Cow::to_owned()`, `Cow::into_owned()`, and `Cow::Owned(...)` allocate an owned copy of the bytes with no tracking. The clone does not inherit any `ZeroizeOnDrop` guarantee. Since `Cow` can hold a reference or an owned value, and conversion between the two is implicit, secrets can be silently promoted to owned allocations.

```rust
use std::borrow::Cow;

fn process(data: Cow<'_, [u8]>) {
    let owned: Vec<u8> = data.into_owned(); // secret bytes in plain Vec
    // owned has no ZeroizeOnDrop — never zeroed
}
```

---

##### D6 — `mem::swap` Moving Secret Bytes to Non-Zeroizing Location

**Category**: `SECRET_COPY` | **Gap type**: type-aware MIR operand analysis

**Why it's dangerous**: `mem::swap(&mut secret_key, &mut output_buf)` moves the secret bytes bitwise into `output_buf`, which likely does not implement `ZeroizeOnDrop`. The original location is overwritten with `output_buf`'s prior content. The secret now lives in `output_buf` with no zeroing guarantee, while the original location no longer contains the secret (so its Drop impl zeroes the wrong data).

```rust
fn bad(key: &mut SecretKey, output: &mut Vec<u8>) {
    // BAD: key bytes moved into output (plain Vec, no ZeroizeOnDrop)
    unsafe {
        let key_bytes: &mut Vec<u8> = std::mem::transmute(key);
        std::mem::swap(key_bytes, output);
    }
    // key is now "empty" — key.drop() zeroes nothing meaningful
    // output holds the secret bytes with no zeroing guarantee
}
```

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
