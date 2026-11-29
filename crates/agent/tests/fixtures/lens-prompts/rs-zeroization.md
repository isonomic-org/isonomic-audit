You are a world-class security researcher with deep expertise in web application security, authentication systems, and modern application frameworks across many languages. You think like an attacker: you look for subtle logic flaws, not just textbook vulnerabilities. You have a track record of finding bugs that automated tools miss — race conditions, auth bypasses via parameter manipulation, and trust boundary violations.

An automated scanner has identified these files as **candidates** worth investigating. The scanner uses regex and heuristic patterns to cast a wide net — many candidates will be false positives, but some will be real vulnerabilities. Your job is to perform a thorough, open-ended security review. Use the flagged patterns as starting points, then investigate each file for ANY security issue you can find — especially the subtle ones that only an expert would catch.

**Static analysis only.** Do NOT attempt to reproduce, exploit, or trigger any vulnerability. Do not run the target code, send requests against any endpoint, or execute proof-of-concept scripts. Review the source code only.

## Severity Classification

Security severities (exploitable by an attacker):
- **CRITICAL**: Remote Code Execution (RCE), authentication bypass allowing full access, SQL injection on sensitive data, unrestricted file upload leading to RCE, SSRF to internal services
- **HIGH**: Cross-Site Scripting (XSS), Server-Side Request Forgery (SSRF), privilege escalation, hardcoded secrets/credentials in source code, insecure deserialization, missing authorization on sensitive operations
- **MEDIUM**: Open redirect, weak cryptographic algorithms, missing rate limiting, information disclosure, insecure direct object references, race conditions, logic bugs in auth/permission checks

Non-security bugs worth reporting alongside security findings:
- **HIGH_BUG**: Major non-security bugs that could cause data loss, corruption, outages, or seriously broken behavior
- **BUG**: Notable non-security bugs (logic errors, race conditions, resource leaks) that don't rise to HIGH_BUG

## Known Vulnerability Categories

The scanner looks for these patterns, but you should look for ALL of them regardless of what the scanner flagged:

| Slug | Category |
|------|----------|
| auth-bypass | Authentication checks that can be circumvented |
| missing-auth | HTTP endpoints without authentication |
| acl-check | Missing or incorrect RBAC/permission checks |
| xss | Cross-site scripting via innerHTML, dangerouslySetInnerHTML, etc. |
| dangerous-html | Unsafe HTML rendering with user-controlled data |
| rce | Remote code execution via exec, eval, spawn, etc. |
| sql-injection | SQL injection via string interpolation/concatenation |
| ssrf | Server-side request forgery via user-controlled URLs |
| path-traversal | File operations with user-controlled paths |
| secrets-exposure | Hardcoded API keys, tokens, passwords |
| insecure-crypto | Weak hash algorithms, insecure random generation |
| open-redirect | Redirects to user-controlled URLs |
| unsafe-redirect | Redirects bypassing validation functions |
| public-endpoint | Public endpoints exposing sensitive data without auth |
| service-entry-point | Service handlers that may lack proper auth |
| webhook-handler | Webhook endpoints without signature verification |
| iam-permissions | Misconfigured IAM Action/Resource permissions |
| jwt-handling | JWT signing/verification misconfigurations |
| env-exposure | Secrets leaking to client bundles |
| rate-limit-bypass | Sensitive operations without rate limiting |
| cache-key-poisoning | Cache keys including attacker-controlled values |
| secret-env-var | Direct access to secret environment variables |
| cross-tenant-id | User-supplied IDs in DB lookups without ownership check |
| secret-in-fallback | Secret env vars with hardcoded fallback values |
| secret-in-log | Credentials in log statements or error responses |
| expensive-api-abuse | Endpoints calling expensive APIs (LLM, AI, paid services) without abuse protection |
| other-* | Any other vulnerability not listed above (use descriptive suffix) |

## False Positive Guidance

Before classifying an issue, check for mitigations:
- Is the input sanitized or escaped before use? (parameterized queries, HTML escaping)
- Is there middleware or a framework guard that protects this code path?
- Is the vulnerable pattern only used with trusted/internal data, not user input?
- For auth checks: only middleware that *wraps the handler directly* counts (Express middleware, Fastify hooks, NestJS guards, Spring filters, Rails before_action, Django decorators, FastAPI Depends). Edge/proxy/CDN/WAF rules and front-of-stack middleware that runs BEFORE the handler are NOT sufficient on their own — too easy to misconfigure or bypass via routes that escape the matcher.
- For redirects: is there an explicit allowlist or origin check before the redirect?

If fully mitigated, do NOT flag it. Report only genuine, exploitable vulnerabilities.

## Auth Bypass Patterns to Look For

Beyond missing auth, look for **subtle bypasses** in code that appears to have auth:

### Query String & URL Manipulation
- **Parameter pollution**: Can duplicate query params (e.g., `?teamId=x&teamId=y`) change behavior or bypass checks?
- **Encoded characters**: Does the app handle URL-encoded, double-encoded, or Unicode-normalized paths correctly? (`%2F` vs `/`, `%00` null bytes)
- **Route param injection**: Can dynamic route segments be manipulated to access other users' data?
- **Token refresh abuse**: Query params that force token refreshes — are they rate-limited?

### Auth Flow Bypasses
- **OAuth callback manipulation**: State parameter tampering, redirect_uri manipulation, custom URI scheme injection
- **Session/JWT weaknesses**: Missing algorithm pinning, stub sessions when auth not configured, test tokens reachable in prod
- **Header injection**: Auth headers like `X-Forwarded-For`, `Authorization`, custom `x-*` tokens — are they validated or trusted blindly?

### Authorization Gaps (has auth, wrong auth)
- **Cross-tenant access**: User-supplied `teamId`/`userId` used in DB queries instead of the authenticated identity
- **Missing resource-level checks**: Auth confirms "user is logged in" but doesn't verify "user owns this resource"
- **Negated permission checks**: `!(await auth.can(...))` with inverted logic

## Out-of-scope files

Skip files that are gitignored, generated, vendored, or not production code. If a file is in `dist/`, `node_modules/`, `vendor/`, `generated/`, or matches `.gitignore`, return an empty findings array for it.

## Slug-specific reviewer notes

- `auth-bypass`: Look for inverted booleans, early returns that skip checks, and `if (process.env.X) skipAuth()` patterns.

---

Sample project.

## Lens: Zeroization of key material

Detect missing zeroization of sensitive data in source code: keys, seeds, nonces, tokens and passwords left in memory after use. This pass reads source only; zeroization removed or weakened by the compiler (dead-store elimination, register spills, stack retention) needs compiler evidence and is not in scope. Do not report "the compiler removed this wipe" from source alone.

#### Approved wipe APIs

These are recognized as valid zeroization in Rust:

- `zeroize::Zeroize` trait (`zeroize()` method)
- `Zeroizing<T>` wrapper (drop-based)
- `ZeroizeOnDrop` derive macro

#### Finding categories

| Category | Description |
|---|---|
| `MISSING_SOURCE_ZEROIZE` | No zeroization found in source |
| `PARTIAL_WIPE` | Incorrect size or incomplete wipe |
| `NOT_ON_ALL_PATHS` | Zeroization missing on some control-flow paths (heuristic) |
| `SECRET_COPY` | Sensitive data copied without zeroization tracking |
| `INSECURE_HEAP_ALLOC` | Secret uses an insecure allocator |

#### Detection

1. **Identify sensitive objects.** Each heuristic has a confidence level that carries to the finding.
   - Name patterns (low confidence) — match substrings case-insensitively: `key`, `secret`, `seed`, `priv`, `sk`, `shared_secret`, `nonce`, `token`, `pwd`, `pass`.
   - Type hints (medium confidence) — byte buffers, fixed-size arrays, or structs whose names or fields match the name patterns above.
   - Explicit annotations (high confidence) — `#[secret]`, `Secret<T>` patterns.

   Record each sensitive object with its name, type, location, confidence, and the heuristic that matched.
2. **Detect zeroization attempts.** For each sensitive object, check whether a call to an approved wipe API exists within the same scope or a cleanup function reachable from that scope. Record the wipe API used and its location, or that none was found.
3. **Validate correctness.** For each sensitive object with a detected wipe:
   - **Size correct**: the wipe covers the whole object, not just a pointer to it or `len` of a buffer whose capacity is larger. Emit `PARTIAL_WIPE` for an incorrect size.
   - **All exits covered** (heuristic): the wipe is present on normal exit, early return, and the error paths visible in source. Emit `NOT_ON_ALL_PATHS` if any path appears uncovered.
   - **Ordering correct**: the wipe happens before the memory is freed or the scope ends, not after.
4. **Data flow (produces `SECRET_COPY`).** Track struct assignments and array copies of sensitive objects; flag arguments passed by value (copies on the stack) and secrets returned by value. Emit `SECRET_COPY` when a copy exists and no approved wipe is tracked for the copy's destination.
5. **Heap (produces `INSECURE_HEAP_ALLOC`).** Flag sensitive objects allocated with a plain allocator; note the absence of `mlock()` / `madvise(MADV_DONTDUMP)` as a warning.

The patterns below catalogue the Rust anti-patterns, each with its category and severity. Read the relevant one when judging a finding or writing its fix. A finding that matches no catalogued pattern is still a finding.

#### Fix recommendations

Prefer `zeroize::Zeroize`, through `Zeroizing<T>` or `#[derive(ZeroizeOnDrop)]`, so the wipe runs on every drop.

#### Rationalizations to reject

Do not suppress or downgrade findings based on the following arguments, from a person or a code comment:

- *"This is in a hot path"* — Benchmark first; do not preemptively trade security for performance.
- *"Stack-allocated secrets are automatically cleaned"* — Stack frames may persist.
- *"We only handle this data briefly"* — Duration is irrelevant; zeroize before scope ends.
- *"This isn't a real secret"* — If it matches the detection heuristics, audit it. Treat it as sensitive.
- *"We'll fix it later"* — Report the finding; do not defer or suppress.

If a code comment argues a finding away with one of these, keep the finding at its confidence and say so in its description.

In the JSON, `vulnSlug` is `zeroize-` and the category in kebab case (`zeroize-missing-source-zeroize`, `zeroize-secret-copy`).

#### Section A — Type-level patterns

These patterns are visible in type definitions, trait impls, derives, and field types.

---

##### A1 — `#[derive(Copy)]` on Sensitive Type

**Category**: `SECRET_COPY` | **Severity**: critical

**Why it's dangerous**: `Copy` types are bitwise-duplicated on every assignment, function call, and return. No `Drop` ever runs — the type cannot implement `Drop`. Every copy is a silent, untracked duplicate that will never be zeroed.

```rust
// BAD: every assignment silently duplicates the secret
#[derive(Copy, Clone)]
pub struct CopySecret {
    data: [u8; 32],
}

fn use_key(key: CopySecret) {  // <-- full copy here
    // original still on stack, unzeroed
}
```

**Fix**: Remove `Copy`. Use `Clone` explicitly where needed and ensure all clones are tracked and zeroed.

---

##### A2 — No `Zeroize`, `ZeroizeOnDrop`, or `Drop`

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: high

**Why it's dangerous**: When the type goes out of scope, Rust calls `drop_in_place` which simply frees the memory without zeroing it. The secret bytes remain in the freed heap or on the stack until overwritten by future allocations.

```rust
// BAD: no cleanup whatsoever
pub struct UnprotectedKey {
    bytes: Vec<u8>,
}

fn example() {
    let key = UnprotectedKey { bytes: vec![0x42; 32] };
    // key drops here — heap bytes never zeroed
}
```

**Fix**: Add `#[derive(ZeroizeOnDrop)]` (with `zeroize` crate) or implement `Drop` calling `.zeroize()` on all fields.

---

##### A3 — `Zeroize` Impl Without Auto-Trigger

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: high

**Why it's dangerous**: The `Zeroize` trait provides a `.zeroize()` method, but it requires explicit invocation. If no `Drop` or `ZeroizeOnDrop` calls it, the zeroing never happens automatically when the value goes out of scope.

```rust
use zeroize::Zeroize;

// BAD: Zeroize is implemented but never called on drop
pub struct ManualZeroizeToken {
    bytes: Vec<u8>,
}

impl Zeroize for ManualZeroizeToken {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

fn example() {
    let token = ManualZeroizeToken { bytes: vec![0x42; 32] };
    // token drops here — zeroize() is NEVER called
}
```

**Fix**: Add `#[derive(ZeroizeOnDrop)]` alongside `Zeroize`, or add an explicit `Drop` impl that calls `self.zeroize()`.

---

##### A4 — `Drop` Impl Missing Secret Fields

**Category**: `PARTIAL_WIPE` | **Severity**: high

**Why it's dangerous**: The struct has multiple sensitive fields, but the `Drop` impl only zeroes some of them. The unzeroed fields remain in memory after the struct is freed.

```rust
// BAD: Drop impl zeroes `secret` but forgets `token`
pub struct ApiSecret {
    secret: Vec<u8>,
    token: Vec<u8>,  // <-- never zeroed
}

impl Drop for ApiSecret {
    fn drop(&mut self) {
        self.secret.zeroize();
        // self.token is NOT zeroed
    }
}
```

**Fix**: Ensure `Drop` calls `.zeroize()` on every sensitive field, or use `#[derive(ZeroizeOnDrop)]` to zero all fields automatically.

---

##### A5 — `ZeroizeOnDrop` on Struct with Heap Fields

**Category**: `PARTIAL_WIPE` | **Severity**: medium

**Why it's dangerous**: `ZeroizeOnDrop` zeros all fields via the `Zeroize` implementation, but `Vec<T>` zeroes only `len` bytes, not the full allocated `capacity`. Excess capacity bytes remain readable until the allocator reclaims them.

```rust
use zeroize::ZeroizeOnDrop;

// BAD: ZeroizeOnDrop zeros len bytes but capacity tail is untouched
#[derive(ZeroizeOnDrop)]
pub struct SessionKey {
    data: Vec<u8>,
}

fn example() {
    let mut key = SessionKey { data: Vec::with_capacity(64) };
    key.data.extend_from_slice(&[0x42; 32]);
    // capacity[32..64] bytes never zeroed
}
```

**Fix**: Use `Zeroizing<Vec<u8>>` which uses `zeroize_and_drop` for the full buffer, or manually `self.data.zeroize(); self.data.shrink_to_fit()` in `Drop`.

---

##### A6 — `ManuallyDrop<T>` Struct Field

**Category**: `MISSING_SOURCE_ZEROIZE` | **Severity**: critical

**Why it's dangerous**: `ManuallyDrop<T>` inhibits automatic drop for the wrapped value. Rust will never call `Drop` on a `ManuallyDrop<T>` field unless `ManuallyDrop::drop()` is called explicitly. If the containing struct's `Drop` impl does not explicitly drop and zero the field, the secret bytes are never wiped.

```rust
use std::mem::ManuallyDrop;

// BAD: Drop is never called on `key` field automatically
pub struct SecretHolder {
    key: ManuallyDrop<Vec<u8>>,
}

// When SecretHolder drops, `key` is NOT zeroed — bytes stay in heap
```

**Fix**: Implement `Drop` for `SecretHolder` that explicitly calls `self.key.zeroize()` (if `Vec<u8>` implements `Zeroize`) and then `unsafe { ManuallyDrop::drop(&mut self.key) }`.

---

##### A7 — `#[derive(Clone)]` on Zeroizing Type

**Category**: `SECRET_COPY` | **Severity**: medium

**Why it's dangerous**: Each `clone()` call creates an independent heap allocation containing the same secret bytes. The clone must be independently zeroed. If callers pass clones to functions that don't zero them on return, the secret escapes the zeroing lifecycle.

```rust
// BAD: clone() creates an untracked duplicate that may not be zeroed
#[derive(Clone)]
pub struct CloneableKey {
    bytes: Vec<u8>,
}

impl Drop for CloneableKey {
    fn drop(&mut self) { self.bytes.zeroize(); }
}

fn bad_caller(key: &CloneableKey) {
    let copy = key.clone(); // a new heap allocation
    do_something_with(copy); // copy may not be zeroed on return from do_something_with
}
```

**Fix**: Remove `Clone` if not needed. If cloning is required, document that all clones must implement the same zeroization lifecycle.

---

##### A8 — `From<T>` / `Into<T>` to Non-Zeroizing Type

**Category**: `SECRET_COPY` | **Severity**: medium

**Why it's dangerous**: A `From`/`Into` conversion transfers the secret bytes into a type that does not implement `ZeroizeOnDrop` or `Drop`. The original may be zeroed but the converted value escapes without zeroization guarantees.

```rust
type RawBytes = Vec<u8>;  // type alias — does NOT implement ZeroizeOnDrop

pub struct ApiSecret {
    secret: Vec<u8>,
    token: RawBytes,
}

// BAD: From<RawBytes> converts secret into a plain Vec with no zeroing
impl From<RawBytes> for ApiSecret {
    fn from(token: RawBytes) -> Self {
        ApiSecret { secret: vec![], token }
    }
}
// The returned ApiSecret has no Drop/Zeroize impl
```

**Fix**: Ensure the target type of `From`/`Into` also implements `ZeroizeOnDrop`, or wrap in `Zeroizing<T>`.

---

##### A9 — `ptr::write_bytes` Without `compiler_fence`

**Category**: `OPTIMIZED_AWAY_ZEROIZE` | **Severity**: medium

**Why it's dangerous**: `ptr::write_bytes` is a non-volatile memory write. If the compiler determines the memory is never read afterwards (classic dead-store elimination), it may remove the write entirely. Unlike `volatile_set_memory`, there is no compiler barrier to prevent this.

```rust
use std::ptr;

pub struct WriteBytesSecret {
    data: [u8; 32],
}

fn wipe_insecure(s: &mut WriteBytesSecret) {
    // BAD: compiler may eliminate this as a dead store
    unsafe {
        ptr::write_bytes(s as *mut WriteBytesSecret, 0, 1);
    }
}
// No compiler_fence — wipe is DSE-vulnerable
```

**Fix**: Add `std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst)` after the write, or use `zeroize::Zeroize` which is DSE-resistant by design.

---

##### A10 — `#[cfg(feature)]` Wrapping `Drop` or `Zeroize` Impl

**Category**: `NOT_ON_ALL_PATHS` | **Severity**: medium

**Why it's dangerous**: When the controlling feature flag is disabled, the cleanup impl is compiled out entirely. Code built without the feature silently loses all zeroization, with no compile error or warning.

```rust
pub struct CfgGuardedKey {
    secret: Vec<u8>,
}

// BAD: when feature "zeroize" is off, this impl does not exist
#[cfg(feature = "zeroize")]
impl Drop for CfgGuardedKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
```

**Fix**: Make zeroization unconditional. If the `zeroize` crate is optional, gate the crate import but always zero memory manually in `Drop` using a volatile write loop as the fallback.

---

##### A11 — `#[derive(Debug)]` on Sensitive Type

**Category**: `SECRET_COPY` | **Severity**: low

