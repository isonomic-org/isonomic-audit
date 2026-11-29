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

## Lens: Memory safety (unsafe code)

Rust memory-safety bugs ALWAYS originate from `unsafe` code. Per empirical study, 70 production memory-safety bugs all had a propagation chain across the safe/unsafe boundary. The sub-passes share one mental model: **for each unsafe block, who owns the memory, when does it Drop, and who else points at it?**

ID prefixes: `UAF`, `DFREE`, `INVFREE`, `UNINITREAD`, `SETLEN`, `BOF`, `UNIONUB`, `PANICUNWIND`.

Cluster gate `has_unsafe` — this lens runs only on crates that contain `unsafe` code (the gate covers the whole cluster, not each pass).

---

#### Phase A — Build the unsafe-memory map (ONCE per run)

Run these scans:

```
search seed: "\bunsafe\s*\{"
search seed: "(\.|::)(as_ptr|as_mut_ptr|into_raw|from_raw(_parts)?)\("  # method `.into_raw()` AND assoc-fn `Box::from_raw(`/`Rc::into_raw(`/`Vec::from_raw_parts(`/`CString::from_raw(`
search seed: "\bptr::(read|write|copy(_nonoverlapping)?|drop_in_place|offset|add|sub)\b"
search seed: "\.(add|sub|offset|read|write|copy_to|copy_from|copy_to_nonoverlapping|copy_from_nonoverlapping)(_unaligned|_volatile)?\s*\("  # raw-pointer METHOD form (p.read(), p.add(i)) — complements the ptr:: free-fn line above
search seed: "\b(get_unchecked(_mut)?)\s*\("
search seed: "\bMaybeUninit::|\.assume_init(_read|_mut|_ref)?\s*\("  # broad MaybeUninit seed catches turbofish forms with nested generics; method form catches value.assume_init*
search seed: "\b(mem::uninitialized|mem::zeroed|mem::transmute|mem::forget|ManuallyDrop::)"
search seed: "\b(alloc|dealloc|realloc)\s*\(|\balloc::(alloc|dealloc|realloc)\b"  # allocator calls: bare/imported `dealloc(p, layout)`, method `.dealloc(`, and fully-qualified `std::alloc::dealloc`
search seed: "\bunion\s+\w+\b"
search seed: "\bset_len\s*\(|\bfrom_raw_parts\s*\(|\bspare_capacity_mut\s*\("
search seed: "drop_in_place|catch_unwind"
```

Record `mem_map[site] = { kind, type, owner_var, lifetime_scope, drop_site }`.

Then read each finder below and apply against `mem_map`.

---

#### Phase B — Run finders in order

1. **`UNINITREAD` — Uninitialized read** — prerequisite for INVFREE/UAF (uninit memory can't be freed correctly).
2. **`SETLEN` — Vec length without init** — `set_len` / `from_raw_parts` exposes uninitialized slots through safe APIs; often co-occurs with UNINITREAD on `MaybeUninit` paths but files at the vec init gap.
3. **`INVFREE` — Invalid free via assignment-to-uninit** — `*ptr = val` where `ptr` is uninitialized triggers Drop on garbage.
4. **`UAF` — Use-after-free via dangled raw pointer** — pointer outlives implicit Drop scope.
5. **`DFREE` — Double free via `ptr::read`** — non-Copy heap type duplicated.
6. **`BOF` — Buffer overflow via flawed index** — safe-side arithmetic into `unsafe` unchecked access.
7. **`UNIONUB` — Union variant misread or aliasing** — reading a union field whose validity invariants are not proven for the currently-active variant, or taking a reference into one field while another owned field is live.
8. **`PANICUNWIND` — Panic during unsafe container mutation** — stale `len`/capacity across unwind → second `Drop`/`clear` (UAF/double-free class via metadata, not dangling pointer alone).

---

#### Deconfliction

- `INVFREE` > `UAF` if the freed memory was uninitialized (root cause is missing init, not stale pointer).
- `UAF` > `DFREE` if a single pointer dereferenced after free; `DFREE` requires two distinct Drop calls.
- `SETLEN` > `UNINITREAD` when the bug is specifically `Vec::set_len` / `from_raw_parts` without slot init (not `assume_init` on a struct field).
- `UNINITREAD` is independent when `MaybeUninit::assume_init` is the sole failure mode.
- `BOF` is independent (different mechanic).
- `UNIONUB` is independent of `UNINITREAD`/`INVFREE`: it concerns *misinterpretation* of valid bytes, not absence of init.
- `PANICUNWIND` > `DFREE`/`UAF` when unwind leaves container metadata describing already-dropped elements; `DFREE`/`UAF` without a panic on the mutation path.
- `PANICUNWIND` vs `DROPPANIC` (error-handling): container bookkeeping across unwind vs panic inside `impl Drop for T` itself.
- `PANICUNWIND` vs `CLOSUREPANIC` (logic-correctness): user `Fn` between two pointer ops vs custom vec-like `len` not committed before `drop_in_place`.

Build `mem_map` ONCE.

#### Pass: uninitialized-read (UNINITREAD)

**Finding ID Prefix:** `UNINITREAD`.

**Bug shape:** `MaybeUninit::<T>::assume_init()` (or `assume_init_ref`/`assume_init_mut`/`assume_init_read`) called before every field of `T` is written. Also: deprecated `mem::uninitialized::<T>()` is UB for essentially every `T` — anything but `MaybeUninit`/unions — because uninitialized memory is not a valid value of the type. This includes even integers (`mem::uninitialized::<u8>()` is UB, as rustc's `invalid_value` lint reports: "integers must be initialized"). Only types for which uninitialized bytes are themselves a valid value are exempt — so "zeroable vs not" is the wrong axis.

**Verification gates:**

1. **Trigger:** `assume_init*`, `mem::uninitialized`, or transmute of `MaybeUninit::uninit()` into `T`.
2. **Initialization incomplete:** at least one field of `T` (recursively, for nested structs) has no write reaching the `assume_init` site on at least one path.
3. **Initialization required:** `T` is not `MaybeUninit<U>`, and the value was not initialized by a dominating write, `MaybeUninit::new`, or `MaybeUninit::zeroed`/`write_bytes` where zeroed bytes are valid for `T`.

**FPs:**

- `T = MaybeUninit<U>` — `assume_init` is on the inner wrapper.
- Caller writes all fields via `ptr::write` (verify by tracing field accesses).
- Primitive integers (`u8`, `usize`, etc.) still must be initialized. All bit patterns may be valid, but a value obtained from uninitialized memory is UB; only suppress when the bytes were actually written or otherwise initialized.

**Search patterns:**

```
\bassume_init(_ref|_mut|_read)?\b
mem::uninitialized\b
MaybeUninit::(uninit|new|zeroed)
```

**Patch:** initialize each field with `MaybeUninit::write` or `addr_of_mut!(...).write(...)` before `assume_init`.

#### Pass: vec-set-len-uninit (SETLEN)

**Finding ID Prefix:** `SETLEN`.

**Bug shape:** `Vec::set_len`, `spare_capacity_mut` followed by `set_len`, or `Vec::from_raw_parts` commits a `len` that counts slots not yet initialized. The vector's *safe* API (`&vec[..]`, `vec[i]`, `Drop` of elements, `Read::read(&mut vec[..])`, returning the `Vec` to callers) then treats uninitialized memory as valid `T`. For non–all-bit-pattern types this is immediate UB; even for `u8` it is unsound, since `Read` into an uninit `&mut [u8]` is documented UB.

**Verification gates (ALL must pass):**

1. **Length advanced:** `unsafe { vec.set_len(new_len) }`, `Vec::from_raw_parts(ptr, len, cap)`, or a `set_len` after `spare_capacity_mut()` / `with_capacity` / `reserve` growth, with `new_len > old_len`.
2. **Init gap:** at least one index in `old_len..new_len` has no dominating initialization on all paths before the length is committed — no `ptr::write` / `write_bytes`, no assignment through an initialized `&mut T` slot, no `copy_nonoverlapping` from a fully initialized source, no per-element `MaybeUninit::write`.
3. **Safe exposure:** after the length change, uninitialized slots are reachable via safe code (slice deref, indexing, iteration, `Drop` on `Vec<T>` where `T: Drop`, `std::io::Read`/`Write`, or a `pub` return of the `Vec`).

**FPs to reject:**

- `new_len <= old_len` (truncate-only `set_len`, or empty range — no new slots claimed).
- Every slot in `old_len..new_len` is written before `set_len` (trace `spare_capacity_mut` → `.write(...)` / `copy_from_slice` / `fill`), or the buffer came from `vec![val; n]` / `resize` / `extend` so capacity is already initialized.
- `Vec<MaybeUninit<T>>` whose elements are never treated as `T` until per-slot init (verify no `transmute` to `Vec<T>`).
- `from_raw_parts` where `ptr`/`len` transfer from a fully initialized `Box<[T]>` / `Vec` with matching provenance.

**Search patterns:**

```
\bset_len\s*\(
\bfrom_raw_parts\s*\(
\bspare_capacity_mut\s*\(
```

**Patch:** initialize via `spare_capacity_mut()` → per-slot `MaybeUninit::write`, then `unsafe { set_len }`; or use `vec![0; n]` / `resize` into an already-initialized buffer; or keep `Vec<MaybeUninit<T>>` until conversion is sound.

Distinct from `UNINITREAD` (`MaybeUninit::assume_init` without field writes) and `BOF` (in-bounds *initialized* memory accessed past capacity via unchecked pointer ops).

#### Pass: invalid-free (INVFREE)

**Finding ID Prefix:** `INVFREE`.

**Bug shape (from research):** `alloc()` returns uninitialized memory. Writing `*ptr = new_val` invokes `Drop` on the **previous** (garbage) value to prevent leaks. The previous value is uninitialized bytes — Rust calls `Drop` on random memory.

**Verification gates:**

1. **Uninit allocation:** `ptr` originates from raw `alloc`, `MaybeUninit::uninit().as_mut_ptr()`, or similar.
2. **Assignment via deref:** `*ptr = expr` syntax (NOT `ptr::write(ptr, expr)`).
3. **Drop type:** the value type has a non-trivial `Drop`.
4. **No prior init:** no `ptr::write` or analogous initialization preceded the assignment on this control-flow path.

**FPs to reject:**

- Uses `ptr::write` (correct primitive — overwrites without Drop on previous value).
- Type is `Copy` and has no Drop.
- `MaybeUninit::write` (explicitly handles this).

**Search patterns:**

```
alloc::alloc\s*\(|MaybeUninit::uninit\(\)
\*\s*[\w.]+\s*(\([^)]*\))?\s*=[^=]
ptr::write\b
```

**Patch:** replace `*ptr = val` with `ptr::write(ptr, val)`.

#### Pass: use-after-free (UAF)

**Finding ID Prefix:** `UAF` (e.g., UAF-001).

**Bug shape (from research):** 11/14 production UAF bugs follow this pattern — a complex object is created in a lexical scope, a raw pointer is extracted via `.as_ptr()` / `.as_mut_ptr()`, the original object is implicitly Dropped at end-of-scope (especially temporaries in `match` arms or `if let` bindings), and the raw pointer is dereferenced afterward.

**Verification gates (ALL must pass):**

1. **Extraction:** raw pointer obtained via `.as_ptr()`, `.as_mut_ptr()`, `Box::into_raw`, or transmute.
2. **Termination:** the backing allocation is freed. For `.as_ptr()` / `.as_mut_ptr()` / `transmute` extraction, this is the source object going out of scope or being reassigned (implicit `Drop`). For `Box::into_raw` / `Vec::into_raw_parts` extraction — which **consume** the source and **suppress** the scope-exit `Drop` — the free must come from an explicit later `Box::from_raw` / `Vec::from_raw_parts` / `dealloc` / owner-take; a leaked `into_raw` pointer that is never re-owned is **not** a UAF (re-owning it *twice* is `DFREE`, not `UAF` — see Notes).
3. **Dereference:** the raw pointer is dereferenced (read, write, offset, copy_*) chronologically AFTER the Drop in (2).
4. **Mitigation absence:** no `mem::forget`, `ManuallyDrop`, or `Box::leak` neutralized the Drop.

If any gate fails, do not file.

**Common false positives to avoid:**

- Pointer extracted but `let _binding = source;` extends source's scope past pointer use.
- Source object is `'static` (no Drop).
- `Pin<&'a mut T>` where lifetime tracking is sound.
- Pointer comes from `Box::leak()` — explicit lifetime extension to `'static`.

**Search patterns:**

```
\.(as_ptr|as_mut_ptr)\(
\b(Box|CString)::into_raw\b|Vec::into_raw_parts|\btransmute\b
ptr::(read|write|copy(_nonoverlapping)?)
\.(offset|add|sub|read|write)\s*\(
let\s+\w+\s*=\s*[^;]+\.as_ptr\(\)
```

Notes: `offset`/`add`/`sub` and `read`/`write` are **methods** on raw pointers (`p.add(i)`, `p.read()`), not `ptr::` free functions — `ptr::offset` / `ptr::add` do not exist, so the dereference is seeded by the method-form line, not the `ptr::` line. The `into_raw` / `into_raw_parts` / `transmute` line seeds the extraction sources named in Gate 1 that `.as_ptr()` alone misses. Because `into_raw` suppresses the implicit `Drop`, a UAF on an `into_raw` pointer needs an explicit later free (`from_raw` / `dealloc`); if that free happens **twice**, file `DFREE` (two distinct Drop/free calls), not `UAF` — per the memory-safety deconfliction, `UAF` > `DFREE` only for a single dereference-after-free.

**Patch recommendation to suggest:** bind the source to a longer-lived variable, or use `Box::leak` / `mem::forget` explicitly when intentional, or replace the raw pointer with a `&T` whose lifetime the borrow-checker can verify.

#### Pass: double-free (DFREE)

**Finding ID Prefix:** `DFREE` (e.g., DFREE-001).

