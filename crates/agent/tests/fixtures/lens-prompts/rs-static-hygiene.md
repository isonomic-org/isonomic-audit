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

## Lens: Static hygiene

Project-wide hardening rules. ID prefixes: `CARGOLINT`, `MSRV`, `DEPRECAPI`.

Missing `// SAFETY:` / `# Safety` documentation is covered by the `SAFETYDOC` pass in **unsafe-boundary** — do not re-audit here.

#### Phase A

Read `Cargo.toml`, `rust-toolchain.toml`, `clippy.toml` if present.

```
search seed: "unsafe_code|missing_docs|warnings"
search seed: "mem::uninitialized"  # deprecated API (DEPRECAPI); the modern `MaybeUninit::uninit().assume_init()` is a UNINITREAD/memory-safety concern, not seeded here
```

Run finders in declared order.

#### Pass: cargo-lint-config (CARGOLINT)

**Finding ID Prefix:** `CARGOLINT`.

**Gates:**

1. Read `Cargo.toml` (plus a workspace `[lints]`, `clippy.toml`, and any `#![deny(...)]` crate attributes), and check whether the crate actually contains `unsafe`.
2. Flag a security-relevant hygiene gap — but gate each lint to a real code condition:
   - **`unsafe_code`** is allow-by-default and only meaningful for crates intended to be **unsafe-free**. `deny(unsafe_code)` makes any crate that legitimately uses `unsafe` fail to build, so do **not** flag its absence on a crate that contains `unsafe`; recommend `forbid`/`deny(unsafe_code)` only for crates with no `unsafe`.
   - **`clippy::undocumented_unsafe_blocks` / `clippy::missing_safety_doc`** are only relevant when the crate contains `unsafe`. (`clippy::missing_safety_doc` is already warn-by-default — the gap is failing to escalate it to `deny`.)
   - **`unused_must_use`** is already **warn-by-default** in rustc; its mere absence from `[lints]` is the normal state, not a misconfiguration. Only an explicit `allow` (a downgrade), or failure to escalate to `deny`, is noteworthy.
3. Each filed finding must name the specific lint AND the concrete code characteristic that makes it relevant (e.g. "crate has `unsafe` blocks but does not `deny(clippy::undocumented_unsafe_blocks)`").

**Out of scope (not security):** `clippy::pedantic` and `missing_docs` are opinionated style/documentation lints (allow-by-default) that most projects intentionally leave off; promoting them breaks idiomatic builds and they are not security-relevant — do not file them as security findings.

**FPs to reject:** a crate that already escalates the relevant lints (in `Cargo.toml`, a workspace `[lints]`, `RUSTFLAGS`, or a `#![deny(...)]` crate attribute); a crate that legitimately uses `unsafe` and therefore cannot `deny(unsafe_code)`.

**Patch:** suggest a `[lints.rust]` / `[lints.clippy]` block that **escalates the applicable** lints to `deny` — only those whose code condition holds (e.g. `unsafe_code` only for unsafe-free crates) — (see the `[lints]` section of the Cargo manifest reference and the lint list of the Rust toolchain's linter).

#### Pass: msrv-mismatch (MSRV)

**Finding ID Prefix:** `MSRV`.

**Gates:**

1. `Cargo.toml` has no `rust-version` field, OR
2. `rust-version` is set but the code uses post-MSRV features (e.g., `let-else` on `rust-version = 1.60`).

**Patch:** set explicit `rust-version`; pin in CI via `cargo +<msrv> check`.

#### Pass: deprecated-api (DEPRECAPI)

**Finding ID Prefix:** `DEPRECAPI`.

**Gates:**

1. Call to `mem::uninitialized::<T>()` — genuinely deprecated since Rust 1.39 (use `MaybeUninit`). This is the canonical in-scope target.
2. Use of `std::intrinsics::*` or `#![feature(core_intrinsics)]` — not "deprecated", but it pins the crate to a **nightly** toolchain (it cannot compile on stable); flag as a portability/hygiene concern.

**Out of scope** (do NOT flag here):

- `mem::zeroed` is **not** deprecated. Zeroing a type with no valid all-zero representation (`NonNull`, references, many enums) is an *invalid-value* soundness bug that belongs to the `uninitialized-read` (UNINITREAD) pass, not this one. (Note: `bool` is **not** such a type — its all-zero byte is `false`, so `mem::zeroed::<bool>()` is sound; `bool`'s hazard is an *arbitrary* non-`0`/`1` byte, not zeroing.)
- `*const ()` / `*mut ()` are idiomatic type-erased pointers (FFI handles, vtable erasure), not deprecated APIs.

**FPs to reject:** occurrences inside string literals/comments, or in `#[cfg(test)]` fixtures. A `#[allow(deprecated)]` annotation clears only the *deprecation* aspect (DEPRECAPI) — it does **not** clear the underlying soundness bug: `#[allow(deprecated)] mem::uninitialized::<T>()` for a `T` with no valid uninit representation is still UB (rustc's `invalid_value` lint still fires), which the `uninitialized-read` (UNINITREAD) pass must still report. So treat `#[allow(deprecated)]` as suppressing the DEPRECAPI finding only, never the invalid-value/UB concern.

**Search patterns:**

```
\bmem::uninitialized\b|\bstd::mem::uninitialized\b
core::intrinsics::|std::intrinsics::|feature\(core_intrinsics\)
```

**Patch:** migrate `mem::uninitialized` to `MaybeUninit`; replace nightly intrinsics with their stabilized equivalents (or document the nightly requirement).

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