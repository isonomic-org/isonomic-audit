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

## Lens: Recursion-induced stack overflow

Stack overflow is *not* a panic. It cannot be caught with `std::panic::catch_unwind`, and it aborts the process unconditionally regardless of `panic = "abort" | "unwind"`. On a server, an attacker who controls the *depth* of a parsed/formatted/dropped data structure converts that depth into a per-frame stack consumer and crashes the **entire process** (a stack overflow in any thread aborts the whole process via the runtime's SIGSEGV handler — never just the offending thread). The shared mental model across this cluster: **recursive descent over attacker-shaped data depth → stack consumption proportional to depth → SIGSEGV abort**.

Three families share the same recursive-descent pattern but trigger at different lifecycle stages:

- **Parse** — `Deserialize` walks input depth.
- **Format/serialize** — `Display`/`Debug`/`Serialize` walks value depth.
- **Drop** — implicit `Drop` walks chain depth (the `Box<Self>` / linked-list footgun).

Note the asymmetry: `serde_json` enforces a 128-deep recursion limit during deserialization, but `Display`/`Debug`/`Serialize` and implicit `Drop` impose **no depth cap**. Input that parses successfully may still overflow when logged, re-serialized, or dropped.

ID prefixes: `RECURSEFMT`, `RECURSEDROP`, `RECURSEDES`.

---

#### Phase A — Build the recursive-type map (ONCE)

A type is *recursive* if it (transitively) contains itself behind an indirection. Find them:

```
search seed: "Box<\s*Self\s*>|Vec<\s*Self\s*>|Option<\s*Box<\s*Self"
search seed: "(Rc|Arc)<\s*(Self|RefCell<\s*Self|Mutex<\s*Self|RwLock<\s*Self|Box<\s*Self)"
search seed: "HashMap<[^,>]+,\s*(Self|Box<\s*Self)"
search seed: "enum\s+\w+\b"   # candidates for recursive enum (AST/JSON-value shapes)
search seed: "struct\s+\w+\b" # candidates for recursive struct (tree/linked-list shapes)
```

For each candidate, confirm recursion by inspection: a field, variant payload, or alias whose type names the parent (directly or via `Box`/`Vec`/`Rc`/`Arc`/`HashMap`/`BTreeMap`/`IndexMap`).

Also flag **library types known to be recursive** (treat as recursive without further inspection):

- `serde_json::Value`, `serde_yaml::Value`, `toml::Value`, `ron::Value`, `ciborium::Value`
- `syn::Expr`, `syn::Type`, `syn::Item` and the rest of `syn`'s AST
- `proc_macro2::TokenStream` / `TokenTree::Group`
- Any crate-local `enum`/`struct` named `Value`, `Node`, `Expr`, `Ast`, `Term`, `Json`, `Yaml`, `Toml`, `Tree`, `List` whose definition matches the recursive-shape greps above.

Record `rec_map[type_name] = { kind: enum|struct|alias, indirection: Box|Vec|Rc|Arc|Map, manual_drop: bool, manual_debug: bool, manual_display: bool }`.

`manual_drop`/`manual_debug`/`manual_display` are negative-signal flags — a hand-written iterative impl can neutralize the finding. Confirm by reading the body (a manual `impl Drop` that still recurses is not a fix).

---

#### Phase B — Map untrusted-input sources

Recursion DoS requires an attacker-controlled depth source. Identify entry points and trace data flow into types from `rec_map`:

```
search seed: "(serde_json|serde_yaml|toml|ron|ciborium|bincode|postcard)::from_(str|slice|reader|value)"
search seed: "\.deserialize\s*\(|#\[derive\(.*Deserialize"
search seed: "(reqwest|hyper|axum|actix|warp|rocket|tonic)::"
search seed: "tokio::(net|io)::|std::net::"
search seed: "std::io::(stdin|BufReader)"
```

A site only matters if (a) the input crosses a trust boundary and (b) it lands in a type from `rec_map`.

---

#### Phase C — Run finders in declared order

1. **`RECURSEDES` — Unbounded deserialization depth.** Attacker controls *input depth* during parse. Fires when an untrusted deserialize site targets a recursive type from `rec_map` *without* an explicit depth limit configured. Run **first** because it bounds what shapes the later stages even see.
2. **`RECURSEFMT` — Recursive format/serialize on untrusted-shaped value.** Attacker controls *value depth* by the time formatting runs. Fires when a recursive type from `rec_map` reaches `format!`/`{:?}`/log/`Serialize` sinks without truncation. `serde_json`'s parse-side limit does **not** apply here.
3. **`RECURSEDROP` — Stack overflow on drop.** Fires when a recursive type from `rec_map` lacks an iterative `Drop` impl *and* may reach a depth large enough to overflow (e.g., it was parsed from untrusted input, even successfully). The classic `Box<Node>` linked-list footgun.

---

#### Deconfliction

- All three findings can coexist on the same type — each represents a distinct lifecycle stage with its own mitigation. Report separately when they apply at separate code sites; merge into one finding only when the *same* code site is implicated by multiple finders.
- A correctly enforced parse-side depth limit (`RECURSEDES` clean) **does not** clear `RECURSEFMT` or `RECURSEDROP`: values may be built programmatically, cloned, or composed past the parse limit.
- Conversely, an iterative `Drop` impl (`RECURSEDROP` clean) does not clear `RECURSEFMT`.
- Do **not** report under [[cluster-panic-dos]]: stack overflow aborts and is uncatchable; panics may be caught. Severity and remediation differ.

Build `rec_map` ONCE.

#### Pass: recursive-deserialize-stack-overflow (RECURSEDES)

**Finding ID Prefix:** `RECURSEDES`.

**Gates:**

1. A deserialize entry point reads from an untrusted source:
   - `serde_json::{from_str,from_slice,from_reader,from_value}`
   - `serde_yaml::{from_str,from_slice,from_reader}`
   - `toml::from_str` / `toml::from_slice`
   - `ron::{from_str,de::from_reader}`
   - `ciborium::de::from_reader`, `bincode::deserialize`, `postcard::from_bytes`
   - `#[derive(Deserialize)]` types reached via `axum::Json`, `actix_web::web::Json`, `rocket::serde::json::Json`, `warp::body::json`, gRPC `prost` decode, etc.
2. The target type is recursive (in `rec_map` from Phase A), or is a library recursive type (`serde_json::Value`, `serde_yaml::Value`, `toml::Value`, `ron::Value`, `ciborium::Value`, `syn::*`).
3. No depth-limiting wrapper is in effect on this call site:
   - **`serde_json`** enforces a 128-frame limit by default — usually safe. Flag **only** if `Deserializer::disable_recursion_limit()` is called, or if a custom impl re-drives parsing *outside* the serde `Deserializer` (e.g. it captures raw bytes and calls `from_str`/`from_slice` again, or hand-rolls its own parser). An ordinary recursive `Visitor`/`Deserialize` that recurses through the normal serde API (`next_element`/`next_value`) is **still capped at 128** by the Deserializer — do **not** flag it on that basis alone.
   - **`serde_yaml`** (128), **`toml`** (~80 via `toml_edit`), **`ron`** (128), and **`ciborium`** (256) all enforce a built-in recursion limit by default during deserialization — usually safe, like `serde_json`. Flag them **only** if that limit is explicitly raised/disabled (e.g. `ron::Options::without_recursion_limit`, `toml`'s `unbounded` feature) or a custom out-of-band parser bypasses the codec. Only **`bincode`** and **`postcard`** genuinely impose **no** default depth limit — for those, any deserialize of untrusted bytes into a recursive type is a finding unless an explicit pre-parse depth check or `serde_stacker` is in place.
   - For HTTP frameworks, `axum::Json` and friends delegate to the underlying codec — they inherit its limit (or lack of one).
4. The call is reachable from an external trust boundary (request, file, env, IPC), not a constant.

**Why it matters:** the deserializer walks input depth recursively. At ~5–10 KB of stack per frame and a typical 8 MB main-thread stack on Linux (often 2 MB on async worker threads), an attacker submitting a few hundred to a few thousand levels of nested `[[[...]]]` or `{"a":{"a":{...}}}` crashes the worker. The crash is an *abort*, not a panic — `catch_unwind` does not help. A built-in parse cap is the **norm**, not the exception (`serde_json` 128, `serde_yaml` 128, `toml` ~80, `ron` 128, `ciborium` 256); `bincode` and `postcard` are the codecs that leave depth to the caller.

This finder bounds what depths the later `RECURSEFMT` and `RECURSEDROP` finders need to consider. Run it first.

**FPs (reject):**

- `serde_json` codec, target type uses derived `Deserialize` only, no `disable_recursion_limit()` — the 128-frame cap applies.
- A pre-parse step explicitly bounds depth (length-prefix scan, structural tokenizer that refuses depth > N, `tokio_util::codec` with a depth-aware framer).
- The deserializer is wrapped in `serde_stacker::Deserializer`, which grows frames on the heap instead of the stack.
- Input source is statically trusted (config file shipped with the binary, `include_str!`, build script).
- `serde_yaml`/`toml`/`ron`/`ciborium` with **default** options — these enforce built-in recursion caps (128 / ~80 / 128 / 256). Treat as safe unless the cap is raised/disabled (`without_recursion_limit`, the `unbounded` feature, etc.) or bypassed by a custom parser.

**Patch:**

- For `bincode`/`postcard` (no default cap), or any codec whose limit was raised/disabled: wrap the deserializer in `serde_stacker::Deserializer`, OR pre-scan the input for maximum nesting depth and refuse > N (N typically 32–128 depending on protocol). For `serde_yaml`/`toml`/`ron`/`ciborium`, simply keep their default recursion limit (do not call `without_recursion_limit` / enable `unbounded`).
- For custom `Deserialize`/`Visitor` impls that recurse: thread a depth counter through `DeserializeSeed` and `Visitor::visit_*`, returning `Err(de::Error::custom("max depth"))` past the cap.
- For HTTP framework extractors, attach a body-size limit *and* a depth limit — body size alone does not bound depth (`[[[[...]]]]` is dense).
- Do **not** rely on `serde_json::Deserializer::disable_recursion_limit()` "just for performance" — removing the cap re-introduces the bug on the JSON codec too.

#### Pass: recursive-format-stack-overflow (RECURSEFMT)

**Finding ID Prefix:** `RECURSEFMT`.

**Gates:**

1. A formatting/serializing/logging sink applied to a value `v`:
   - `format!`, `print!`/`println!`, `eprint!`/`eprintln!`, `write!`/`writeln!`, `dbg!`
   - `v.to_string()`, `format!("{}", v)`, `format!("{:?}", v)`, `format!("{:#?}", v)`
   - `tracing::{trace,debug,info,warn,error}!` / `log::{...}!` with `{}`/`{:?}` of `v`
   - `serde_json::{to_string,to_vec,to_writer}` (and `_pretty` variants), `serde_yaml::to_string`, `toml::to_string`, `ron::to_string`, `bincode::serialize`, `ciborium::ser::into_writer`
   - `anyhow!`/`bail!`/`thiserror`-derived `Display` chains that embed `v` via `{:?}`/`{}`
2. The static type of `v` (or a field of `v` reached during formatting) is in `rec_map` from Phase A — i.e., recursive directly or via `serde_json::Value` / `serde_yaml::Value` / `toml::Value` / `syn::*` / `proc_macro2::TokenStream` / similar.
3. `v` is reachable from an untrusted source identified in Phase B, OR `v` is constructed via repeated `clone`/`push`/append loops on untrusted data so that depth can grow with input size.
4. Neither the type's `Display`/`Debug`/`Serialize` impl nor a wrapper at the call site bounds depth. Specifically:
   - No `Formatter::precision()` / max-depth check in a hand-written `impl Debug`/`impl Display`.
   - No truncating wrapper (`pretty_assertions::Comparison`, custom `Truncated<&T>`, `tracing` field redaction, etc.).
   - No `serde_stacker` deserializer/serializer wrapping the codec.

