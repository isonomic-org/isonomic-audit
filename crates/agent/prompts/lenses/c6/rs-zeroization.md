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
