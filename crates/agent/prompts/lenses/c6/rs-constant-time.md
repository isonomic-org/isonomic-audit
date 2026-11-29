Detect timing side channels in cryptographic code: operations whose execution time depends on secret data. This pass reads source only. It cannot see the emitted instructions, cache timing or other microarchitectural channels; what it can do is find the operations on secrets that compile to variable-time instructions or branches, and decide which of them actually touch secrets. The triage is the work.

#### When it applies

- Signature, encryption, key-encapsulation or key-derivation routines
- `/` or `%` applied to a value derived from a key, plaintext, nonce, or token
- Functions named `sign`, `verify`, `encrypt`, `decrypt`, `derive_key`

It does not apply to non-cryptographic code, to crypto code where every input is public, or to high-level API use where a vetted library owns the constant-time guarantees.

#### Dangerous operations

- **Division and remainder** on secret operands: the hardware division instructions (`DIV`, `IDIV` on x86-64; `UDIV`, `SDIV` on ARM) take time that depends on operand values. Floating-point division and square root likewise.
- **Branches** on secret values: `if`, `match`, early `return`, short-circuit `&&`/`||`.
- **Early-exit comparisons** of secrets: `==` on slices, arrays or strings returns at the first mismatch.
- **Table lookups** with a secret index: the array's contents do not matter, only what selects the element.

#### Triage

Flag every candidate operation, then for each read the source and answer one question: **does an operand depend on secret data?** Trace from the operation's function back to the caller's inputs, then classify:

```c
// FALSE POSITIVE: operands are a buffer length, already public from the ciphertext size
int num_blocks = data_len / 16;

// TRUE POSITIVE: dividend is a private-key coefficient; IDIV/SDIV leaks its magnitude
int32_t q = secret_coef / GAMMA2;
```

| Question | If yes |
| -------- | ------ |
| Is the operand a compile-time constant? | Likely false positive |
| Is the operand a public parameter — length, count, index bound? | Likely false positive |
| Is the operand derived from a key, plaintext, nonce, or token? | **True positive** |
| Can an attacker influence the operand's value? | **True positive** |

State the verdict and the data flow that justifies it for every finding. A candidate you cannot trace to a secret is not a finding.

**Comparison and lookup findings have their own question, and their own fix.** For an early-exit comparison, ask whether either side is secret: comparing an authentication tag, MAC, or password hash is a true positive, comparing a public protocol header is not. For a table lookup, ask whether the *index* is secret. Both are exploitable as written, so a confirmed one needs a constant-time primitive rather than a rewrite of the loop: in Rust, the `subtle` crate's `ConstantTimeEq`. A secret-indexed lookup has no drop-in replacement: it needs a bit-sliced or arithmetic formulation that touches every element, which is why AES S-box tables are the classic case. Encoding a secret through a table (hex or base64 encoding) is the same problem in a library.

**Weak randomness asks a different question.** No operand is secret, so ask what the result is used for: seeding a nonce or key is a true positive, jittering a retry delay is not.

#### Constant-time patterns

Replace division:

```c
// VULNERABLE: Compiler emits DIV instruction
int32_t q = a / divisor;

// SAFE: Barrett reduction (precompute mu = ceil(2^32 / divisor))
uint32_t q = (uint32_t)(((uint64_t)a * mu) >> 32);
```

Replace branches:

```c
// VULNERABLE: Branch timing reveals secret
if (secret) { result = a; } else { result = b; }

// SAFE: Constant-time selection
uint32_t mask = -(uint32_t)(secret != 0);
result = (a & mask) | (b & ~mask);
```

Replace comparisons with a constant-time comparison (`ConstantTimeEq`), not `==`.

If the compiler introduces a division, understand why; sometimes the algorithm itself needs redesign.

#### Real-world impact

- Division instructions in post-quantum key-encapsulation implementations allowed key recovery (2023).
- Timing differences in CBC padding validation enabled plaintext recovery (2013).
- Early RSA implementations leaked private key bits through division timing.

In the JSON, `vulnSlug` is `timing-side-channel`.
