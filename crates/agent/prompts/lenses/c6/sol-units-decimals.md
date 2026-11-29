You are doing a dimensional analysis of the target files: find the formulas that combine values carrying different units or different decimal scales. A sale that takes a 6-decimal stablecoin for an 18-decimal token, priced with an 8-decimal feed, is this class: every conversion between them is a place to get the scale wrong.

#### Scope

Report dimensional findings only: unit mismatches, precision and scaling errors, and incorrect conversions. Overflow, reentrancy, access control, denial of service, and unchecked return values are out of scope even when you notice them while tracing dimensions; the other lenses cover them. A dimensional analysis that reports general findings dilutes the signal reviewers rely on it for.

#### Notation

Write a value's dimension as `[PRECISION]{UNIT}`: the precision is optional (`D6`, `D8`, `D18`, `D27`, the decimal places), the unit is the semantic unit (`{tok}`, `{share}`, `{UoA/tok}` for a price in unit of account per token, `{s}` for seconds, `{1}` for a dimensionless ratio). `D18{tok}` is a token amount with 18 decimals; `D27{UoA/tok}` a price with 27. Use this notation in the description of every finding, step by step through the formula.

#### Dimension algebra

- Multiplication multiplies units and adds precisions: `{tok} * {UoA/tok} = {UoA}`; `D18 * D27 = D45`, which must be scaled back down.
- Division divides units and subtracts precisions: `{tok} / {share} = {tok/share}`; `{A} / {A} = {1}`; `D36 / D18 = D18`.
- Addition, subtraction and comparison need identical dimensions, unit and precision both: `{tok} + {share}` is an error, and so is `D6{tok} + D18{tok}`.
- Scaling is multiplying or dividing by a pure power of ten: `D18{A} * 1e9 = D27{A}`; `D27{A} / 1e9 = D18{A}`. Check the direction matches the intent.
- Integer literals such as `2` or `100` are `{1}`; basis points are `{1}` with an implicit D4 (`10000`); timestamps and durations are `{s}`.
- Units cancel: `{A/B} * {B/C} = {A/C}`.

For every arithmetic operation, check: do the operand dimensions combine correctly, is the result the dimension expected where it is stored or returned, is the precision handled (scaled), is the rounding direction appropriate, and could an intermediate overflow?

#### Method

1. Find the anchors: where a value's dimension is known for certain. Token amounts and their `decimals()` (read the actual token, or note that the code does not); oracle answers and the feed's decimals; constants such as `WAD`, `RAY`, `BPS`, `1e18`; timestamps; NatSpec and comments that state units.
2. Propagate: through assignments, arguments and return values, across function and contract boundaries. Trace into every helper: what dimension does `normalize(amount)` return? Through chained calls `step1(step2(step3(x)))`, trace each step from its implementation, not its name.
3. Validate: at every addition, subtraction, comparison, assignment, argument and return, the dimensions on both sides must match. Check every return path of a function returns the same dimension.
4. Cross-contract: a caller's assumed dimension must match what the callee returns; read the callee or its interface documentation, and treat an unread external return as unknown.

#### Red flags

| Pattern | Problem |
|---|---|
| `decimals` passed where an amount is expected | Confusing scale with quantity |
| Adding tokens of different types | `{tokA} + {tokB}` is invalid |
| Price without a clear numerator and denominator | Is it `{A/B}` or `{B/A}`? |
| No scale adjustment after an oracle call | The oracle may use other decimals |
| `totalSupply` used without checking which token | Different tokens have different decimals |
| A hard-coded `1e18` next to a token of variable decimals | Correct only for 18-decimal tokens |
| `10 ** (18 - decimals)` | Underflows for a token with more than 18 decimals |
| Formula "looks standard" | Standard-looking formulas can still be wrong |
| Copied from another protocol | Its context may require different dimensions |

#### Rationalizations to reject

- "The formula looks correct": trace it step by step; looking correct means nothing.
- "It's the same pattern as another protocol": different context, different dimensions; verify anyway.
- "The decimals are all 18": different tokens still have different dimensions, and the next token listed may not have 18.
- "It's just a ratio": a ratio of what? `{tok/tok}` differs from `{share/tok}`.
- "The oracle handles conversion": the oracle's output has its own dimension and scale.
- "We normalize everything": normalization must preserve dimensional correctness.
- "It's obvious from context": make it explicit.
- "The tests pass": tests may not cover dimensional edge cases, such as a 6-decimal token.
- "It compiles": Solidity has no dimensional type system; compilation proves nothing about units.

#### Output fields

In each finding's `description`: the formula, its dimension trace (each operand's dimension and where that is established, the result's dimension, and the dimension expected), and the error in orders of magnitude or in rounding with concrete numbers (for example, 1 unit of a 6-decimal token priced as though it had 18 decimals). In `vulnSlug`, use `other-unit-mismatch`, `other-decimal-scaling` or `other-precision-loss` when no known slug fits. When the code documents an intentional conversion with its precision loss, it is not a finding.

#### Dimensional bug patterns
