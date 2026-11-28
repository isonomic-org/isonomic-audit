# Rust detectors: what the source-level port changes

Spec 5.10 asks for a list of the C8 detectors that cannot be done without
type information. None of the ten is dropped. Four of them use facts C8
gets from the compiler, and are ported with the nearest thing the syntax
tree gives. This file says where the two can differ.

## Applies to all

- **Macros are not expanded.** A call inside a macro's arguments
  (`vec![x.unwrap()]`, `format!("{}", a / b * c)`) is not seen. C8 sees
  the expansion, and skips code that procedural macros generate.
- **Conditional compilation is read with `test` off and nothing else
  known.** An item whose `cfg` is off whenever `test` is (`cfg(test)`,
  `cfg(all(test, ..))`), or a test function (`#[test]`, `#[tokio::test]`),
  is treated as not compiled; so is a file that opens with
  `#![cfg(test)]`. Every other `cfg` is treated as compiled:
  `cfg(any(test, ..))`, `cfg(not(test))`, `cfg_attr(test, ..)`, features
  and targets, and a predicate nested more than eight levels deep.
  `assert-violation` and `avoid-panic-error` also keep C8's own rule for
  a test item, which is wider: any attribute on an item with `test` among
  its arguments, `cfg_attr(test, ..)` included. The file of a module declared `#[cfg(test)] mod name;` is
  read as compiled, since one file is not allowed to decide whether
  another is read; C8 would not see it.
- **Tests, benches and examples of a package are not read**: files under
  a directory of that name beside the `Cargo.toml` of a package, unless
  that manifest places its library or a binary there or at the top of
  the package. A plain build does
  not compile them. The package is the nearest directory above the file
  with a `Cargo.toml`. A file a module reaches with `#[path]` from
  outside those directories is left out all the same; the notes count the
  files left out.
- **Names stand in for resolution.** A local variable is known by its
  name, so a shadowed name is taken for the same variable. A path written
  in capitals (`MAX_SUPPLY`) is taken for a constant.

## unsafe-unwrap and unsafe-expect

C8 reports the method by its name alone, with no check of the receiver's
type; so does the port. The differences are in what proves a receiver
safe:

- C8 evaluates constants with the compiler. The port evaluates literals
  and arithmetic on literals, and knows a named constant is one without
  knowing its value. A `checked_div` by a named constant is therefore
  reported where C8 would know it is not zero.
- C8 gives a different help line for `Option` and `Result`. The port
  gives the detector's message only.
- A macro that ends in a panic counts as leaving the branch
  (`panic!`, `unreachable!`, `todo!`, `unimplemented!`, the `assert`
  family, and any macro with `panic` or `bail` in its name). C8 sees
  these as calls to functions with `panic` in their path.

Kept as in C8, though they look like gaps: the condition and the `else`
of an `if` are not read; a comparison of two variables does not make a
`checked_sub` safe; `expect` is reported only in functions that return
`Result` or `Option`.

## divide-before-multiply

C8 has two rules. The first, a division anywhere inside a multiplication
expression, is ported exactly. The second follows a divided value through
the compiled body of a function that uses `checked_div`, `checked_mul` or
`saturating_mul`. The port follows it through the statements in the order
they are written: a `let` or an assignment whose right side holds a
division, a `checked_div`, a `saturating_div` or an already divided local
marks the local, as does `x /= ..` and a pattern that takes a value out
of one (`if let Some(q) = a.checked_div(b)`, a `match` arm), and a `*`,
`checked_mul` or `saturating_mul` of a marked value is reported. A
closure is a body of its own, as in C8. It does not follow values through
loops backwards, struct fields or function calls into other functions. C8's second rule
also reports every plain multiplication in such a function when overflow
checks are off, which reads as an operator-precedence slip; the port
reports a multiplication only when one side was divided.

## avoid-panic-error

C8 visits macro calls that are expressions, which misses `panic!(..);`
written as a statement. The port reports both.

## overflow-check

C8 asks Cargo for the workspace root. The port takes a `Cargo.toml` with
a `[workspace]` table, or a package with no workspace manifest above it
inside the scanned directory. A workspace that lists members by path from
outside the scanned directory is not resolved.

## known-vulnerabilities

C8 fetches the advisory database when it runs. The port reads a checkout
the operator provides and fetches nothing (`docs/rs.md`). It matches
packages from the public registry by name and version against each
advisory's patched and unaffected ranges; it does not apply the
database's per-function or per-target filters. Withdrawn advisories and
informational ones (unmaintained, unsound, notice) are not reported.

## incorrect-exponentiation, empty-expect, avoid-unsafe-block, assert-violation

Ported exactly, apart from what applies to all.
