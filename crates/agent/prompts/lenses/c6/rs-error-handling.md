ID prefixes: `RESDISC`, `DROPPANIC`, `LOSSYFROM`, `LOSSYSTR`, `BUFFLUSH`.

#### Phase A

```
search seed: "let\s+_\s*=\s"
search seed: "impl\b[^\n]*\bDrop\s+for"  # incl. generic/lifetime `impl<'a> Drop for` / `impl<T> Drop for`
search seed: "impl\b[^\n]*\bFrom<[^\n]*>\s+for|impl\b[^\n]*\bInto<"  # incl. generic `impl<T> From<...> for` (the `\bFrom` boundary still excludes `TryFrom`)
search seed: "\bas\s+\w"
search seed: "from_utf8_lossy|to_string_lossy|to_str\(\)\s*\.unwrap_or"
search seed: "BufWriter"
```

Run finders in declared order.

#### Deconfliction

- `DROPPANIC` (panic risk *inside* an `impl Drop`) vs `DROPSKIP` (a `Drop` *skipped* via `mem::forget`/`ManuallyDrop`/`process::exit`, resource-handling) — different bugs on the same `impl Drop` site: a panic-in-Drop is `DROPPANIC`, a never-run Drop is `DROPSKIP`.
- A borrow panic inside `Drop` routes to `DROPPANIC`, **not** `REFCELLPANIC` (panic-dos); a `Mutex` poisoned by a panic in `Drop` is also `DROPPANIC`, not a concurrency-locking finding.
- `LOSSYFROM` covers **numeric** `as`/`From`/`Into` narrowing only — a pointer/reference `as` cast routes to `PTRCAST` (unsafe-boundary), not here.
- `LOSSYSTR` (lossy UTF-8 / OS-string / path conversion) vs `LOSSYFROM` (numeric) vs `UNWRAP` (`to_str().unwrap_or` masking a failure): file at the most specific.
