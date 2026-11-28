# [HIGH_BUG] Lock released before write

**File:** [`src/lib/exec.ts`](https://github.com/example/alpha/blob/main/src/lib/exec.ts#L3) (lines 3)
**Project:** alpha
**Severity:** HIGH_BUG  •  **Confidence:** medium  •  **Slug:** `other-race`

## Owners

**Suggested assignee:** `bob@example.invalid` _(via last-committer)_

## Finding

Lock released before write: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Recent committers (`git log`)

- Bob <bob@example.invalid> (2026-09-01)
