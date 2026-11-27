# [BUG] Possible null dereference

**File:** [`src/lib/exec.ts`](https://github.com/example/alpha/blob/main/src/lib/exec.ts#L9) (lines 9)
**Project:** alpha
**Severity:** BUG  •  **Confidence:** high  •  **Slug:** `other-null`

## Owners

**Suggested assignee:** `bob@example.invalid` _(via last-committer)_

## Finding

Possible null dereference: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Revalidation

**Verdict:** duplicate

Checked by hand (duplicate).

## Recent committers (`git log`)

- Bob <bob@example.invalid> (2026-09-01)
