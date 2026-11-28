# [LOW] Verbose logging

**File:** [`src/lib/exec.ts`](https://github.com/example/alpha/blob/main/src/lib/exec.ts#L1) (lines 1)
**Project:** alpha
**Severity:** LOW  •  **Confidence:** high  •  **Slug:** `other-log`

## Owners

**Suggested assignee:** `bob@example.invalid` _(via last-committer)_

## Finding

Verbose logging: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Revalidation

**Verdict:** fixed

Checked by hand (fixed).

## Recent committers (`git log`)

- Bob <bob@example.invalid> (2026-09-01)
