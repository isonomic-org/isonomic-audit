# [HIGH] Shell command from input

**File:** [`src/lib/exec.ts`](https://github.com/example/alpha/blob/main/src/lib/exec.ts#L22-L23) (lines 22, 23)
**Project:** alpha
**Severity:** HIGH  •  **Confidence:** high  •  **Slug:** `command-injection`

## Owners

**Suggested assignee:** `bob@example.invalid` _(via last-committer)_

## Finding

Shell command from input: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Revalidation

**Verdict:** uncertain

Checked by hand (uncertain).

## Recent committers (`git log`)

- Bob <bob@example.invalid> (2026-09-01)
