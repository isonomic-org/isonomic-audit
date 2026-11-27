# [HIGH] Fetch of a user URL

**File:** `main.go` (lines 30)
**Project:** beta
**Severity:** HIGH  •  **Confidence:** high  •  **Slug:** `ssrf`

## Finding

Fetch of a user URL: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Revalidation

**Verdict:** true-positive

Checked by hand (true-positive).
