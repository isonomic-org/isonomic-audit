# [MEDIUM] Second fetch of a user URL

**File:** `main.go` (lines 44)
**Project:** beta
**Severity:** MEDIUM  •  **Confidence:** high  •  **Slug:** `ssrf`

## Finding

Second fetch of a user URL: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Revalidation

**Verdict:** accepted-risk

Checked by hand (accepted-risk).
