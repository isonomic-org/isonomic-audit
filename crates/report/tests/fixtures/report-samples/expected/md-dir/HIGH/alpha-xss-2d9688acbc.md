# [HIGH] Unescaped HTML in profile

**File:** [`src/api/users.ts`](https://github.com/example/alpha/blob/main/src/api/users.ts#L7) (lines 7)
**Project:** alpha
**Severity:** HIGH  •  **Confidence:** high  •  **Slug:** `xss`

## Owners

**Suggested assignee:** `oncall@example.invalid` _(via oncall)_

**Teams:**
- App Security (`app-sec`)

**Current on-call:**
- Oncall Person <oncall@example.invalid> • [@oncall-gh](https://github.com/oncall-gh)

**Managers:**
- <mgr@example.invalid>

## Finding

Unescaped HTML in profile: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Revalidation

**Verdict:** false-positive

Checked by hand (false-positive).

## Top contributors

- Top Contributor <top@example.invalid> (score: 0.88)

## Recent committers (`git log`)

- Alice <alice@example.invalid> (2026-10-20)
