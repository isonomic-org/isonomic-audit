# [MEDIUM] Redirect to a request parameter

**File:** [`src/api/users.ts`](https://github.com/example/alpha/blob/main/src/api/users.ts#L40) (lines 40)
**Project:** alpha
**Severity:** MEDIUM  •  **Confidence:** high  •  **Slug:** `open-redirect`

## Owners

**Suggested assignee:** `oncall@example.invalid` _(via oncall)_

**Teams:**
- App Security (`app-sec`)

**Current on-call:**
- Oncall Person <oncall@example.invalid> • [@oncall-gh](https://github.com/oncall-gh)

**Managers:**
- <mgr@example.invalid>

## Finding

Redirect to a request parameter: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Top contributors

- Top Contributor <top@example.invalid> (score: 0.88)

## Recent committers (`git log`)

- Alice <alice@example.invalid> (2026-10-20)
