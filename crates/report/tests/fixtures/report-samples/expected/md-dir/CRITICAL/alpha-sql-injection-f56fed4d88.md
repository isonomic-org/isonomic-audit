# [CRITICAL] SQL built from req.query

**File:** [`src/api/users.ts`](https://github.com/example/alpha/blob/main/src/api/users.ts#L12-L19) (lines 12, 14, 19)
**Project:** alpha
**Severity:** CRITICAL  •  **Confidence:** high  •  **Slug:** `sql-injection`

## Owners

**Suggested assignee:** `oncall@example.invalid` _(via oncall)_

**Teams:**
- App Security (`app-sec`)

**Current on-call:**
- Oncall Person <oncall@example.invalid> • [@oncall-gh](https://github.com/oncall-gh)

**Managers:**
- <mgr@example.invalid>

## Finding

SQL built from req.query: the value reaches the sink unchecked.

## Recommendation

Validate the value before use.

## Revalidation

**Verdict:** true-positive

Checked by hand (true-positive).

## Top contributors

- Top Contributor <top@example.invalid> (score: 0.88)

## Recent committers (`git log`)

- Alice <alice@example.invalid> (2026-10-20)
