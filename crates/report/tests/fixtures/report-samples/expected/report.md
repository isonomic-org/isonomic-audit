# Vulnerability Scan Report

| Field | Value |
|-------|-------|
| Project | alpha |
| Date | 2026-11-10T12:00:00.000Z |
| Files tracked | 2 |
| Files analyzed | 2 |
| Total findings | 7 |

## Summary

| Severity | Count |
|----------|-------|
| CRITICAL | 1 |
| HIGH | 2 |
| MEDIUM | 1 |
| HIGH_BUG | 1 |
| BUG | 1 |

## CRITICAL (1)

### SQL built from req.query

- **File:** `src/api/users.ts`
- **Recent committers:** Alice <alice@example.invalid>
- **Lines:** 12, 14, 19
- **Slug:** sql-injection
- **Confidence:** high
- **Revalidation:** confirmed
- **Reasoning:** Checked by hand (true-positive).

SQL built from req.query: the value reaches the sink unchecked.

**Recommendation:** Validate the value before use.

---

## HIGH (2)

### Unescaped HTML in profile

- **File:** `src/api/users.ts`
- **Recent committers:** Alice <alice@example.invalid>
- **Lines:** 7
- **Slug:** xss
- **Confidence:** high
- **Revalidation:** ~~false positive~~
- **Reasoning:** Checked by hand (false-positive).

Unescaped HTML in profile: the value reaches the sink unchecked.

**Recommendation:** Validate the value before use.

---

### Shell command from input

- **File:** `src/lib/exec.ts`
- **Recent committers:** Bob <bob@example.invalid>
- **Lines:** 22, 23
- **Slug:** command-injection
- **Confidence:** high
- **Revalidation:** uncertain
- **Reasoning:** Checked by hand (uncertain).

Shell command from input: the value reaches the sink unchecked.

**Recommendation:** Validate the value before use.

---

## MEDIUM (1)

### Redirect to a request parameter

- **File:** `src/api/users.ts`
- **Recent committers:** Alice <alice@example.invalid>
- **Lines:** 40
- **Slug:** open-redirect
- **Confidence:** high

Redirect to a request parameter: the value reaches the sink unchecked.

**Recommendation:** Validate the value before use.

---

## HIGH_BUG (1)

### Lock released before write

- **File:** `src/lib/exec.ts`
- **Recent committers:** Bob <bob@example.invalid>
- **Lines:** 3
- **Slug:** other-race
- **Confidence:** medium

Lock released before write: the value reaches the sink unchecked.

**Recommendation:** Validate the value before use.

---

## BUG (1)

### Possible null dereference

- **File:** `src/lib/exec.ts`
- **Recent committers:** Bob <bob@example.invalid>
- **Lines:** 9
- **Slug:** other-null
- **Confidence:** high
- **Revalidation:** uncertain
- **Reasoning:** Checked by hand (duplicate).

Possible null dereference: the value reaches the sink unchecked.

**Recommendation:** Validate the value before use.

---

