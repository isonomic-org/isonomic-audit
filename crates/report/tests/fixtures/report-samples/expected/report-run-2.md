# Vulnerability Scan Report

| Field | Value |
|-------|-------|
| Project | alpha |
| Date | 2026-11-10T12:00:00.000Z |
| Files tracked | 1 |
| Files analyzed | 1 |
| Total findings | 4 |

## Summary

| Severity | Count |
|----------|-------|
| CRITICAL | 0 |
| HIGH | 1 |
| MEDIUM | 0 |
| HIGH_BUG | 1 |
| BUG | 1 |

## HIGH (1)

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

