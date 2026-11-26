Your previous response parsed as JSON and its valid findings were accepted, but {{count}} finding(s) had invalid or missing fields and were rejected.

Do not redo the investigation and do not use tools. Re-emit ONLY the rejected findings listed below, corrected to satisfy the schema. Keep the substance (title, description, reasoning) unchanged — fix only the invalid fields.

{{findings}}

Return ONLY a JSON array in this exact shape, containing one entry per filePath with ONLY the corrected findings (do not repeat findings that were already accepted):

```json
[
  {
    "filePath": "relative/path/to/file.ts",
    "findings": [
      {
        "severity": "HIGH",
        "vulnSlug": "the-vuln-slug-or-other",
        "title": "Brief title of the issue",
        "description": "Detailed description",
        "lineNumbers": [10, 15],
        "recommendation": "How to fix this vulnerability",
        "confidence": "high"
      }
    ]
  }
]
```

`severity` must be one of `CRITICAL`, `HIGH`, `MEDIUM`, `HIGH_BUG`, or `BUG`. `confidence` must be one of `high`, `medium`, or `low` (lowercase). `lineNumbers` must be an array of numbers. `title`, `description`, `recommendation`, and `vulnSlug` must be strings.