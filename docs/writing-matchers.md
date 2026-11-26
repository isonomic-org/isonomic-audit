# Writing project matchers

A project matcher is data, never code. Each file in
`.isonomic-audit/matchers/*.toml` (in the codebase being audited) holds one
matcher. They load in file-name order after the built-ins, and `scan` runs
them like any other matcher.

```toml
version = 1
slug = "queue-consumer"                  # lowercase kebab-case, unique
description = "Queue consumers that form an untrusted job boundary"
noiseTier = "noisy"                      # precise, normal or noisy
filePatterns = ["src/**/*.{ts,js}"]
excludeFilePatterns = ["**/*.test.{ts,js}"]
closesSurfaceIds = ["queue-consumers"]
examples = ["new Worker(", "JOB.data"]   # each must be matched by a pattern

[requires]                               # optional gate: either list may pass
tech = ["bullmq"]
sentinelFiles = ["package.json"]

[[patterns]]
source = 'new\s+Worker\s*\('
label = "Worker registration"

[[patterns]]
source = 'job\.data'
flags = "i"                              # i, m or im
label = "Job payload"
```

Each pattern that hits a file gives one candidate, with every line it hit
and the first hit's surrounding lines as the snippet.

## What is refused

A file that breaks any rule stops the scan with the file's name and the
reason.

- Unknown fields, and a version other than 1.
- A slug already used by a built-in or by an earlier file.
- Globs that are absolute, use `\`, `..` or `.`, start with `!` or `#`,
  are catch-alls (`**/*`, `**/*.*`), match every one of `README.md`,
  `src/index.ts`, `.env` and `deep/a/config.yaml`, contain no letter or
  digit, or have more than 3 brace groups, 16 commas or 12 stars.
- Patterns over 500 characters, or with backreferences, look-behind,
  nested quantifiers such as `(a+)+`, quantified alternations such as
  `(a|aa)+`, two wildcards such as `.*x.*`, repeat counts over 1000, or a
  match on the empty string.
- An example that no pattern matches.
- More than 32 globs, patterns or tech tags, more than 64 examples or
  surface IDs, or more than 64 files.
