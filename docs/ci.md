# CI integration

Spec section 8. Three pieces ship from this repo.

## Release (`.github/workflows/release.yml`)

A tag `vX.Y.Z` that matches the workspace version builds `isonomic-audit`
for Linux x86-64 (static), writes `SHA256SUMS`, attests the build
provenance of the archive, and publishes the release. The workflow uses
Linux runners only; on macOS, build from source with
`cargo install --locked --path crates/cli`.

## Action (`action/`)

A composite action: downloads one release for the runner, checks it against
`SHA256SUMS`, against the `sha256` input when given, and against its
provenance attestation, puts the binary on `PATH`, and runs one command
when `args` is set.

## Reusable workflow (`.github/workflows/audit.yml`)

Each repository calls it from its own `.github`, pinned to a full commit
SHA. The install script is inlined in the workflow so that the pin covers
it; `cargo xtask ci` fails if the copies drift from `action/install.sh`.

```yaml
jobs:
  audit:
    uses: isonomic-org/isonomic-audit/.github/workflows/audit.yml@<sha>
    permissions:
      contents: read
      security-events: write
      pull-requests: write
    secrets: inherit
    with:
      version: v0.1.0
```

| Job | Runs | What it does |
|---|---|---|
| `scan` | every pull request, no secrets | `scan --diff origin/<base> --summary-out`: matcher slugs and candidate counts in the job summary. Informational, except that a high-severity Solidity lint on a changed contract fails the job and is listed with its lint ID, file and line (`docs/solidity.md`) |
| `analyze` | when the repository variable `ISONOMIC_AUDIT_AI` is `true`, same-repo pull requests only | `process --diff` with `--max-tokens`, then, when it produced a finding at any severity, `revalidate --fail-on` under the same token cap, SARIF to code scanning and the PR comment; the data directory is deleted. The check fails when a finding at or above `fail-on` is still standing after revalidation, or when the run itself failed, hit the token cap, or hit another budget before every file was investigated |

On a pull request both jobs read `.isonomic-audit/audit.toml` from the
base commit, not from the pull request head, and pass it with `--config`;
with no file at the base, the built-in defaults apply. The config decides
where the API key is sent and which matchers and gates run, so a change to
it takes effect once it is merged. The files analysed are still the head's.
A release without `--config` gets the base copy written over the
checkout's file instead.

The binary sends the API key only to the default endpoint's host. A base
config whose `ai.baseUrl` names another host fails the run unless the
caller names that host in the `trusted-host` input (`host` or
`host:port`), which the workflow passes as `ISONOMIC_AUDIT_TRUSTED_HOST`.
The same rule holds outside CI: set the variable to use another endpoint.
The endpoint must use https; plain http is accepted only for a loopback
host such as `localhost`.

Neither job builds or runs anything from the checkout. On a public
repository both commands get `--public`: the comment and the log carry
counts only, and finding details leave the job only as the SARIF upload.
Nothing is uploaded as an artifact or cached.

`analyze` treats `process` exit 1 with a comment written as "findings, go
on to revalidation", and exit 1 without one (an errored batch or a quota
stop) as a failed run.

Revalidation's variant passes (`docs/lenses.md`) do not run in `analyze`:
they are only for findings of a full `process` run, `analyze` runs
`process --diff`, and `revalidate` defaults to none when `CI` or
`GITHUB_ACTIONS` is set (an explicit `--max-variant-passes` overrides it).
