# Supply-chain analysis

Track B4 (spec 5.10, "Supply chain: C6"). `crates/supply` checks what a
project installs against advisory data on disk, and runs as a project
analyzer, `supply`, in any project with a `Cargo.lock`, a
`package-lock.json`, an `npm-shrinkwrap.json`, a `.gitmodules`, or one of
the lockfiles it does not read yet (so that the notes can say so), at the
top or below it. It fetches nothing: it reads the project's files and the
advisory data the release ships and the operator provides.

The spec takes three rules from C6's supply-chain audit: advisories
matched to the lockfile, abandoned upstreams, and install-time scripts.
They are written here from the spec's statement of them; no text or code
of C6 is copied.

## What runs

| Slug | Tier | Reads |
|---|---|---|
| `supply-known-vulnerability` | precise | a locked package or a contract library whose version an advisory covers |
| `supply-unmaintained` | normal | a locked package or a contract library an advisory marks as unmaintained upstream |
| `supply-install-script` | noisy | a package npm records as running a script when it is installed (`hasInstallScript`) |

No candidate fails a direct scan on its own; they go to the model like
any other candidate.

### Lockfiles

- `Cargo.lock`: every package from the public registry. Path and git
  packages are the project's own or pinned by commit, and no advisory
  names them.
- `package-lock.json` and `npm-shrinkwrap.json`, lockfile versions 1 to 3:
  every package under `node_modules`, by its real name when it is
  installed under an alias (in version 1, a `version` of the form
  `npm:real-name@1.0.0`). Links, the project's own workspace packages,
  and packages resolved from git, a path or any address other than an
  https one are left out: they are not the registry's package of that
  name. Version 1 records no install scripts; the notes
  name such files.
- `yarn.lock`, `pnpm-lock.yaml` and `bun.lock` are not read yet; the notes
  name them.

A candidate is on the line that names the package. Lines come from one
index per file built in a single pass: for npm, every key that opens an
object, with or without spaces around the colon; for Cargo, each
package's name, version and source.

### Contract libraries

Each submodule in a `.gitmodules` file is a library; its path is relative
to the directory of that file, and one that leaves it is skipped. At most
1,000 submodules are read from one file; the notes name a file that has
more. The
library's version is what its checkout says: the name and version of a
`package.json` at its top or one directory below (a library repository
often keeps its published package in a subdirectory). A `foundry.lock`
beside the `.gitmodules` gives the pinned commit and tag, which the
message names. A library with no `package.json` in reach (not checked
out, or not a package) is named in the notes as not checked. A
`.gitmodules`, `foundry.lock` or library `package.json` that cannot be
read or parsed is named in the notes. The
candidate is on the submodule's `path = ` line.

A lockfile inside a library's directory is the library's own, not what
this project installs, and is not read.

Commit ranges in advisory data are not used: matching a pinned commit to
one needs the upstream's history, which the scan does not fetch.

## Advisory data

A release reads the advisory snapshot it ships, and nothing else (below).
A build without one, from source, reads three sources, once per scan when
there is something to check:

- **Shipped**: `crates/supply/advisories.json`, in the open form below,
  built into the binary. It is empty in this version (see below).
- **The crate advisory database**: the checkout the organization's
  dependency job uses, from the directory named by
  `ISONOMIC_AUDIT_ADVISORY_DB`, the variable the Rust analyzer reads
  (`docs/rs.md`). Vulnerabilities and `informational = "unmaintained"`
  notices are read; withdrawn advisories and other informational ones
  (unsound, notice) are not.
- **The open form**: every `.json` file under the directory named by
  `ISONOMIC_AUDIT_SUPPLY_DB`, walked eight levels deep. Each holds one
  advisory, or an array of them: `id`, `summary`, `references[].url`,
  `withdrawn`, and `affected[]` with `package.ecosystem` (`npm` or
  `crates.io`), `package.name`, `versions[]` and `ranges[]` of type
  `SEMVER` or `ECOSYSTEM` with `introduced`, `fixed` and `last_affected`
  events. `database_specific.informational = "unmaintained"`, on the
  advisory or on one affected entry, marks a notice that the package is
  abandoned. Other ecosystems and commit ranges are ignored. A version
  of one or two parts (`1`, `1.2`) is read with the rest zero; a range
  with a version that still cannot be read is left out whole, so a lost
  fix never leaves it open, and the notes count such ranges.

Both variables are the operator's; the scanned repository cannot set
them. Without them, or when one names something that is not a
directory, the notes say the check used the shipped data only, and why.

Versions in the crate database are compared under Cargo's requirement
rules, where `>= 1.2.0` does not take a prerelease: `1.3.0-alpha.1` of a
crate patched in 1.2.0 is reported as affected.
An advisory ID is reported once for a package, whichever sources hold it.

### The advisory snapshot

Each release takes a snapshot of the crate advisory database and of the
open data for npm (the crate database covers the crate registry), with
`xtask/advisories/snapshot.py`, in the release workflow on Linux:

    python3 xtask/advisories/snapshot.py --out advisory-snapshot

It clones the crate database at its newest commit (or `--commit`, or
takes a checkout given as `--crate-db`, which it refuses unless the
checkout is clean: no change, untracked or ignored file, so the files
taken are those of the commit recorded) and downloads the open data's
archive (or takes one given as `--open-zip npm=FILE`), from the
"Snapshot address" lines under A1 and A2 in `THIRD_PARTY_NOTICES.md`. It
writes:

- `crate-db/crates/<crate>/<id>.md`, the crate database's advisories;
- `open-db/npm/<id>.json`, the open data's records;
- `manifest.json`: `format` (1), `created` (when the data was taken:
  the clock as the run starts, not the release tag's commit time;
  `--now` sets it in tests), `sources` (the crate
  database's `url`, `commit` and commit `date`; for each archive its
  `url`, `sha256` and `Last-Modified` `date`), `skipped` (each file left
  out and why: a name that is not plain, a link, over 1 MiB, or open data
  that is not JSON) and `files`, every file written with its SHA-256.

It prints the SHA-256 of `manifest.json`. The release binary is built
with it (`ISONOMIC_AUDIT_SNAPSHOT_SHA256`), the snapshot goes in the
archive as `advisory-snapshot/` beside the binary, and it is also
published on its own, with `THIRD_PARTY_NOTICES.md` and `licenses/`, as
`isonomic-audit-advisory-snapshot.tar.gz`, in
`SHA256SUMS` and attested with the rest.

A scan takes the snapshot from the directory `ISONOMIC_AUDIT_ADVISORY_SNAPSHOT`
names (the operator's), or else `advisory-snapshot/` beside the
executable. Before the supply or Rust analyzer runs it checks, in
`crates/supply/src/snapshot.rs`:

- `manifest.json` is there, a regular file, and, in a release build, has
  the pinned SHA-256;
- it is of format 1, names the crate database's commit, and lists files
  only under `crate-db/crates/` (`.md`) and `open-db/` (`.json`), as
  plain relative paths with a SHA-256 each;
- every listed file is there, a regular file of at most 1 MiB, with that
  SHA-256, and nothing else is in the directory: no unlisted file, link
  or special file.

Any failure stops the scan with the reason (`advisory snapshot rejected:
...`); a release build with no snapshot stops the same way. The
advisories are read from the bytes that were checked, under the rules
above for each form, together with the shipped file; the directories
`ISONOMIC_AUDIT_ADVISORY_DB` and `ISONOMIC_AUDIT_SUPPLY_DB` name are not
read. The notes name the snapshot by its SHA-256, when it was taken and
the crate database's commit and date. The Rust analyzer's
`rs-known-vulnerabilities` is handed the crate database files' checked
texts, which go to its worker process with the request; it does not read
the snapshot's `crate-db/` directory again. A build from source without a
pin and without a snapshot reads the operator's directories, as above.

In a project with the `rust-chain` tag, the Rust analyzer's
`rs-known-vulnerabilities` reads the same crate database, so a vulnerable
crate there is a candidate under both slugs.

## What the scanned repository controls

Every file is read through `isonomic_audit_core::isolate`: a regular file
under the scanned directory, up to 32 MiB for a lockfile. A path that
leads outside it, by a symbolic link included, is not read and is named
in the notes. JSON and TOML are parsed with their nesting limits, so a
deeply nested file is an error, not a crash. At most 200 candidates are
reported for one file, and at most 20,000 for one project; the notes name
the files that had more.

## Not yet done

- `crates/supply/advisories.json` still holds no advisories: a release's
  data is its snapshot, refreshed at each release, and a snapshot is only
  as new as the release that took it.
- The open data for the crate registry: the crate database covers it.
- `yarn.lock`, `pnpm-lock.yaml` and `bun.lock`.
- Install-time code in Cargo packages (build scripts and procedural
  macros): a `Cargo.lock` does not record it, and reading it needs the
  package sources.
- Abandoned upstreams beyond what advisory data marks: C6 also weighs
  activity and maintainers, which needs the network.
- Libraries pinned by commit with no `package.json`: matching needs the
  upstream's history.

## Tests

`crates/supply/tests/`: `advisories.rs` (both forms of the data, range
order, the shipped file), `lockfiles.rs` (each lockfile form, submodules,
`foundry.lock`, paths), `analyzer.rs` (a vulnerable and a remediated case
for each rule, the notes, a symbolic link out of the project, the caps)
and `no_panic.rs` (property tests on arbitrary text).
`snapshot.rs` (a sound snapshot read with its sources; a missing one,
one other than the pinned one, a changed, removed or added file, a link,
and a manifest that is not one, all rejected; the analyzer reading the
snapshot in place of the directories).
`crates/cli/tests/supply.rs` runs a scan through the command line, with a
snapshot, and with a missing and a tampered one, which stop it.
`testdata/` holds small advisory databases in both forms, written for
these tests.
