#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Takes the advisory snapshot a release ships (docs/supply-chain.md).

    python3 xtask/advisories/snapshot.py --out DIR
        [--crate-db CHECKOUT] [--commit SHA] [--open-zip ECOSYSTEM=FILE ...]
        [--now SECONDS]

Writes DIR (which must not exist) with:

- crate-db/crates/<crate>/<id>.md: the advisories of the crate advisory
  database (A1 in THIRD_PARTY_NOTICES.md), from a clone of its repository
  at its newest commit, or at --commit, or from the git checkout given as
  --crate-db, which must be clean: nothing changed, untracked or ignored;
- open-db/<ecosystem>/<id>.json: the open vulnerability data (A2) for each
  ecosystem A2 gives an address for, from its archive, downloaded or given
  as --open-zip;
- manifest.json: the format, when the data was taken (the clock as the
  run starts, or --now in seconds since the epoch, for tests), each source
  (the crate database's commit and its date; each archive's address,
  SHA-256 and date), the files left out and why, and every file written
  with its SHA-256.

The addresses are read from THIRD_PARTY_NOTICES.md, the one file that
names outside projects: the "Snapshot address" lines under A1 and A2.

Prints the SHA-256 of manifest.json, which the release build pins
(ISONOMIC_AUDIT_SNAPSHOT_SHA256). The crate database covers the crate
registry; the open data is taken for the ecosystems it alone covers.

The downloads are untrusted: only regular files with plain names are
taken, each at most 1 MiB (the scanner's limit; larger ones are listed as
left out), and each open-data file must parse as JSON.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

FORMAT = 1
MAX_FILE = 1024 * 1024
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
NOTICES = Path(__file__).resolve().parents[2] / "THIRD_PARTY_NOTICES.md"
ADDRESS = re.compile(r"^- Snapshot address(?: \((\w+)\))?: `([^`\s]+)`$")


def read_sources(notices):
    """The addresses under A1 (the crate database) and A2 (one for each
    ecosystem of the open data) in the notices file."""
    sources, section = {"crate-db": None, "open-db": {}}, None
    for line in notices.read_text().splitlines():
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        m = ADDRESS.match(line.strip())
        if not m:
            continue
        if section == "A1" and m.group(1) is None:
            sources["crate-db"] = m.group(2)
        elif section == "A2" and m.group(1):
            sources["open-db"][m.group(1)] = m.group(2)
    if not sources["crate-db"] or not sources["open-db"]:
        sys.exit(f"{notices} gives no snapshot address under A1 or A2")
    return sources


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git(checkout, *args):
    return subprocess.run(
        ["git", "-C", str(checkout), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def clone_crate_db(dest, url, commit):
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    git(dest, "config", "core.symlinks", "false")
    git(dest, "fetch", "-q", "--depth", "1", url, commit or "HEAD")
    git(dest, "checkout", "-q", "FETCH_HEAD")
    return url


def refuse_unclean(checkout):
    """A checkout given as --crate-db must hold exactly its commit: what
    the manifest records is that commit, so nothing changed, untracked or
    ignored may be taken in its name."""
    state = git(checkout, "status", "--porcelain", "--untracked-files=all", "--ignored")
    if state:
        sys.exit(
            f"{checkout} is not a clean checkout of its commit; commit, remove or "
            f"clean these first:\n{state}"
        )


def take_crate_db(checkout, out, files, skipped):
    crates = Path(checkout) / "crates"
    if not crates.is_dir():
        sys.exit(f"{checkout} has no crates directory")
    for crate in sorted(crates.iterdir()):
        if crate.is_symlink() or not crate.is_dir() or not NAME.match(crate.name):
            skipped.append({"path": f"crates/{crate.name}", "why": "not a plain directory"})
            continue
        for item in sorted(crate.iterdir()):
            rel = f"crate-db/crates/{crate.name}/{item.name}"
            if item.is_symlink() or not item.is_file() or not NAME.match(item.name):
                skipped.append({"path": rel, "why": "not a plain file"})
            elif not item.name.endswith(".md"):
                continue
            elif item.stat().st_size > MAX_FILE:
                skipped.append({"path": rel, "why": "larger than 1 MiB"})
            else:
                write(out, rel, item.read_bytes(), files)


def download(url, dest):
    request = urllib.request.Request(url, headers={"User-Agent": "advisory-snapshot"})
    with urllib.request.urlopen(request, timeout=600) as response, open(dest, "wb") as f:
        shutil.copyfileobj(response, f)
        return response.headers.get("Last-Modified", "")


def take_open(ecosystem, archive, out, files, skipped):
    with zipfile.ZipFile(archive) as z:
        for info in sorted(z.infolist(), key=lambda i: i.filename):
            rel = f"open-db/{ecosystem}/{info.filename}"
            if info.is_dir():
                continue
            if not NAME.match(info.filename) or not info.filename.endswith(".json"):
                skipped.append({"path": rel, "why": "not a plain file name"})
                continue
            if info.file_size > MAX_FILE:
                skipped.append({"path": rel, "why": "larger than 1 MiB"})
                continue
            with z.open(info) as member:
                data = member.read(MAX_FILE + 1)
            if len(data) > MAX_FILE:
                skipped.append({"path": rel, "why": "larger than 1 MiB"})
                continue
            try:
                json.loads(data)
            except ValueError:
                skipped.append({"path": rel, "why": "not JSON"})
                continue
            write(out, rel, data, files)


def write(out, rel, data, files):
    path = out / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    files[rel] = sha256(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--crate-db", type=Path, help="a git checkout to take instead of a clone")
    parser.add_argument("--commit", help="the crate database commit to clone")
    parser.add_argument("--open-zip", action="append", default=[], metavar="ECOSYSTEM=FILE")
    parser.add_argument("--now", type=int, help="the time to record, for tests (seconds)")
    args = parser.parse_args()
    if args.out.exists():
        sys.exit(f"{args.out} already exists")
    sources = read_sources(NOTICES)
    if any("=" not in item for item in args.open_zip):
        sys.exit("--open-zip takes ECOSYSTEM=FILE")
    given = dict(item.split("=", 1) for item in args.open_zip)
    unknown = set(given) - set(sources["open-db"])
    if unknown:
        sys.exit(f"no open-data source for {', '.join(sorted(unknown))}")
    if args.crate_db:
        refuse_unclean(args.crate_db)

    # When the data is taken: now, not when the release was tagged.
    epoch = time.time() if args.now is None else args.now
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
    args.out.mkdir(parents=True)
    try:
        sha = take(args, sources, given, created)
    except BaseException:
        # A snapshot cut short is not left for a release to pick up.
        shutil.rmtree(args.out, ignore_errors=True)
        raise
    print(sha)


def take(args, sources_in, given, created):
    files, skipped, sources = {}, [], {}
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        if args.crate_db:
            checkout, url = args.crate_db, git(args.crate_db, "remote", "get-url", "origin")
        else:
            checkout = work / "crate-db"
            url = clone_crate_db(checkout, sources_in["crate-db"], args.commit)
        sources["crate-db"] = {
            "url": url,
            "commit": git(checkout, "rev-parse", "HEAD"),
            "date": git(checkout, "show", "-s", "--format=%cI", "HEAD"),
        }
        take_crate_db(checkout, args.out, files, skipped)
        sources["open-db"] = {}
        for ecosystem, url in sorted(sources_in["open-db"].items()):
            if ecosystem in given:
                archive, url, date = Path(given[ecosystem]), f"file:{given[ecosystem]}", ""
            else:
                archive = work / f"{ecosystem}.zip"
                date = download(url, archive)
            sources["open-db"][ecosystem] = {
                "url": url,
                "sha256": sha256(archive.read_bytes()),
                "date": date,
            }
            take_open(ecosystem, archive, args.out, files, skipped)

    manifest = {
        "format": FORMAT,
        "created": created,
        "sources": sources,
        "skipped": skipped,
        "files": dict(sorted(files.items())),
    }
    data = (json.dumps(manifest, indent=1, sort_keys=False) + "\n").encode()
    (args.out / "manifest.json").write_bytes(data)
    return sha256(data)


if __name__ == "__main__":
    main()
