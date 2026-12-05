#!/usr/bin/env python3
# Copyright 2026 Anud Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
"""Takes the advisory snapshot a release ships (docs/supply-chain.md).

    python3 xtask/advisories/snapshot.py --out DIR
        [--crate-db CHECKOUT] [--commit SHA] [--open-zip ECOSYSTEM=FILE ...]

Writes DIR (which must not exist) with:

- crate-db/crates/<crate>/<id>.md: the advisories of the crate advisory
  database (A1 in THIRD_PARTY_NOTICES.md), from a clone of its repository
  at its newest commit, or at --commit, or from the git checkout given as
  --crate-db;
- open-db/<ecosystem>/<id>.json: the open vulnerability data (A2) for each
  ecosystem in sources.json, from its archive, downloaded or given as
  --open-zip;
- manifest.json: the format, when the snapshot was taken, each source
  (the crate database's commit and its date; each archive's address,
  SHA-256 and date), the files left out and why, and every file written
  with its SHA-256.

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
import os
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
SOURCES = json.loads((Path(__file__).resolve().parent / "sources.json").read_text())


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git(checkout, *args):
    return subprocess.run(
        ["git", "-C", str(checkout), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def clone_crate_db(dest, commit):
    url = SOURCES["crate-db"]
    subprocess.run(["git", "init", "-q", str(dest)], check=True)
    git(dest, "config", "core.symlinks", "false")
    git(dest, "fetch", "-q", "--depth", "1", url, commit or "HEAD")
    git(dest, "checkout", "-q", "FETCH_HEAD")
    return url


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
    args = parser.parse_args()
    if args.out.exists():
        sys.exit(f"{args.out} already exists")
    given = dict(item.split("=", 1) for item in args.open_zip)
    unknown = set(given) - set(SOURCES["open-db"])
    if unknown:
        sys.exit(f"no open-data source for {', '.join(sorted(unknown))}")

    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))
    args.out.mkdir(parents=True)
    try:
        sha = take(args, given, created)
    except BaseException:
        # A snapshot cut short is not left for a release to pick up.
        shutil.rmtree(args.out, ignore_errors=True)
        raise
    print(sha)


def take(args, given, created):
    files, skipped, sources = {}, [], {}
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        if args.crate_db:
            checkout, url = args.crate_db, git(args.crate_db, "remote", "get-url", "origin")
        else:
            checkout = work / "crate-db"
            url = clone_crate_db(checkout, args.commit)
        sources["crate-db"] = {
            "url": url,
            "commit": git(checkout, "rev-parse", "HEAD"),
            "date": git(checkout, "show", "-s", "--format=%cI", "HEAD"),
        }
        take_crate_db(checkout, args.out, files, skipped)
        sources["open-db"] = {}
        for ecosystem, url in sorted(SOURCES["open-db"].items()):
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
