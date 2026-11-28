#!/usr/bin/env bash
# Downloads one release of isonomic-audit for this runner, verifies it, and
# puts the binary on PATH. Needs VERSION (a release tag) and GH_TOKEN.
# SHA256, when set, is the expected checksum of the archive and pins it.
set -euo pipefail
repo=isonomic-org/isonomic-audit
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-musl ;;
  Darwin-arm64) target=aarch64-apple-darwin ;;
  Darwin-x86_64) target=x86_64-apple-darwin ;;
  *) echo "isonomic-audit has no release for $(uname -s) $(uname -m)" >&2; exit 2 ;;
esac
asset="isonomic-audit-$target.tar.gz"
dir="${RUNNER_TEMP:-/tmp}/isonomic-audit-$VERSION"
mkdir -p "$dir"
cd "$dir"
gh release download "$VERSION" --repo "$repo" --pattern "$asset" --pattern SHA256SUMS --clobber
sum() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
got="$(sum "$asset")"
want="$(awk -v a="$asset" '$2 == a || $2 == "*" a { print $1 }' SHA256SUMS)"
if [ -z "$want" ] || [ "$got" != "$want" ]; then
  echo "checksum mismatch for $asset" >&2; exit 2
fi
if [ -n "${SHA256:-}" ] && [ "$got" != "$SHA256" ]; then
  echo "$asset is not the pinned archive" >&2; exit 2
fi
gh attestation verify "$asset" --repo "$repo" >/dev/null
tar -xzf "$asset"
chmod +x isonomic-audit
echo "$dir" >> "$GITHUB_PATH"
