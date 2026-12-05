#!/usr/bin/env bash
# Build the stage-1 nsmbit binary package.
#
# The package is the downloadable artifact for T-1-2: the release `nsmbit`
# binary, its help text, and a SHA256SUMS file inside a deterministic archive.
# A plain `nsmbit-linux-x86_64` plus `.sha256` is also left in dist/ so a user
# can download and verify the executable without unpacking.
#
# Usage: scripts/ci/package-nsmbit.sh [dist-dir] [binary]
set -euo pipefail

DIST_DIR="${1:-dist}"
BINARY="${2:-target/release/nsmbit}"
VERSION="$(awk -F'"' '/^version[[:space:]]*=/{print $2; exit}' Cargo.toml)"
if [ -z "$VERSION" ]; then
    echo "error: cannot read the package version from Cargo.toml" >&2
    exit 1
fi
NAME="nsmbit-${VERSION}-linux-x86_64"
STAGE="${DIST_DIR}/${NAME}"

if [ ! -f "$BINARY" ]; then
    echo "error: nsmbit binary is missing: $BINARY" >&2
    exit 1
fi
if [ ! -x "$BINARY" ]; then
    echo "error: nsmbit binary is not executable: $BINARY" >&2
    exit 1
fi

rm -rf "$STAGE"
mkdir -p "$STAGE"

# Distribution files keep conventional modes. These are not capture evidence;
# pcapng/JSON produced by a capture remain 0600.
install -m 0755 "$BINARY" "$STAGE/nsmbit"
"$BINARY" --help > "$STAGE/USAGE.txt"
"$BINARY" capture --help >> "$STAGE/USAGE.txt"
chmod 0644 "$STAGE/USAGE.txt"

(
    cd "$STAGE"
    sha256sum nsmbit USAGE.txt > SHA256SUMS
    chmod 0644 SHA256SUMS
    sha256sum -c SHA256SUMS
)

(
    cd "$DIST_DIR"
    tar --sort=name \
        --mtime='2026-01-01 00:00:00 UTC' \
        --owner=0 \
        --group=0 \
        --numeric-owner \
        -czf "${NAME}.tar.gz" "$NAME"
    sha256sum "${NAME}.tar.gz" > "${NAME}.tar.gz.sha256"
)

install -m 0755 "$BINARY" "$DIST_DIR/nsmbit-linux-x86_64"
(
    cd "$DIST_DIR"
    sha256sum nsmbit-linux-x86_64 > nsmbit-linux-x86_64.sha256
    chmod 0644 nsmbit-linux-x86_64.sha256
    sha256sum -c nsmbit-linux-x86_64.sha256
)

rm -rf "$STAGE"
echo "package=${DIST_DIR}/${NAME}.tar.gz"
echo "sha256_file=${DIST_DIR}/${NAME}.tar.gz.sha256"
echo "plain_binary=${DIST_DIR}/nsmbit-linux-x86_64"
