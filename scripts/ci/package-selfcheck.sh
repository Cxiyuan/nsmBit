#!/usr/bin/env bash
# Build the stage-0 real-machine self-check package.
#
# The package is the documented FP-0.3 deliverable: the release probe binary,
# scripts/selfcheck/run-selfcheck.sh, its USAGE.md, and a SHA256SUMS file. CI
# uploads the tarball and the sibling .sha256 so a user can download, verify
# and run it on a target machine without the build toolchain.
#
# Usage: scripts/ci/package-selfcheck.sh [dist-dir] [binary]
set -euo pipefail

DIST_DIR="${1:-dist}"
BINARY="${2:-target/release/nsmbit-probe}"
VERSION="$(awk -F'"' '/^version[[:space:]]*=/{print $2; exit}' Cargo.toml)"
if [ -z "$VERSION" ]; then
    echo "error: cannot read the package version from Cargo.toml" >&2
    exit 1
fi
NAME="nsmbit-probe-${VERSION}-linux-x86_64"
STAGE="${DIST_DIR}/${NAME}"

for required in "$BINARY" scripts/selfcheck/run-selfcheck.sh scripts/selfcheck/USAGE.md; do
    if [ ! -f "$required" ]; then
        echo "error: required package input is missing: $required" >&2
        exit 1
    fi
done
if [ ! -x "$BINARY" ]; then
    echo "error: probe binary is not executable: $BINARY" >&2
    exit 1
fi

rm -rf "$STAGE"
mkdir -p "$STAGE/scripts/selfcheck"

# Distribution files keep conventional modes (binary/script 0755, text 0644).
# These are not capture evidence; pcapng/JSON created by the probe remain 0600.
install -m 0755 "$BINARY" "$STAGE/nsmbit-probe"
install -m 0755 scripts/selfcheck/run-selfcheck.sh \
    "$STAGE/scripts/selfcheck/run-selfcheck.sh"
install -m 0644 scripts/selfcheck/USAGE.md "$STAGE/scripts/selfcheck/USAGE.md"

(
    cd "$STAGE"
    sha256sum nsmbit-probe \
        scripts/selfcheck/run-selfcheck.sh \
        scripts/selfcheck/USAGE.md > SHA256SUMS
    chmod 0644 SHA256SUMS
    sha256sum -c SHA256SUMS
)

# Deterministic archive metadata makes the .sha256 reproducible for identical
# inputs. The tarball keeps the modes set above.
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
echo "package=${DIST_DIR}/${NAME}.tar.gz"
echo "sha256_file=${DIST_DIR}/${NAME}.tar.gz.sha256"
