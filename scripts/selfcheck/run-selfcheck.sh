#!/usr/bin/env bash
# Stage-0 real-machine self-check package runner.
#
# Usage:
#   sudo ./run-selfcheck.sh <iface> [output-dir]
#
# It writes a JSON self-check report, a short pcapng probe capture, logs and an
# archive next to them. Non-zero self-check/capture exit codes are preserved in
# summary.txt and the script exits non-zero after archiving the evidence.

set -euo pipefail

usage() {
    cat <<'EOF'
Usage: sudo ./run-selfcheck.sh <iface> [output-dir]

  <iface>       mirror/SPAN interface to inspect (for example eth1 or ens192)
  [output-dir]  directory for JSON/log/pcapng evidence (default: ./nsmbit-selfcheck-<UTC>)

Environment:
  NSMBIT_PROBE  path to the nsmbit-probe binary (default: ./nsmbit-probe or PATH)

Requires Linux x86_64, kernel >= 5.18 and root. ethtool is optional and only
used to report VLAN offload state.
EOF
}

if [ "$#" -lt 1 ]; then
    usage
    exit 2
fi

IFACE="$1"
OUTDIR="${2:-./nsmbit-selfcheck-$(date -u +%Y%m%dT%H%M%SZ)}"
OUTDIR="${OUTDIR%/}"

BIN="${NSMBIT_PROBE:-}"
if [ -z "$BIN" ]; then
    if [ -x ./nsmbit-probe ]; then
        BIN=./nsmbit-probe
    elif command -v nsmbit-probe >/dev/null 2>&1; then
        BIN="$(command -v nsmbit-probe)"
    else
        echo "error: nsmbit-probe not found; set NSMBIT_PROBE or put it on PATH" >&2
        exit 2
    fi
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "error: run this script as root (sudo) so XDP and promisc can be probed" >&2
    exit 3
fi

mkdir -p "$OUTDIR"

selfcheck_rc=0
"$BIN" selfcheck --iface "$IFACE" --json "$OUTDIR/selfcheck.json" 2>&1 \
    | tee "$OUTDIR/selfcheck.log" || selfcheck_rc=$?

capture_rc=0
"$BIN" capture --iface "$IFACE" --output "$OUTDIR/capture.pcapng" \
    --count 1000 --timeout 5 --snaplen 9000 2>&1 \
    | tee "$OUTDIR/capture.log" || capture_rc=$?

{
    echo "iface=$IFACE"
    echo "selfcheck_rc=$selfcheck_rc"
    echo "capture_rc=$capture_rc"
    echo "generated_at_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    uname -a
} > "$OUTDIR/summary.txt"

ARCHIVE="${OUTDIR}.tar.gz"
tar -czf "$ARCHIVE" -C "$(dirname "$OUTDIR")" "$(basename "$OUTDIR")"
echo "archive=$ARCHIVE"

if [ "$selfcheck_rc" -ne 0 ] || [ "$capture_rc" -ne 0 ]; then
    echo "selfcheck or capture reported a failure; the archive still contains the evidence" >&2
    exit 1
fi
