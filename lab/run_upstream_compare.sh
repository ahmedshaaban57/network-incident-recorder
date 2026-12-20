#!/usr/bin/env sh
# Same lab scenario through pinned upstream tools (k6, blackbox_exporter) plus curl, with a
# packet capture as ground truth. Isolated like run_capture.sh. Needs root, tcpdump, curl,
# iproute2, and K6=/path/to/k6, BBE=/path/to/blackbox_exporter.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out/compare}"
mkdir -p "$OUT"
rm -f "$OUT"/*
exec unshare -mn sh "$HERE/compare_inner.sh" "$HERE" "$OUT" "${K6:-k6}" "${BBE:-blackbox_exporter}"
