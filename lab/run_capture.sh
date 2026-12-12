#!/usr/bin/env sh
# Record a real capture of curl talking to local DNS + HTTP servers, fully isolated in a
# private network + mount namespace (loopback only; the host's resolv.conf and routes are
# untouched). Requires root (unshare), tcpdump, curl, iproute2. Output: lab/out/
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out}"
mkdir -p "$OUT"
rm -f "$OUT"/capture.pcap "$OUT"/curl-*.json
exec unshare -mn sh "$HERE/lab_inner.sh" "$HERE" "$OUT"
