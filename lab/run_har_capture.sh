#!/usr/bin/env sh
# Record a HAR produced by upstream mitmproxy (mitmdump --set hardump=...) while curl sends
# requests through it to the lab DNS/HTTP servers. Same isolation as run_capture.sh (private
# network + mount namespace). Needs root, curl, iproute2 and mitmdump (MITMDUMP=/path/to/mitmdump).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out/har}"
MITMDUMP="${MITMDUMP:-mitmdump}"
mkdir -p "$OUT"
rm -f "$OUT"/mitmproxy.har "$OUT"/curl-*.json
exec unshare -mn sh "$HERE/har_inner.sh" "$HERE" "$OUT" "$MITMDUMP"
