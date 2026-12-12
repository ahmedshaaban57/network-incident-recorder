#!/usr/bin/env sh
# Real Chrome (via pinned Playwright recordHar) against the lab DNS/HTTP servers, with tcpdump
# as ground truth. Isolated like run_capture.sh: private network + mount namespace, loopback
# only, resolv.conf bind-mounted inside the namespace. Needs root, tcpdump, node 22+,
# (cd tools/browser && npm ci), and CHROME=/path/to/chrome.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out-browser}"
mkdir -p "$OUT"
rm -f "$OUT"/*
exec unshare -mn sh "$HERE/browser_inner.sh" "$HERE" "$OUT" "${CHROME:-$(command -v google-chrome || command -v chromium)}"
