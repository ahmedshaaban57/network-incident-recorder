#!/usr/bin/env sh
# Record curl talking HTTPS (TLS 1.3 and 1.2) to the lab servers, with tcpdump as ground truth
# and SSLKEYLOGFILE so TShark can decrypt the HTTP inside. Isolated like run_capture.sh: private
# network + mount namespace, loopback only. Needs root (unshare), tcpdump, curl, openssl.
# The certificate and key are generated per run in a temp dir and deleted; only the session
# keys of this throwaway lab run are kept (tls-keylog.txt) so the capture can be decrypted.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out-tls}"
mkdir -p "$OUT"
rm -f "$OUT"/*
exec unshare -mn sh "$HERE/tls_inner.sh" "$HERE" "$OUT"
