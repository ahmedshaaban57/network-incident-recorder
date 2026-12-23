#!/usr/bin/env sh
# Record HTTP/2 (curl) and HTTP/3 (aioquic) requests with known server delays, plus the TLS key logs that
# let TShark read them. Isolated like run_tls_capture.sh: private network + mount namespace, loopback only.
# Needs root (unshare), tcpdump, curl, openssl, node 20+, and a Python with aioquic (QUIC_PY, see
# lab/quic-requirements.txt; lab only). The certificate is made per run and deleted; only the session keys
# of this throwaway run are kept. Every output file is overwritten on each run.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out/h2h3}"
mkdir -p "$OUT"
: > "$OUT/h2-keylog.txt"
: > "$OUT/h3-keylog.txt"
exec unshare -mn sh "$HERE/h2_h3_inner.sh" "$HERE" "$OUT"
