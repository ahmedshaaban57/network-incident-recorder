#!/usr/bin/env sh
# Record an HTTP/3 (QUIC) client talking to the lab server, with tcpdump as ground truth and a
# TLS key log (SSLKEYLOGFILE format, written by aioquic) so TShark can decrypt the QUIC handshake
# and check which packet really carries the client's Finished. Isolated like run_tls_capture.sh:
# private network + mount namespace, loopback only, 25 ms added each way by
# lab/udp_delay_proxy.py (50 ms RTT). Needs root (unshare), tcpdump, openssl, and a Python with aioquic (QUIC_PY, see
# lab/quic-requirements.txt; lab only, nir itself does not use it).
# The certificate and key are made per run and deleted; only the session keys of this
# throwaway run are kept (quic-keylog.txt). Every output file is overwritten on each run.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out-quic}"
mkdir -p "$OUT"
: > "$OUT/quic-keylog.txt"
exec unshare -mn sh "$HERE/quic_inner.sh" "$HERE" "$OUT"
