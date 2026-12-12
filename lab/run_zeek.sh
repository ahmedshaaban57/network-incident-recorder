#!/usr/bin/env sh
# Run pinned Zeek 9.0.2 (official image, unpacked by tools/fetch_zeek.sh) offline over a capture,
# the way a passive sensor would see the same traffic. Default ASCII TSV logs, local.zeek policy.
#   sh lab/run_zeek.sh PCAP OUTDIR [ZEEK_ROOTFS]
# Variants (environment):
#   NIR_REQUEST_ID=1  also load lab/zeek/nir-request-id.zeek (adds request_id to http.log)
#   ZEEK_JSON=1       write JSON logs (LogAscii::use_json=T) instead of TSV
# -C: ignore checksums (loopback captures carry offloaded, unset checksums).
set -e
PCAP="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"; OUT="$2"
ROOT="${3:-${ZEEK_ROOTFS:-/home/user/upstream/zeek-9.0.2/rootfs}}"
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"
WORK="$ROOT/tmp/nir-zeek.$$"
mkdir -p "$WORK"
cp "$PCAP" "$WORK/in.pcap"
ARGS="-C -r in.pcap local"
if [ "$NIR_REQUEST_ID" = "1" ]; then
  cp "$(dirname "$0")/zeek/nir-request-id.zeek" "$WORK/"; ARGS="$ARGS nir-request-id.zeek"
fi
[ "$ZEEK_JSON" = "1" ] && ARGS="$ARGS LogAscii::use_json=T"
chroot "$ROOT" sh -c "cd /tmp/nir-zeek.$$ && /usr/local/zeek/bin/zeek --version && /usr/local/zeek/bin/zeek $ARGS"
rm -f "$OUT"/*.log
for f in "$WORK"/*.log; do cp "$f" "$OUT/"; done
printf '{"zeek": "9.0.2", "image": "zeek/zeek@sha256:72ce114e08861889004732ca3f65744eb9b5b6ac69940e9633c58a496eb0f320", "binary_sha256": "%s", "pcap": "%s", "pcap_sha256": "%s", "args": "%s"}\n' \
  "$(sha256sum "$ROOT/usr/local/zeek/bin/zeek" | cut -d' ' -f1)" "$(basename "$PCAP")" "$(sha256sum "$PCAP" | cut -d' ' -f1)" "$ARGS" > "$OUT/zeek-run.json"
rm -rf "$WORK"
ls "$OUT"
