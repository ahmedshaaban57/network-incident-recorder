#!/usr/bin/env sh
# Runs inside the namespaces created by run_tls_capture.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$TMP/resolv.conf"
mount --bind "$TMP/resolv.conf" /etc/resolv.conf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=lab.test" -addext "subjectAltName=DNS:*.lab.test" \
    -keyout "$TMP/lab.key" -out "$TMP/lab.crt" 2>/dev/null
tcpdump -i lo -U -w "$OUT/tls.pcap" "udp port 53 or tcp port 8443" 2>"$OUT/tcpdump.log" & TD=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 800 & DNS=$!
(cd "$HERE" && python3 https_server.py 8443 "$TMP/lab.crt" "$TMP/lab.key" --slow-tls-ms 600) & WEB=$!
sleep 1.5
export SSLKEYLOGFILE="$OUT/tls-keylog.txt"
W='%{json}\n'
run() { # NAME IDS_JSON curl-args...
  name="$1"; ids="$2"; shift 2
  S=$(date +%s.%N)
  curl -s --noproxy "*" --cacert "$TMP/lab.crt" --http1.1 "$@" > "$OUT/curl-$name.json" || true
  printf '{"started_at": "%s", "request_ids": [%s]}\n' "$S" "$ids" > "$OUT/curl-$name.meta.json"
  sleep 0.3
}
# tls-001: ordinary TLS 1.3
run tls-001 '"tls-001"' -o /dev/null -H "X-Request-ID: tls-001" -w "$W" https://fast.lab.test:8443/delay/0
# tls-002: server stalls 600 ms inside the handshake (SNI callback): the delay starts in TLS
run tls-002 '"tls-002"' -o /dev/null -H "X-Request-ID: tls-002" -w "$W" https://slow-tls.lab.test:8443/delay/0
# tls-003: TLS 1.2 (different message flow: client Finished is not the end of the handshake)
run tls-003 '"tls-003"' --tls-max 1.2 -o /dev/null -H "X-Request-ID: tls-003" -w "$W" https://tls12.lab.test:8443/delay/50
# tls-004 + tls-005: the second transfer reuses the TLS connection (no handshake at all)
run tls-004-005 '"tls-004", "tls-005"' -o /dev/null -H "X-Request-ID: tls-004" -w "$W" https://reuse.lab.test:8443/delay/100 \
    --next --noproxy "*" --cacert "$TMP/lab.crt" --http1.1 -o /dev/null -H "X-Request-ID: tls-005" -w "$W" https://reuse.lab.test:8443/delay/100
sleep 1
kill $DNS $WEB
kill -INT $TD; wait $TD 2>/dev/null || true
