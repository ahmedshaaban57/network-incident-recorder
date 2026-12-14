#!/usr/bin/env sh
# Runs inside the namespaces created by run_otel_capture.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"; BIN="$3"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$TMP/resolv.conf"
mount --bind "$TMP/resolv.conf" /etc/resolv.conf
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy NO_PROXY no_proxy
tcpdump -i lo -U -w "$OUT/otel.pcap" "udp port 53 or tcp port 8081" 2>"$OUT/tcpdump.log" & TD=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 800 & DNS=$!
"$BIN/receiver" 4318 "$OUT/otel-traces.jsonl" & RCV=$!
"$BIN/server" 8081 & WEB=$!
sleep 1.5
# otel-001 fast; otel-002 slow DNS; otel-003 slow application; otel-004 first DNS query lost
# (Go resolver retries with a new id); otel-005/006 two requests on one keep-alive connection.
"$BIN/client" http://fast.lab.test:8081/delay/0 http://slow-dns-otel.lab.test:8081/delay/0 \
    http://app.lab.test:8081/delay/1500 http://drop-first-otel.lab.test:8081/delay/0 \
    http://reuse.lab.test:8081/delay/100 http://reuse.lab.test:8081/delay/100 > "$OUT/client.log" 2>&1
sleep 1
kill $DNS $WEB $RCV
kill -INT $TD; wait $TD 2>/dev/null || true
