#!/usr/bin/env sh
# Runs inside the private namespaces created by run_capture.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$OUT/resolv.conf"
mount --bind "$OUT/resolv.conf" /etc/resolv.conf
tcpdump -i lo -U -w "$OUT/capture.pcap" "udp port 53 or tcp port 8080" 2>"$OUT/tcpdump.log" & TD=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 800 & DNS=$!
python3 "$HERE/http_server.py" 8080 & WEB=$!
sleep 1.5
W='%{json}\n'

run() { # NAME IDS_JSON curl-args... : records start epoch + request ids next to curl output
  name="$1"; ids="$2"; shift 2
  S=$(date +%s.%N)
  curl -s "$@" > "$OUT/curl-$name.json" || true
  printf '{"started_at": "%s", "request_ids": [%s]}\n' "$S" "$ids" > "$OUT/curl-$name.meta.json"
  sleep 0.3
}
# lab-001: slow DNS
run lab-001 '"lab-001"' -o /dev/null -H "X-Request-ID: lab-001" -w "$W" http://slow-dns.lab.test:8080/delay/0
# lab-002: slow application
run lab-002 '"lab-002"' -o /dev/null -H "X-Request-ID: lab-002" -w "$W" http://app.lab.test:8080/delay/1500
# lab-003: first DNS query lost -> resolver retransmits after 1 s
run lab-003 '"lab-003"' -o /dev/null -H "X-Request-ID: lab-003" -w "$W" http://drop-first.lab.test:8080/delay/0
# lab-004 + lab-005: two transfers in one curl run; --next keeps each -H with its own URL
# (finding C2), and the second transfer reuses the connection (finding C1)
run lab-004-005 '"lab-004", "lab-005"' -o /dev/null -H "X-Request-ID: lab-004" -w "$W" http://reuse.lab.test:8080/delay/100 \
    --next -o /dev/null -H "X-Request-ID: lab-005" -w "$W" http://reuse.lab.test:8080/delay/100
sleep 1
kill $DNS $WEB
kill -INT $TD; wait $TD 2>/dev/null || true
rm -f "$OUT/resolv.conf"
