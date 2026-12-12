#!/usr/bin/env sh
# Record a real capture of curl talking to local DNS + HTTP servers, fully isolated in a
# private network + mount namespace (loopback only; the host's resolv.conf and routes are
# untouched). Requires root (unshare), tcpdump, curl. Output: lab/out/
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out"
mkdir -p "$OUT"
rm -f "$OUT"/capture.pcap "$OUT"/curl-*.json
exec unshare -mn sh -c '
set -e
HERE="$1"; OUT="$2"
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$OUT/resolv.conf"
mount --bind "$OUT/resolv.conf" /etc/resolv.conf
tcpdump -i lo -U -w "$OUT/capture.pcap" "udp port 53 or tcp port 8080" 2>"$OUT/tcpdump.log" & TD=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 800 & DNS=$!
python3 "$HERE/http_server.py" 8080 & WEB=$!
sleep 1.5
W="%{json}\n"
# lab-001: slow DNS
curl -s -o /dev/null -H "X-Request-ID: lab-001" -w "$W" http://slow-dns.lab.test:8080/delay/0 > "$OUT/curl-lab-001.json"
sleep 0.3
# lab-002: slow application
curl -s -o /dev/null -H "X-Request-ID: lab-002" -w "$W" http://app.lab.test:8080/delay/1500 > "$OUT/curl-lab-002.json"
sleep 0.3
# lab-003: first DNS query lost -> resolver retransmits
curl -s -o /dev/null -H "X-Request-ID: lab-003" -w "$W" http://drop-first.lab.test:8080/delay/0 > "$OUT/curl-lab-003.json"
sleep 0.3
# lab-004 + lab-005: two transfers in one curl run; the second reuses the connection
curl -s -H "X-Request-ID: lab-004" -o /dev/null -w "$W" http://reuse.lab.test:8080/delay/100 \
     -H "X-Request-ID: lab-005" -o /dev/null -w "$W" http://reuse.lab.test:8080/delay/100 > "$OUT/curl-lab-004-005.json" || true
sleep 1
kill $DNS $WEB
kill -INT $TD; wait $TD 2>/dev/null || true
' sh "$HERE" "$OUT"
