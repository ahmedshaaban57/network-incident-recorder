#!/usr/bin/env sh
# Runs inside the private namespaces created by run_har_capture.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"; MITMDUMP="$3"
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$OUT/resolv.conf"
mount --bind "$OUT/resolv.conf" /etc/resolv.conf
python3 "$HERE/dns_server.py" --port 53 --slow-ms 800 & DNS=$!
python3 "$HERE/http_server.py" 8080 & WEB=$!
HOME="$OUT/home" "$MITMDUMP" -q --listen-host 127.0.0.1 --listen-port 8081 \
   --set hardump="$OUT/mitmproxy.har" > "$OUT/mitmdump.log" 2>&1 & MITM=$!
sleep 3
W='%{json}\n'
P="-x http://127.0.0.1:8081"
curl -s $P -o /dev/null -H "X-Request-ID: har-001" -w "$W" http://slow-dns.lab.test:8080/delay/0 > "$OUT/curl-har-001.json"; sleep 0.3
curl -s $P -o /dev/null -H "X-Request-ID: har-002" -w "$W" http://app.lab.test:8080/delay/1500 > "$OUT/curl-har-002.json"; sleep 0.3
curl -s $P -o /dev/null -H "X-Request-ID: har-003" -w "$W" http://reuse.lab.test:8080/delay/100 \
     --next $P -o /dev/null -H "X-Request-ID: har-004" -w "$W" http://reuse.lab.test:8080/delay/100 > "$OUT/curl-har-003-004.json"
sleep 1
kill -INT $MITM; wait $MITM 2>/dev/null || true
kill $DNS $WEB
rm -f "$OUT/resolv.conf"; rm -rf "$OUT/home"
