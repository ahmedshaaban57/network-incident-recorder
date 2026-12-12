#!/usr/bin/env sh
# Runs inside the private namespaces created by run_browser_capture.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"; CHROME="$3"
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$OUT/resolv.conf"
mount --bind "$OUT/resolv.conf" /etc/resolv.conf
tcpdump -i lo -U -w "$OUT/browser.pcap" "udp port 53 or tcp port 8080" 2>"$OUT/tcpdump.log" & TD=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 800 & DNS=$!
python3 "$HERE/http_server.py" 8080 & WEB=$!
trap 'kill $DNS $WEB 2>/dev/null; kill -INT $TD 2>/dev/null' EXIT
sleep 2
HOME="$OUT/home" node "$HERE/chrome_har.mjs" "$OUT" "$CHROME"
sleep 1
kill $DNS $WEB
kill -INT $TD; wait $TD 2>/dev/null || true
trap - EXIT
rm -f "$OUT/resolv.conf"; rm -rf "$OUT/home"
echo "== done: $OUT =="
