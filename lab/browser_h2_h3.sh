#!/usr/bin/env sh
# Real browsers over HTTP/2 and HTTP/3, each with its TLS key log (SSLKEYLOGFILE) and a HAR.
#   sudo FIREFOX=/path/to/firefox GECKODRIVER=/path/to/geckodriver QUIC_PY=/path/to/python lab/browser_h2_h3.sh [OUT]
# Every page loads /page, which asks for three things at once: an answer after 600 ms, a body with a
# 500 ms pause, and a fast one. Private network + mount namespace, loopback only, throwaway certificate.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out/browsers}"
mkdir -p "$OUT"
[ -n "$NIR_LAB_INSIDE" ] || NIR_LAB_INSIDE=1 exec unshare -mn sh "$0" "$OUT"
unset HTTP_PROXY HTTPS_PROXY ALL_PROXY http_proxy https_proxy all_proxy
PY="${QUIC_PY:-python3}"
TMP=/tmp/nir-browser-lab
mkdir -p "$TMP"
trap 'rm -rf /tmp/nir-browser-lab' EXIT
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$TMP/resolv.conf"
mount --bind "$TMP/resolv.conf" /etc/resolv.conf
sh "$HERE/lab_cert.sh" "$TMP"
python3 "$HERE/dns_server.py" --port 53 --slow-ms 300 & P1=$!
node "$HERE/h2_server.mjs" 8443 "$TMP/lab.crt" "$TMP/lab.key" & P2=$!
"$PY" "$HERE/quic_server.py" 5433 "$TMP/lab.crt" "$TMP/lab.key" & P3=$!
python3 "$HERE/udp_delay_proxy.py" 4433 5433 --delay-ms 25 & P4=$!
sleep 2
for browser in ${BROWSERS:-firefox chromium}; do
  for proto in h2 h3; do
    [ $proto = h2 ] && port=8443 || port=4433
    name="$browser-$proto"
    : > "$OUT/$name-keylog.txt"
    tcpdump -i lo -U -w "$OUT/$name.pcap" "udp port 53 or port $port" 2>"$TMP/tcpdump.log" & TD=$!
    sleep 1
    SSLKEYLOGFILE="$OUT/$name-keylog.txt" timeout 90 node "$HERE/browser_page.mjs" "$browser" "$proto" \
        "https://$name.lab.test:$port/page" "$OUT/$name.har" "$TMP" || echo "FAILED: $name"
    sleep 1
    kill -INT $TD; wait $TD 2>/dev/null || true
  done
done
kill $P1 $P2 $P3 $P4
