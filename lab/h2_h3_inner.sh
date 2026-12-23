#!/usr/bin/env sh
# Runs inside the namespaces created by run_h2_h3_capture.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"
PY="${QUIC_PY:-python3}"
TMP=/tmp/nir-h2h3-lab
mkdir -p "$TMP"
trap 'rm -rf /tmp/nir-h2h3-lab' EXIT
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$TMP/resolv.conf"
mount --bind "$TMP/resolv.conf" /etc/resolv.conf
sh "$HERE/lab_cert.sh" "$TMP"
tcpdump -i lo -U -w "$OUT/h2.pcap" "udp port 53 or tcp port 8443" 2>"$OUT/tcpdump-h2.log" & T1=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 300 & DNS=$!
node "$HERE/h2_server.mjs" 8443 "$TMP/lab.crt" "$TMP/lab.key" & WEB=$!
"$PY" "$HERE/quic_server.py" 5433 "$TMP/lab.crt" "$TMP/lab.key" & Q=$!
python3 "$HERE/udp_delay_proxy.py" 4433 5433 --delay-ms 25 & P=$!
sleep 2
W='%{json}\n'
run() { # NAME curl-args...
  name="$1"; shift
  SSLKEYLOGFILE="$OUT/h2-keylog.txt" curl -s --noproxy "*" --cacert "$TMP/ca.crt" --http2 "$@" > "$OUT/curl-$name.json" || true
  sleep 0.3
}
U=lab.test:8443
run h2-001 -o /dev/null -H "X-Request-ID: h2-001" -w "$W" "https://fast.$U/delay/0"
run h2-002 -o /dev/null -H "X-Request-ID: h2-002" -w "$W" "https://slow-app.$U/delay/800"
run h2-003 -o /dev/null -H "X-Request-ID: h2-003" -w "$W" "https://slow-body.$U/slow-body/700"
# h2-004 opens the connection; 005 and 006 then run at the same time on it (multiplexing), and the last
# request finishes first
run h2-004-006 --parallel \
    -o /dev/null -H "X-Request-ID: h2-004" -w "$W" "https://mux.$U/delay/600" \
    --next -s --noproxy "*" --cacert "$TMP/ca.crt" --http2 -o /dev/null -H "X-Request-ID: h2-005" -w "$W" "https://mux.$U/slow-body/400" \
    --next -s --noproxy "*" --cacert "$TMP/ca.crt" --http2 -o /dev/null -H "X-Request-ID: h2-006" -w "$W" "https://mux.$U/delay/50"
# a POST whose body takes several DATA frames; the clock starts when the whole request is sent
head -c 60000 /dev/zero > "$TMP/post"
run h2-007 -o /dev/null -H "X-Request-ID: h2-007" -w "$W" --data-binary "@$TMP/post" "https://post.$U/delay/200"
run h2-008 -o /dev/null -H "X-Request-ID: h2-008" -w "$W" "https://reset.$U/reset"
# no X-Request-ID: the request is named by its position
run h2-009 -o /dev/null -w "$W" "https://noid.$U/delay/100"
sleep 1
kill -INT $T1; wait $T1 2>/dev/null || true
# a second file, so that each server name is looked up once per capture
tcpdump -i lo -U -w "$OUT/h3.pcap" "udp port 53 or udp port 4433" 2>"$OUT/tcpdump-h3.log" & T2=$!
sleep 1
h3() { # NAME client-args...
  name="$1"; shift
  "$PY" "$HERE/quic_client.py" "$@" --cafile "$TMP/ca.crt" --keylog "$OUT/h3-keylog.txt" > "$OUT/client-$name.json"
  sleep 0.3
}
h3 h3-001 fast.lab.test 4433 /delay/0 --id h3-001
h3 h3-002 slow-app.lab.test 4433 /delay/800 --id h3-002
h3 h3-003 slow-body.lab.test 4433 /slow-body/700 --id h3-003
# three requests at the same time on one QUIC connection; the last one finishes first
h3 h3-004 mux.lab.test 4433 /delay/600 --id h3-004 --also /slow-body/400 --also /delay/50
h3 h3-005 noid.lab.test 4433 /delay/100
sleep 1
kill $DNS $WEB $Q $P
kill -INT $T2; wait $T2 2>/dev/null || true
