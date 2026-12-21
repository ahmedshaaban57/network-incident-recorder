#!/usr/bin/env sh
# Runs inside the namespaces created by run_quic_capture.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"
PY="${QUIC_PY:-python3}"
TMP=/tmp/nir-quic-lab
mkdir -p "$TMP"
trap 'rm -rf /tmp/nir-quic-lab' EXIT
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$TMP/resolv.conf"
mount --bind "$TMP/resolv.conf" /etc/resolv.conf
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
    -subj "/CN=lab.test" -addext "subjectAltName=DNS:*.lab.test" \
    -keyout "$TMP/lab.key" -out "$TMP/lab.crt" 2>/dev/null
tcpdump -i lo -U -w "$OUT/quic.pcap" "udp port 53 or udp port 4433 or udp port 4434" 2>"$OUT/tcpdump.log" & TD=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 300 & DNS=$!
# The servers listen on 5433/5434; clients reach them through a relay that adds 25 ms each way
# (50 ms RTT, as there is no netem in the lab kernel). Only the client side (4433/4434) is captured.
"$PY" "$HERE/quic_server.py" 5433 "$TMP/lab.crt" "$TMP/lab.key" & WEB=$!
"$PY" "$HERE/quic_server.py" 5434 "$TMP/lab.crt" "$TMP/lab.key" --drop-first 2 & SLOW=$!
python3 "$HERE/udp_delay_proxy.py" 4433 5433 --delay-ms 25 & P1=$!
python3 "$HERE/udp_delay_proxy.py" 4434 5434 --delay-ms 25 & P2=$!
sleep 2
run() { # NAME client-args...
  name="$1"; shift
  "$PY" "$HERE/quic_client.py" "$@" --cafile "$TMP/lab.crt" --keylog "$OUT/quic-keylog.txt" \
      > "$OUT/client-$name.json"
  sleep 0.3
}
# quic-001: new connection, quick server: DNS + QUIC handshake (~1 RTT), app delay 0
run quic-001 fast.lab.test 4433 /delay/0 --ticket-out "$TMP/ticket"
# quic-002: the server takes 300 ms to answer: invisible without HTTP/3 decryption (app unknown)
run quic-002 app-slow.lab.test 4433 /delay/300
# quic-003: the client's first two Initials are lost (the server ignores them); the client
# retransmits after each probe timeout: the delay is inside the handshake, which must still start at the FIRST Initial
run quic-003 lost-initial.lab.test 4434 /delay/0
# quic-004: slow DNS answer (300 ms) before a quick handshake
run quic-004 slow-dns.lab.test 4433 /delay/0
# quic-005: resumed session (ticket from quic-001), request sent as 0-RTT data
run quic-005 fast.lab.test 4433 /delay/0 --ticket-in "$TMP/ticket"
sleep 1
kill $DNS $WEB $SLOW $P1 $P2
kill -INT $TD; wait $TD 2>/dev/null || true
