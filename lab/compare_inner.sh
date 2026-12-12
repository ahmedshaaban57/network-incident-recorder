#!/usr/bin/env sh
# Runs inside the private namespaces created by run_upstream_compare.sh. Do not run directly.
set -e
HERE="$1"; OUT="$2"; K6="$3"; BBE="$4"
ip link set lo up
printf "nameserver 127.0.0.1\noptions timeout:1 attempts:3\n" > "$OUT/resolv.conf"
mount --bind "$OUT/resolv.conf" /etc/resolv.conf
tcpdump -i lo -U -w "$OUT/compare.pcap" "udp port 53 or tcp port 8080" 2>"$OUT/tcpdump.log" & TD=$!
python3 "$HERE/dns_server.py" --port 53 --slow-ms 800 & DNS=$!
python3 "$HERE/http_server.py" 8080 & WEB=$!
"$BBE" --config.file="$HERE/blackbox.yml" --web.listen-address=127.0.0.1:9115 > "$OUT/bbe.log" 2>&1 & BB=$!
sleep 2
echo "== k6 =="
S=$(date +%s.%N); echo "$S" > "$OUT/k6.started"
HOME="$OUT" "$K6" run --quiet --no-usage-report --console-output="$OUT/k6-console.log" \
    --summary-mode=disabled --out json="$OUT/k6-out.json" "$HERE/k6_scenario.js" > "$OUT/k6-stdout.log" 2>&1 || true
grep -o '{.*}' "$OUT/k6-console.log" | sed 's/\\"/"/g' > "$OUT/k6-timings.jsonl" || true
cat "$OUT/k6-timings.jsonl"
echo "== blackbox_exporter =="
for spec in bbe-001:slow-dns-bbe.lab.test:0 bbe-002:app-bbe.lab.test:1500 bbe-003:drop-first-bbe.lab.test:0; do
  id=${spec%%:*}; rest=${spec#*:}; host=${rest%%:*}; ms=${rest#*:}
  S=$(date +%s.%N)
  curl -s "http://127.0.0.1:9115/probe?module=http_lab&target=http://$host:8080/delay/$ms" > "$OUT/$id.prom"
  echo "$S" > "$OUT/$id.started"
  printf '{"started_at": "%s", "request_ids": ["%s"], "target": "http://%s:8080/delay/%s"}\n' "$S" "$id" "$host" "$ms" > "$OUT/$id.meta.json"
  echo "$id $(grep -E '^probe_(http_duration_seconds|dns_lookup_time_seconds|duration_seconds|success)' "$OUT/$id.prom" | tr '\n' ' ')"
done
echo "== curl =="
for spec in curl-001:slow-dns-curl.lab.test:0 curl-002:app-curl.lab.test:1500 curl-003:drop-first-curl.lab.test:0; do
  id=${spec%%:*}; rest=${spec#*:}; host=${rest%%:*}; ms=${rest#*:}
  S=$(date +%s.%N)
  curl -s -o /dev/null -H "X-Request-ID: $id" -w '%{json}\n' "http://$host:8080/delay/$ms" > "$OUT/$id.json"
  printf '{"started_at": "%s", "request_ids": ["%s"]}\n' "$S" "$id" > "$OUT/$id.meta.json"
  python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print(sys.argv[2], {k: d[k] for k in ('time_namelookup','time_connect','time_starttransfer','time_total')})" "$OUT/$id.json" "$id"
done
S=$(date +%s.%N)
curl -s -o /dev/null -H "X-Request-ID: curl-004" -w '%{json}\n' http://reuse-curl.lab.test:8080/delay/100 \
  --next -o /dev/null -H "X-Request-ID: curl-005" -w '%{json}\n' http://reuse-curl.lab.test:8080/delay/100 > "$OUT/curl-004-005.json"
printf '{"started_at": "%s", "request_ids": ["curl-004", "curl-005"]}\n' "$S" > "$OUT/curl-004-005.meta.json"
sleep 1
kill $BB $DNS $WEB
kill -INT $TD; wait $TD 2>/dev/null || true
rm -f "$OUT/resolv.conf"; rm -rf "$OUT/.cache" "$OUT/.config" "$OUT/.local"
echo "== done: $OUT =="
