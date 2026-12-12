#!/usr/bin/env sh
# All Zeek evidence for nir, from the two lab captures already in evidence/ (no new traffic):
#   evidence/zeek/compare/          default policy, TSV  (k6, blackbox_exporter, curl scenario)
#   evidence/zeek/lab/              default policy, TSV  (first curl lab capture)
#   evidence/zeek/compare-rid-json/ + lab/zeek/nir-request-id.zeek, JSON logs
# Recorded under REA capture_process_scenario (tools/rea_evidence.sh, call 13).
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"; ROOT="$(dirname "$HERE")"; E="$ROOT/evidence"
sh "$HERE/run_zeek.sh" "$E/compare/compare.pcap" "$E/zeek/compare"
sh "$HERE/run_zeek.sh" "$E/lab/capture.pcap" "$E/zeek/lab"
NIR_REQUEST_ID=1 ZEEK_JSON=1 sh "$HERE/run_zeek.sh" "$E/compare/compare.pcap" "$E/zeek/compare-rid-json"
for d in compare lab; do
  echo "== $d dns.log (ts uid trans_id rtt query qtype rcode answers rejected) =="
  grep -v '^#' "$E/zeek/$d/dns.log" | cut -f1,2,8,9,10,14,16,22,24
  echo "== $d http.log (ts uid trans_depth host uri status) =="
  grep -v '^#' "$E/zeek/$d/http.log" | cut -f1,2,7,9,10,17
  echo "== $d conn.log (ts uid proto service duration conn_state history orig_pkts resp_pkts) =="
  grep -v '^#' "$E/zeek/$d/conn.log" | cut -f1,2,7,8,9,12,16,17,19
done
echo "== done =="
