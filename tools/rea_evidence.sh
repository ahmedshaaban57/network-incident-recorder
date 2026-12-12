#!/usr/bin/env sh
# Re-run every REA call behind docs/UPSTREAM_FINDINGS.md against the project-local, pinned
# rea-agents (tools/rea/package.json) and save the raw MCP transcripts to evidence/rea-7.1.0/.
# Setup once:  (cd tools/rea && npm ci)   Needs: node 22+, tshark 4.x, capinfos, prlimit.
set -e
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
OUT="$ROOT/evidence/rea-7.1.0"
PCAP="$ROOT/evidence/lab/capture.pcap"
R="$ROOT/tools/rea/node_modules/.bin/rea mcp"
mkdir -p "$OUT"
call() { python3 tools/rea_mcp.py --server "$R" --cwd tools/rea --out "$OUT/$1" call "$2" "$3" > /dev/null && echo "ok  $1 ($2)"; }
python3 tools/rea_mcp.py --server "$R" --cwd tools/rea --out "$OUT/00-tools-list.json" list > /dev/null && echo "ok  00-tools-list.json (tools/list)"
call 01-search_guidance.json search_guidance '{"query":"pcap DNS retransmission","limit":5}'
call 02-search_guidance-packet-capture.json search_guidance '{"query":"packet capture","limit":5}'
call 03-inspect_pcap_client.json inspect_pcap_client '{}'
call 04-inspect_pcap_capture.json inspect_pcap_capture "{\"path\":\"$PCAP\",\"detail\":\"complete\"}"
call 05-inspect_packet_capture-dns.json inspect_packet_capture "{\"path\":\"$PCAP\",\"display_filter\":\"dns\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"udp.srcport\",\"dns.id\",\"dns.flags.response\",\"dns.qry.name\",\"dns.qry.type\",\"dns.a\",\"dns.time\",\"dns.retransmission\",\"dns.retransmit_request_in\",\"dns.response_in\",\"dns.response_to\"],\"match_limit\":null}"
call 06-inspect_packet_capture-tcp-http.json inspect_packet_capture "{\"path\":\"$PCAP\",\"display_filter\":\"(tcp.flags.syn==1 && tcp.flags.ack==0) || http\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"tcp.stream\",\"tcp.srcport\",\"tcp.flags.syn\",\"http.request.uri\",\"http.request.line\",\"http.response.code\",\"http.time\",\"http.request_in\",\"http.prev_request_in\"],\"match_limit\":null}"
call 07-inspect_packet_capture-reuse-segments.json inspect_packet_capture "{\"path\":\"$PCAP\",\"display_filter\":\"tcp.stream==3 && frame.number>=49\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"tcp.srcport\",\"tcp.len\",\"tcp.flags.push\",\"tcp.flags.ack\",\"tcp.flags.fin\",\"http.response.code\",\"http.content_length\",\"tcp.reassembled_in\"],\"match_limit\":null}"
HAR="$ROOT/evidence/lab-har/mitmproxy.har"
call 08-inspect_web_network_capture-mitmproxy-har.json inspect_web_network_capture "{\"capture_path\":\"$HAR\",\"format\":\"har\",\"detail\":\"complete\"}"
# --- upstream comparison (k6 2.4.0, blackbox_exporter 0.30.0, curl 8.5.0) ---
K6="${K6:-/home/user/upstream/k6/k6-v2.4.0-linux-amd64/k6}"
BBE="${BBE:-/home/user/upstream/bbe/blackbox_exporter-0.30.0.linux-amd64/blackbox_exporter}"
if [ "$RERUN_COMPARE" = "1" ]; then  # re-records evidence/compare (new timings, new pcap)
  call 09-capture_process_scenario-upstream-compare.json capture_process_scenario "{\"executable\":\"/bin/sh\",\"arguments\":[\"$ROOT/lab/run_upstream_compare.sh\",\"$ROOT/evidence/compare\"],\"working_directory\":\"$ROOT\",\"environment\":{\"K6\":\"$K6\",\"BBE\":\"$BBE\"},\"terminal\":{\"columns\":400,\"rows\":60,\"scrollback\":2000},\"timeout_ms\":120000,\"idle_timeout_ms\":60000}"
fi
CP="$ROOT/evidence/compare/compare.pcap"
call 10-inspect_packet_capture-compare-dns.json inspect_packet_capture "{\"path\":\"$CP\",\"display_filter\":\"dns\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"udp.srcport\",\"dns.id\",\"dns.flags.response\",\"dns.qry.name\",\"dns.qry.type\",\"dns.time\",\"dns.retransmission\",\"dns.retransmit_request_in\",\"dns.response_to\"],\"match_limit\":null}"
[ -x "$K6" ] && call 11-inspect_go_binary-k6.json inspect_go_binary "{\"path\":\"$K6\",\"detail\":\"summary\"}"
[ -x "$BBE" ] && call 12-inspect_go_binary-blackbox_exporter.json inspect_go_binary "{\"path\":\"$BBE\",\"detail\":\"summary\"}"
