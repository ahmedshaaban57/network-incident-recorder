#!/usr/bin/env sh
# Re-run every REA call behind docs/UPSTREAM_FINDINGS.md against the project-local, pinned
# rea-agents (tools/rea/package.json) and save the raw MCP transcripts to docs/evidence/rea-7.1.0/.
# Setup once:  (cd tools/rea && npm ci)   Needs: node 22+, tshark 4.x, capinfos, prlimit.
set -e
cd "$(dirname "$0")/.."
ROOT="$(pwd)"
OUT="$ROOT/docs/evidence/rea-7.1.0"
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
# --- Zeek 9.0.2 (official image zeek/zeek@sha256:72ce114e..., unpacked by tools/fetch_zeek.sh) ---
ZROOT="${ZEEK_ROOTFS:-/home/user/upstream/zeek-9.0.2/rootfs}"
if [ -x "$ZROOT/usr/local/zeek/bin/zeek" ]; then
  call 13-capture_process_scenario-zeek.json capture_process_scenario "{\"executable\":\"/bin/sh\",\"arguments\":[\"$ROOT/lab/run_zeek_all.sh\"],\"working_directory\":\"$ROOT\",\"filesystem_observation_paths\":[\"$ROOT/evidence/zeek\"],\"terminal\":{\"columns\":300,\"rows\":80,\"scrollback\":3000},\"timeout_ms\":180000,\"idle_timeout_ms\":120000}"
  call 16-inspect_elf_dependencies-zeek.json inspect_elf_dependencies "{\"path\":\"$ZROOT/usr/local/zeek/bin/zeek\",\"detail\":\"summary\"}"
fi
call 14-inspect_packet_capture-compare-dns-rcode.json inspect_packet_capture "{\"path\":\"$CP\",\"display_filter\":\"dns\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"udp.srcport\",\"dns.id\",\"dns.flags.response\",\"dns.flags.rcode\",\"dns.qry.name\",\"dns.qry.type\",\"dns.count.answers\",\"dns.count.auth_rr\",\"dns.time\",\"dns.retransmission\",\"dns.response_to\"],\"match_limit\":null}"
call 15-inspect_packet_capture-compare-syn-http.json inspect_packet_capture "{\"path\":\"$CP\",\"display_filter\":\"(tcp.flags.syn==1 && tcp.flags.ack==0) || http || tcp.flags.fin==1\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"tcp.stream\",\"tcp.srcport\",\"tcp.flags.syn\",\"tcp.flags.fin\",\"http.request.uri\",\"http.host\",\"http.response.code\",\"http.time\",\"http.request_in\"],\"match_limit\":null}"
call 17-search_guidance-zeek.json search_guidance '{"query":"zeek","limit":5}'
call 18-inspect_packet_capture-compare-server-payload.json inspect_packet_capture "{\"path\":\"$CP\",\"display_filter\":\"tcp.srcport==8080 && tcp.len>0\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"tcp.stream\",\"tcp.len\",\"http.response.code\",\"http.time\",\"http.request_in\",\"tcp.reassembled_in\"],\"match_limit\":null}"
# --- Browser HAR: Playwright 1.66.0 recordHar with Chrome (tools/browser/package.json) ---
BL="$ROOT/evidence/lab-browser"
CHROME="${CHROME:-$(command -v google-chrome || command -v chromium || true)}"
if [ "$RERUN_BROWSER" = "1" ] && [ -n "$CHROME" ]; then  # re-records evidence/lab-browser (new timings)
  call 19-capture_process_scenario-chrome-har.json capture_process_scenario "{\"executable\":\"/bin/sh\",\"arguments\":[\"$ROOT/lab/run_browser_capture.sh\",\"$BL\"],\"working_directory\":\"$ROOT\",\"environment\":{\"CHROME\":\"$CHROME\"},\"terminal\":{\"columns\":300,\"rows\":60,\"scrollback\":2000},\"timeout_ms\":120000,\"idle_timeout_ms\":60000}"
fi
call 20-inspect_web_network_capture-chrome-har.json inspect_web_network_capture "{\"capture_path\":\"$BL/chrome.har\",\"format\":\"har\",\"detail\":\"complete\"}"
call 21-inspect_packet_capture-browser-dns.json inspect_packet_capture "{\"path\":\"$BL/browser.pcap\",\"display_filter\":\"dns\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"udp.srcport\",\"dns.id\",\"dns.flags.response\",\"dns.qry.name\",\"dns.qry.type\",\"dns.time\",\"dns.retransmission\",\"dns.retransmit_request_in\",\"dns.response_to\"],\"match_limit\":null}"
call 22-inspect_packet_capture-browser-tcp-http.json inspect_packet_capture "{\"path\":\"$BL/browser.pcap\",\"display_filter\":\"(tcp.flags.syn==1) || http || tcp.flags.fin==1\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"tcp.stream\",\"tcp.srcport\",\"tcp.dstport\",\"tcp.flags.syn\",\"tcp.flags.ack\",\"tcp.flags.fin\",\"http.host\",\"http.request.uri\",\"http.response.code\",\"http.time\",\"http.request_in\"],\"match_limit\":null}"
call 23-inspect_packet_capture-browser-request-ids.json inspect_packet_capture "{\"path\":\"$BL/browser.pcap\",\"display_filter\":\"http.request\",\"fields\":[\"frame.number\",\"tcp.stream\",\"http.host\",\"http.request.uri\",\"http.request.line\"],\"match_limit\":null}"
# --- TLS timing: curl 8.5.0 (OpenSSL 3.0.13) over HTTPS, TLS 1.3 and 1.2, tcpdump ground truth ---
TL="$ROOT/evidence/lab-tls"
if [ "$RERUN_TLS" = "1" ] || [ ! -f "$TL/tls.pcap" ]; then  # re-records evidence/lab-tls (new timings)
  call 24-capture_process_scenario-tls.json capture_process_scenario "{\"executable\":\"/bin/sh\",\"arguments\":[\"$ROOT/lab/run_tls_capture.sh\",\"$TL\"],\"working_directory\":\"$ROOT\",\"terminal\":{\"columns\":300,\"rows\":60,\"scrollback\":2000},\"timeout_ms\":120000,\"idle_timeout_ms\":60000}"
fi
call 25-inspect_packet_capture-tls-handshake.json inspect_packet_capture "{\"path\":\"$TL/tls.pcap\",\"display_filter\":\"tls || tcp.flags.syn==1\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"tcp.stream\",\"tcp.srcport\",\"tcp.flags.syn\",\"tcp.flags.ack\",\"tcp.len\",\"tls.record.content_type\",\"tls.record.opaque_type\",\"tls.record.length\",\"tls.handshake.type\",\"tls.handshake.extensions.supported_version\",\"tls.handshake.extensions_server_name\"],\"match_limit\":null}"
call 26-inspect_packet_capture-tls-dns.json inspect_packet_capture "{\"path\":\"$TL/tls.pcap\",\"display_filter\":\"dns\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"dns.id\",\"dns.flags.response\",\"dns.qry.name\",\"dns.qry.type\",\"dns.time\",\"dns.response_to\"],\"match_limit\":null}"
call 27-search_guidance-tls.json search_guidance '{"query":"tls handshake timing","limit":5}'
# --- OpenTelemetry: Go SDK 1.48.0 + otelhttp/otelhttptrace 0.73.0 (tools/otel-lab), OTLP JSON ---
OL="$ROOT/evidence/lab-otel"
OB="$ROOT/tools/otel-lab/bin"
if [ "$RERUN_OTEL" = "1" ] && [ -x "$OB/client" ]; then  # re-records evidence/lab-otel (new timings)
  call 28-capture_process_scenario-otel.json capture_process_scenario "{\"executable\":\"/bin/sh\",\"arguments\":[\"$ROOT/lab/run_otel_capture.sh\",\"$OL\"],\"working_directory\":\"$ROOT\",\"terminal\":{\"columns\":300,\"rows\":60,\"scrollback\":2000},\"timeout_ms\":120000,\"idle_timeout_ms\":60000}"
fi
[ -x "$OB/client" ] && call 29-inspect_go_binary-otel-client.json inspect_go_binary "{\"path\":\"$OB/client\",\"detail\":\"complete\"}"
call 30-inspect_packet_capture-otel-dns.json inspect_packet_capture "{\"path\":\"$OL/otel.pcap\",\"display_filter\":\"dns\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"udp.srcport\",\"dns.id\",\"dns.flags.response\",\"dns.qry.name\",\"dns.qry.type\",\"dns.time\",\"dns.retransmission\",\"dns.response_to\"],\"match_limit\":null}"
call 31-inspect_packet_capture-otel-tcp-http.json inspect_packet_capture "{\"path\":\"$OL/otel.pcap\",\"display_filter\":\"(tcp.flags.syn==1) || http || (tcp.srcport==8081 && tcp.len>0)\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"tcp.stream\",\"tcp.srcport\",\"tcp.flags.syn\",\"tcp.flags.ack\",\"tcp.len\",\"http.request.uri\",\"http.host\",\"http.request.line\",\"http.response.code\",\"http.time\",\"http.request_in\"],\"match_limit\":null}"
call 32-search_guidance-opentelemetry.json search_guidance '{"query":"opentelemetry traces","limit":5}'
# --- QUIC / HTTP/3: aioquic 1.9.3 client and server (lab only), tcpdump ground truth, key log ---
QL="$ROOT/evidence/lab-quic"
if [ "$RERUN_QUIC" = "1" ] || [ ! -f "$QL/quic.pcap" ]; then  # re-records evidence/lab-quic (new timings)
  call 33-capture_process_scenario-quic.json capture_process_scenario "{\"executable\":\"/bin/sh\",\"arguments\":[\"$ROOT/lab/run_quic_capture.sh\",\"$QL\"],\"working_directory\":\"$ROOT\",\"environment\":{\"QUIC_PY\":\"${QUIC_PY:-python3}\"},\"terminal\":{\"columns\":300,\"rows\":60,\"scrollback\":2000},\"timeout_ms\":120000,\"idle_timeout_ms\":60000}"
fi
call 34-inspect_packet_capture-quic-handshake.json inspect_packet_capture "{\"path\":\"$QL/quic.pcap\",\"display_filter\":\"quic\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"udp.srcport\",\"udp.dstport\",\"quic.connection.number\",\"quic.version\",\"quic.header_form\",\"quic.long.packet_type\",\"quic.crypto.offset\",\"tls.handshake.type\",\"tls.handshake.extensions_server_name\"],\"match_limit\":null}"
call 35-inspect_packet_capture-quic-dns.json inspect_packet_capture "{\"path\":\"$QL/quic.pcap\",\"display_filter\":\"dns\",\"fields\":[\"frame.number\",\"frame.time_epoch\",\"dns.id\",\"dns.flags.response\",\"dns.qry.name\",\"dns.qry.type\",\"dns.time\",\"dns.response_to\"],\"match_limit\":null}"
call 36-search_guidance-quic.json search_guidance '{"query":"quic http3","limit":5}'
