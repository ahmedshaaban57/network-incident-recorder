#!/usr/bin/env sh
# Reproducible demo.
#   ./demo.sh            fresh demo.db: synthetic incident fixture + real lab capture, timelines,
#                        reports in examples/, then the test suite
#   ./demo.sh --record   same, but first records a NEW lab capture (needs root, tcpdump, tshark)
#   ./demo.sh --serve    same, then starts the web viewer on http://127.0.0.1:8765/
# Section 3 also imports Zeek 9.0.2 logs (evidence/zeek/, re-create with sh lab/run_zeek_all.sh).
set -e
cd "$(dirname "$0")"
DB=demo.db
NIR="python3 -m nir --db $DB"
LAB=fixtures/lab-capture
rm -f "$DB"
rm -rf "$DB.evidence"
rm -rf build   # section 2 imports build/*.jsonl, so stale files from an earlier run must go
step() { echo; echo "\$ $*"; "$@"; }

if [ "$1" = "--record" ]; then
  step sh lab/run_capture.sh lab/out
  LAB=lab/out
fi

echo "=== 1. Synthetic incident: three requests, out-of-order events, a duplicate, a lost DNS start ==="
SCOPE="--branch branch-north --service payments-api --since 2026-12-10T08:55:00Z --until 2026-12-10T09:10:00Z"
step $NIR import fixtures/incident-2026-12-10/claims.jsonl fixtures/incident-2026-12-10/client_trace.jsonl \
     fixtures/incident-2026-12-10/proxy.jsonl fixtures/incident-2026-12-10/resolver.jsonl
step $NIR timeline $SCOPE
step $NIR report $SCOPE --title "Incident report: branch-north payments-api, 2026-12-10" --out examples/incident-report.md

echo
echo "=== 2. Real capture: curl 8.5.0 against lab DNS/HTTP servers, seen by tcpdump AND by curl itself ==="
mkdir -p build
if command -v tshark >/dev/null 2>&1; then
  step python3 -m nir convert pcap $LAB/capture.pcap --branch lab --service lab-web --out build/lab-pcap.jsonl
else
  echo "(tshark not installed: skipping the pcap source; curl timings are still imported)"
fi
for f in $LAB/curl-*.json; do
  case "$f" in *.meta.json) continue ;; esac
  step python3 -m nir convert curl "$f" --branch lab --service lab-web --out "build/$(basename "$f" .json).jsonl"
done
step $NIR import build/*.jsonl
step $NIR timeline --branch lab --service lab-web

echo
echo "=== 2b. Real HAR written by mitmproxy 12.3.1 (proxy view of similar requests) ==="
step python3 -m nir convert har evidence/lab-har/mitmproxy.har --branch lab-proxy --service lab-web --out build/lab-har.jsonl.har
step $NIR import build/lab-har.jsonl.har
step $NIR timeline --branch lab-proxy --service lab-web
step $NIR report --branch lab --service lab-web --title "Lab capture: curl + packet capture" --out examples/lab-report.md

echo
echo "=== 3. Same scenario against pinned upstreams: k6 v2.4.0, blackbox_exporter 0.30.0, curl 8.5.0, one pcap ==="
echo "    (recorded under REA capture_process_scenario; slow DNS, slow app, lost first DNS query)"
if command -v tshark >/dev/null 2>&1; then
  step python3 -m nir convert pcap evidence/compare/compare.pcap --branch cmp --service lab-web --out build/cmp-pcap.jsonl
fi
step python3 -m nir convert k6 evidence/compare/k6-out.json --branch cmp --service lab-web --out build/cmp-k6.jsonl
for f in evidence/compare/bbe-*.prom; do
  step python3 -m nir convert blackbox "$f" --branch cmp --service lab-web --out "build/cmp-$(basename "$f" .prom).jsonl"
done
for f in evidence/compare/curl-*.json; do
  case "$f" in *.meta.json) continue ;; esac
  step python3 -m nir convert curl "$f" --branch cmp --service lab-web --out "build/cmp-$(basename "$f" .json).jsonl"
done
step python3 -m nir convert zeek evidence/zeek/compare-rid-json --branch cmp --service lab-web --out build/cmp-zeek.jsonl
step $NIR import build/cmp-*.jsonl
step $NIR timeline --branch cmp --service lab-web
step $NIR summary --branch cmp --service lab-web
if command -v tshark >/dev/null 2>&1; then
  step python3 tools/compare_upstream.py examples/upstream-comparison.md
  step cat examples/upstream-comparison.md
fi

echo
echo "=== 3b. Zeek 9.0.2 passive logs of the same capture (default policy; no TShark needed) ==="
echo "    (Zeek ran under REA capture_process_scenario; findings Z1-Z5 in docs/UPSTREAM_FINDINGS.md)"
step python3 -m nir convert zeek evidence/zeek/compare --branch cmp-zeek --service lab-web --out build/zeek-default.jsonl
step $NIR import build/zeek-default.jsonl
step $NIR timeline --branch cmp-zeek --service lab-web
step python3 tools/compare_zeek.py examples/zeek-comparison.md
step cat examples/zeek-comparison.md

echo
echo "=== 3c. Real Chrome 158 HAR (Playwright 1.66.0 recordHar) + packet capture of the same page loads ==="
step python3 -m nir convert har evidence/lab-browser/chrome.har --branch lab-browser --service lab-web --out build/browser-har.jsonl
if command -v tshark >/dev/null 2>&1; then
  step python3 -m nir convert pcap evidence/lab-browser/browser.pcap --branch lab-browser --service lab-web --out build/browser-pcap.jsonl
fi
step $NIR import build/browser-*.jsonl
step $NIR summary --branch lab-browser --service lab-web
step $NIR timeline --branch lab-browser --service lab-web

echo
echo "=== 3d. HTTPS: curl 8.5.0 over TLS 1.3/1.2 incl. a 600 ms handshake stall (REA calls 24-27) ==="
echo "    one-step 'nir add': without the key log, then with it (findings L1, L2)"
if command -v tshark >/dev/null 2>&1; then
  step $NIR add evidence/lab-tls/tls.pcap --branch lab-tls --service no-keys
  step $NIR timeline --branch lab-tls --service no-keys
  step $NIR add evidence/lab-tls/tls.pcap evidence/lab-tls/tls-keylog.txt --branch lab-tls --service with-keys
  step $NIR summary --branch lab-tls --service with-keys
fi

echo
echo "=== 3e. OpenTelemetry: Go otelhttp/otelhttptrace 0.73.0 spans (OTLP JSON) + the wire (REA calls 28-32) ==="
step $NIR add evidence/lab-otel/otel-traces.jsonl --branch lab-otel --service go-client
if command -v tshark >/dev/null 2>&1; then
  step $NIR add evidence/lab-otel/otel.pcap --branch lab-otel --service go-client
fi
step $NIR summary --branch lab-otel --service go-client

echo
echo "=== 4. Tests ==="
step python3 -m unittest discover -s tests

if [ "$1" = "--serve" ]; then
  step $NIR serve
fi
