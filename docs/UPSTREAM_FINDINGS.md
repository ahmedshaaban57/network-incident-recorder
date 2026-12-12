# Upstream findings (REA and non-REA)

Every finding says which tool produced the evidence. **REA** means a real call to the REA MCP
server, `rea-agents` **7.1.0** (MIT, github.com/morluto/rea, npm `latest` on 2026-12-12). It is
installed project-locally in `tools/rea/`, pinned exactly in `tools/rea/package.json` and
`package-lock.json`, and called through `tools/rea_mcp.py`. The raw JSON-RPC transcripts are in
`evidence/rea-7.1.0/`. **Non-REA** means the upstream program's own output or my reading of
documentation.

## How REA was reached

The Claude cloud session that built this had no REA connector (no `rea` tools, `ListConnectors`
empty). REA is a local stdio MCP server, so `tools/rea_mcp.py` launches
`tools/rea/node_modules/.bin/rea mcp` and speaks MCP JSON-RPC to it. `tools/rea_evidence.sh`
repeats every call. `.mcp.json` registers the same server for a local Claude Code session
opened in this folder.

| # | REA tool | input | result file (`evidence/rea-7.1.0/`) |
|---|---|---|---|
| 0 | `tools/list` | none | `00-tools-list.json`: server `rea` 7.1.0, 285 tools |
| 1 | `search_guidance` (read-only) | `"pcap DNS retransmission"` | `01-search_guidance.json`: `no_matches` |
| 2 | `search_guidance` (read-only) | `"packet capture"` | `02-...json`: 1 match, `SKILL.md` "Route the target first" |
| 3 | `inspect_pcap_client` (read-only) | none | `03-...json`: provider `pcap`, TShark 4.2.2 `verified` |
| 4 | `inspect_pcap_capture` | `evidence/lab/capture.pcap` | `04-inspect_pcap_capture.json` |
| 5 | `inspect_packet_capture` (DNS fields) | same | `05-inspect_packet_capture-dns.json` |
| 6 | `inspect_packet_capture` (SYN + HTTP fields) | same | `06-inspect_packet_capture-tcp-http.json` |
| 7 | `inspect_packet_capture` (TCP segments, stream 3) | same | `07-inspect_packet_capture-reuse-segments.json` |
| 8 | `inspect_web_network_capture` (`format: har`) | `evidence/lab-har/mitmproxy.har` | `08-inspect_web_network_capture-mitmproxy-har.json` |
| 9 | `capture_process_scenario` (runtime) | `lab/run_upstream_compare.sh` (k6 v2.4.0, blackbox_exporter 0.30.0, curl 8.5.0 on one scenario) | `09-capture_process_scenario-upstream-compare.json` |
| 10 | `inspect_packet_capture` (DNS fields) | `evidence/compare/compare.pcap` | `10-inspect_packet_capture-compare-dns.json` |
| 11 | `inspect_go_binary` | k6 v2.4.0 binary (sha256 `e24c0e74…`) | `11-inspect_go_binary-k6.json` |
| 12 | `inspect_go_binary` | blackbox_exporter 0.30.0 binary (sha256 `e10b60fd…`) | `12-inspect_go_binary-blackbox_exporter.json` |

The first exploration ran on `rea-agents` 7.0.0, installed outside the project
(`evidence/rea-7.0.0/`). Every packet-level result was re-run on 7.1.0 and is identical.

## Artifacts studied

| product | version | license | how obtained |
|---|---|---|---|
| curl (client) | 8.5.0 (Ubuntu 24.04 package `8.5.0-2ubuntu10.16`) | curl license (MIT-style) | Ubuntu archive; run as a client in the lab |
| Wireshark TShark (dissector engine) | 4.2.2 (`4.2.2-1.1build3`) | GPL-2.0-or-later | Ubuntu archive; used by REA and, as a separate process, by our pcap importer |
| mitmproxy (HAR producer) | 12.3.1 (PyPI, official) | MIT | private venv outside the project; `mitmdump --set hardump=...` in `lab/run_har_capture.sh` |

No upstream source code is copied into this project. Our pcap importer runs `tshark` as an
external program and parses its JSON output, so the GPL code stays in its own process.

The capture: `evidence/lab/capture.pcap`, SHA-256
`c248e6fe3a18839d19074a68fb00ee7d2e5dbac94852b1eccbbdafa0b33c855e`, 63 packets, recorded by
`lab/run_capture.sh` in a private network namespace (loopback only). curl 8.5.0 talked to our
lab DNS server (`lab/dns_server.py`) and HTTP server (`lab/http_server.py`). The lab servers are
ours; the client behaviour (curl) and the dissection (TShark) are upstream.

## Finding T1 (TShark): a retransmitted DNS query does not restart the clock

* **Question:** when a DNS query is retransmitted, which query does TShark's `dns.time` measure
  from, and is the retransmission marked?
* **REA tool and input:** `inspect_packet_capture`, `display_filter: dns`, fields `dns.id`,
  `dns.time`, `dns.retransmission`, `dns.retransmit_request_in`, `dns.response_to`, ...
* **Observed (direct):** frame 29 is the query for `drop-first.lab.test` (id `0x706e`). Frame 30 is
  the same query (same id and source port) 1.001 s later, marked `dns.retransmission=True`,
  `dns.retransmit_request_in=29`. The response, frame 31, has `dns.response_to=29` and
  `dns.time=1.001870`. That is measured from the **first** query. From the retransmission it
  would be 0.000668 s.
* **Agreement (non-REA):** curl reported `time_namelookup=1.002482` s for the same request
  (`evidence/lab/curl-lab-003.json`), so the user-visible delay includes the lost first query.
* **Limits:** one capture, UDP, a single retransmission after a 1 s resolver timeout. TCP DNS,
  multiple retransmissions and a reply to the second query arriving before the first were not
  exercised.
* **Decision:** our pcap importer starts the DNS phase at the first query and records each
  retransmission as a duplicate of the start edge (shown under data quality). It is never a second
  start, which would make the phase "ambiguous", and it never restarts the clock, which would
  hide the delay.
* **Test:** `tests/test_pcap.py::test_dns_retransmission_measured_from_first_query_agrees_with_rea`
  reads `dns.time` from the REA transcript and checks that our independently computed duration
  agrees with it.

## Finding C1 (curl): a reused connection has no DNS or TCP phase, and curl reports `time_connect=0`

* **Question:** when curl reuses a connection for a second transfer, what happens on the wire,
  and what timings does curl report?
* **REA tool and input:** `inspect_packet_capture` (call 6), filter `(tcp.flags.syn==1 && tcp.flags.ack==0) || http`.
* **Observed (direct, REA):** the second request (frame 55) uses `tcp.stream 3`, the same stream
  as the first (frame 49), and `http.prev_request_in=49`. There is no SYN or DNS query between the
  two requests. The only SYN for stream 3 is frame 46.
* **Observed (direct, non-REA):** curl's `-w '%{json}'` for the second transfer gives
  `num_connects=0`, `time_connect=0.0` and `time_namelookup=0.000022`, so `time_connect` is
  smaller than `time_namelookup`. Subtracting the cumulative values naively gives a negative
  TCP time.
* **Decision:** a reused connection's TCP phase is reported as `not performed (connection reused)`.
  It is not shown as `0 ms`, `unknown` or a negative number. The curl importer reads `num_connects`.
* **Test:** `tests/test_curl.py::test_reused_connection_tcp_not_performed` and
  `tests/test_pcap.py::test_reused_connection_has_no_tcp_phase_agrees_with_rea`.

## Finding C2 (curl): repeated `-H` headers apply to every URL in the command

* **Observed (direct, REA, same call as C1):** both requests on stream 3 carry **both**
  `X-Request-ID: lab-004` and `X-Request-ID: lab-005`. The lab script meant one ID per URL, but
  curl applies `-H` to every transfer in the command.
* **Decision:** when a request carries more than one distinct request ID, the pcap importer does
  not pick one. It joins the request by connection only and reports the request ID as ambiguous.
* **Test:** `tests/test_pcap.py::test_conflicting_request_id_headers_reported`.

## Finding T2 vs C3: "application response" means different things in curl and TShark

* **Observed (direct, REA):** for the second request on stream 3, the response headers (139 bytes,
  frame 57) arrive 100.7 ms after the request. The 36-byte body (frame 59) arrives 43 ms later,
  right after the client's ACK in frame 58. TShark's `http.time` for that response is `0.143970`,
  measured to frame 59, where the response finished reassembling.
* **Observed (direct, non-REA):** curl reports `time_starttransfer - time_pretransfer = 100.75 ms`
  (time to first byte) and `time_total = 144.2 ms`.
* **Inference:** the 43 ms gap is consistent with Nagle's algorithm meeting the client's delayed
  ACK, because the server writes the headers and the body separately. The capture alone does not
  prove the cause.
* **Disagreement:** curl's first-byte time and TShark's `http.time` describe different spans.
* **Decision:** we split the old single `app` phase into `app` (request sent to **first** response
  byte) and `transfer` (first response byte to last response byte). Both importers emit the same
  edges, so curl and pcap evidence for one request can be compared.
* **Test:** `tests/test_pcap.py::test_app_is_time_to_first_byte_and_transfer_is_separate`.

## Finding M1 (mitmproxy): its HAR has no DNS timing, and `wait` overlaps `connect`

* **Question:** how does mitmproxy's HAR export represent DNS, connect and reused connections,
  and can its timings simply be added up?
* **Artifact:** `evidence/lab-har/mitmproxy.har`, SHA-256
  `486f561add63253ec3a6f7f1fd7e6c2962dfd8f02d931b52407105859cbe7381`. It was written by
  mitmproxy 12.3.1 (`creator.version`) while curl 8.5.0 sent four requests through it to the lab
  servers (`lab/run_har_capture.sh`, same namespace isolation).
* **REA tool and input:** `inspect_web_network_capture`, `format: har`, `detail: complete` (call 8).
* **Observed (direct, REA, lossless numeric literals):**
  * No entry has a `timings.dns` key.
  * Entry 0 (slow-dns host, 800 ms lab DNS delay) has `connect=802.4332523345947`,
    `wait=804.1365146636963` and `time=1607.6092720031738`.
  * Entry 3 (second transfer on a reused connection) has `connect=-1.0` and
    `receive=42.88601875305176`. That is the same ~43 ms transfer stall seen in the pcap (T2).
* **Independent check (non-REA):** curl's own `time_total` for entry 0's request is 0.808295 s
  (`evidence/lab-har/curl-har-001.json`). The HAR `time` of 1607 ms is about twice the real
  elapsed time.
* **Explanation (non-REA, mitmproxy source `mitmproxy/addons/savehar.py` in 12.3.1):**
  `connect = server_conn.timestamp_tcp_setup - server_conn.timestamp_start`, so it includes name
  resolution. `wait = response.timestamp_start - request.timestamp_end`, where the request ends
  when the proxy has *received* it, before the upstream connect. So `wait` contains `connect`.
* **Limits:** HTTP only (no TLS interception exercised), one producer version, proxy-side view.
  Browser HAR producers were not examined. They follow the spec's sequential layout, which our
  generic path implements but which REA has not verified here.
* **Decisions:**
  1. For mitmproxy HARs, `connect` becomes the composite phase `dns+tcp`. The finding says
     "DNS resolution or TCP connect (source cannot separate them)" and never blames TCP alone.
  2. `app` = `wait - connect`, and the HAR `time` sum is never used, so phases don't overlap.
  3. `connect=-1` becomes `skipped` for dns, tcp and tls (reused upstream connection).
  4. Other producers use the HAR 1.2 sequential layout.
* **Tests:** `tests/test_har.py`. Our timeline span for entry 0 agrees with curl's 808 ms. The
  `time` field is shown to double count.

## Finding K1 (k6 v2.4.0): DNS time lands in `blocked`, `looking_up` stays 0

* **Question:** when DNS is slow, which k6 timing shows it?
* **REA tool:** `capture_process_scenario` ran `lab/run_upstream_compare.sh` under a PTY (call 09).
  The run's terminal output and exit code 0 are in the transcript. The binary identity comes
  from `inspect_go_binary` (call 11).
* **Observed (direct, REA):** `k6-001` (800 ms DNS) shows `looking_up: 0`, `blocked: 801.96`
  and `duration: 2.61`. `k6-003` (lost first query) shows `blocked: 1001.18` and `duration: 0.81`.
  The recorded k6 JSON output in `evidence/compare/k6-out.json` matches.
* **Ground truth:** REA's TShark view (call 10) shows the A answer for `slow-dns-k6.lab.test`
  arriving 801 ms after the query.
* **Limits:** HTTP/1.1 over loopback, default k6 DNS options (cache TTL 5 min per k6 docs). This
  is one VU and one iteration, so `blocked` contains no real connection-pool waiting here. Under
  load it would mix both.
* **Decision:** k6's `blocked` becomes the composite `dns+wait`. With a pcap, nir attributes the
  DNS share and checks agreement. Tests: `tests/test_compare.py::K6Shortcoming`.
* **Why (non-REA source review, k6 v2.4.0 tag):** k6's dialer resolves the name itself
  (`lib/netext/dialer.go`, `d.Resolver.LookupIP(host)`) inside the connection dial, so Go's
  `httptrace` DNS hooks never fire. `lib/netext/httpext/tracer.go` defines `Blocked` as "Waiting
  to acquire a connection" and sets `trail.Blocked = gotConn - getConn`, which spans that dial.

## Finding T3 (TShark 4.2.2): Go resolvers retry with a new transaction ID, and `dns.time` misses it

* **Observed (direct, REA call 10):** for `drop-first-k6.lab.test` the first A query (frame 28)
  is never answered. k6's resolver sends a new query (frame 30) with a new ID, and TShark does
  **not** mark it as a retransmission. The answer (frame 31) has `dns.time = 0.000396`. The same
  happens for blackbox_exporter (frames 100, 101, 102: `dns.time = 0.000345`). For curl/glibc
  (frames 143, 144, 145) the retry reuses the ID, is flagged `dns.retransmission`, and
  `dns.time = 1.0015` (finding T1).
* **Independent check (non-REA):** the tools' own clocks give k6 `blocked` 1001.2 ms and
  blackbox `resolve` 1001.2 ms.
* **Decision:** the pcap importer chains an unanswered query with a later query for the same
  name and type before the connection, and measures from the first attempt. Each retry is kept
  as a duplicate of the start edge, with TShark's per-transaction value in its detail. Tests:
  `tests/test_compare.py::GoDnsRetry`.
* **Limits:** one lost query per lookup, UDP only, and a single client. Retries for different
  names that interleave are not chained.
