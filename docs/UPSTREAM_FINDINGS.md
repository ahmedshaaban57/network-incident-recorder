# Upstream findings (REA and non-REA)

Every finding says which tool produced the evidence. **REA** means a real call to the REA MCP
server, `rea-agents` **7.1.0** (MIT, github.com/morluto/rea, npm `latest` on 2026-12-12). It is
installed project-locally in `tools/rea/`, pinned exactly in `tools/rea/package.json` and
`package-lock.json`, and called through `tools/rea_mcp.py`. The raw JSON-RPC transcripts are in
`docs/evidence/rea-7.1.0/`. **Non-REA** means the upstream program's own output or my reading of
documentation.

## How REA was reached

The Claude cloud session that built this had no REA connector (no `rea` tools, `ListConnectors`
empty). REA is a local stdio MCP server, so `tools/rea_mcp.py` launches
`tools/rea/node_modules/.bin/rea mcp` and speaks MCP JSON-RPC to it. `tools/rea_evidence.sh`
repeats every call. `.mcp.json` registers the same server for a local Claude Code session
opened in this folder.

| # | REA tool | input | result file (`docs/evidence/rea-7.1.0/`) |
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
| 13 | `capture_process_scenario` (runtime) | `lab/run_zeek_all.sh`: Zeek 9.0.2 over both lab captures, default policy (TSV) and site policy (JSON) | `13-capture_process_scenario-zeek.json` (exit 0; SHA-256 of every log written) |
| 14 | `inspect_packet_capture` (DNS + rcode, answer counts) | `evidence/compare/compare.pcap` | `14-inspect_packet_capture-compare-dns-rcode.json` |
| 15 | `inspect_packet_capture` (SYN, HTTP, FIN) | same | `15-inspect_packet_capture-compare-syn-http.json` |
| 16 | `inspect_elf_dependencies` | Zeek 9.0.2 binary (sha256 `f0069e0b…`) | `16-inspect_elf_dependencies-zeek.json` |
| 17 | `search_guidance` (read-only) | `"zeek"` | `17-search_guidance-zeek.json`: `no_matches` (REA has no Zeek-specific tool; the generic runtime and pcap tools were used) |
| 18 | `inspect_packet_capture` (server payload segments) | same | `18-inspect_packet_capture-compare-server-payload.json` |
| 19 | `capture_process_scenario` (runtime) | `lab/run_browser_capture.sh`: Chrome 158.0.8127.88 driven by Playwright 1.66.0 `recordHar`, plus tcpdump, in the isolated lab | `19-capture_process_scenario-chrome-har.json` (exit 0) |
| 20 | `inspect_web_network_capture` | `evidence/lab-browser/chrome.har` | `20-inspect_web_network_capture-chrome-har.json` |
| 21 | `inspect_packet_capture` (DNS) | `evidence/lab-browser/browser.pcap` | `21-inspect_packet_capture-browser-dns.json` |
| 22 | `inspect_packet_capture` (SYN, HTTP, FIN) | same | `22-inspect_packet_capture-browser-tcp-http.json` |
| 23 | `inspect_packet_capture` (request lines) | same | `23-inspect_packet_capture-browser-request-ids.json` |

The first exploration ran on `rea-agents` 7.0.0, installed outside the project. Every packet-level
result was re-run on 7.1.0 and is identical, so the 7.0.0 transcripts were removed on 2026-12-30
(still in the Git history: `git show 04fb26e:docs/evidence/rea-7.0.0/`).

## Artifacts studied

| product | version | license | how obtained |
|---|---|---|---|
| curl (client) | 8.5.0 (Ubuntu 24.04 package `8.5.0-2ubuntu10.16`) | curl license (MIT-style) | Ubuntu archive; run as a client in the lab |
| Wireshark TShark (dissector engine) | 4.2.2 (`4.2.2-1.1build3`) | GPL-2.0-or-later | Ubuntu archive; used by REA and, as a separate process, by our pcap importer |
| mitmproxy (HAR producer) | 12.3.1 (PyPI, official) | MIT | private venv outside the project; `mitmdump --set hardump=...` in `lab/run_har_capture.sh` |
| Zeek (passive monitor) | 9.0.2 (official image `zeek/zeek:9.0.2-amd64`, manifest `sha256:72ce114e08861889004732ca3f65744eb9b5b6ac69940e9633c58a496eb0f320`; binary sha256 `f0069e0b1a7280d417a1e45ced70665e4db72f74db8cf957f19b26ba50b25e7c`) | BSD-3-Clause | `tools/fetch_zeek.sh` pulls the image from Docker Hub without a Docker daemon, verifies every layer digest and unpacks it outside the project; `lab/run_zeek.sh` runs it with chroot. No Zeek code is copied into nir. |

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

## Zeek 9.0.2: how its default logs describe the same scenario (findings Z1-Z5)

**Artifacts:** Zeek read the two existing lab captures offline (`zeek -C -r <pcap> local`), the way
a sensor on that link would have seen the traffic. Logs are in `evidence/zeek/compare/` and
`evidence/zeek/lab/` (default policy, TSV) and `evidence/zeek/compare-rid-json/` (our site policy
`lab/zeek/nir-request-id.zeek`, JSON). The run was recorded under REA `capture_process_scenario`
(call 13, exit 0). REA recorded the SHA-256 of every log Zeek wrote, and
`tests/test_zeek.py::ZeekRunUnderRea` checks that the committed logs are exactly those.
**Limits for all Z findings:** one Zeek version, offline pcap input rather than a live interface,
loopback traffic, HTTP/1.1 only, a single DNS server, and `-C` because loopback checksums are unset.

### Z1: a same-id DNS retransmission becomes an extra dns.log row that looks like a failed query

* **Observed (direct, REA call 14):** frame 143 queries `drop-first-curl.lab.test` (id `0x4d9c`),
  frame 144 is the same query flagged `dns.retransmission`, and the answer, frame 145, has
  `dns.response_to=143` and `dns.time=1.001608`.
* **Observed (Zeek output, recorded under REA call 13):** `dns.log` has **two** rows with the same
  uid and `trans_id 19868`. The first has `rtt 1.001608`, which agrees with TShark (T1). The second
  has `ts` equal to frame 144's time, `rtt -` and `rcode -`. A query count or failure rate from
  `dns.log` therefore shows a failed lookup that never happened. The first lab capture shows the same
  for `drop-first.lab.test` (REA call 05, frames 29-31).
* **Decision:** an unanswered row with the same uid and trans_id as an answered row is a duplicate
  of the start edge (shown under data quality). The clock is not restarted.
* **Tests:** `Z1SameIdRetransmission` (wire view, measured from the first query, curl's own
  `time_namelookup` agrees, lab capture).

### Z2: a Go resolver's retry is timed alone, like TShark (T3)

* **Observed (direct, REA call 14):** k6's first A query for `drop-first-k6.lab.test` (frame 28) is
  never answered. The retry (frame 30) has a new id and port, and its answer (frame 31) has
  `dns.time 0.000396`.
* **Observed (Zeek output):** two rows on two uids. The lost one has `rtt -` and its conn.log flow is
  `S0`. The retry has `rtt 0.000396`. blackbox_exporter shows the same pattern.
* **Decision:** chain an unanswered query with a later query for the same name and type before the
  connection, as the pcap converter does, and measure from the first attempt.
* **Independent check (non-REA):** k6's own `http_req_blocked` for k6-003 agrees within 5 ms.
* **Tests:** `Z2NewIdRetry`.

### Z3: a NOERROR reply with no answer records has no rtt and `rejected=T`

* **Observed (direct, REA call 14):** k6 sends AAAA and A in parallel. The AAAA reply for
  `slow-dns-k6.lab.test` (frame 3) has rcode 0, zero answers and `dns.time 0.000384`.
* **Observed (Zeek output):** that row has `rcode NOERROR` but `rtt -` and `rejected T`, so it reads
  as unanswered or refused. Its conn.log flow has one reply packet and duration `0.000384`.
* **Why it matters:** a converter that waits for every query type to be answered would never close
  the lookup, and k6-001's 800 ms DNS would turn into `unknown`.
* **Decision:** when the reply arrived (rcode set) but rtt is unset, take the reply time from
  conn.log `ts + duration`, but only if that UDP flow carried this one transaction. This is labelled
  in the event detail. Without conn.log the end stays unknown and is not guessed.
* **Tests:** `Z3EmptyAnswer` (the conn.log time equals frame 3 to the microsecond, and with conn.log
  removed k6-001's DNS is `unknown`).

### Z4: default logs carry the SYN and the request, but no handshake end and no response time

* **Observed (REA call 15 vs Zeek output):** every TCP `conn.log` ts equals its SYN frame time, and
  every `http.log` ts equals its request frame time, exactly. `http.log` has no response timestamp,
  and nothing in the default logs marks the SYN-ACK. A 1.5 s server delay (k6-002, `http.time
  1.500733`, frame 25) leaves no trace in Zeek's default timing fields.
* **Decision:** emit tcp start and app start only. tcp and app are `unknown` from default logs, and
  the finding says a delay there cannot be ruled out. `trans_depth > 1` means a reused connection,
  so dns and tcp are `skipped`, consistent with C1.
* **Site policy (ours, not Zeek's):** `lab/zeek/nir-request-id.zeek` adds `request_id`
  (X-Request-ID), `nir_reply_ts` (when Zeek parsed the response status line) and
  `nir_reply_done_ts` (response complete) to `http.log`. Checked against REA call 18: they equal the
  first server payload frame and the frame that completes each response, for all 13 requests.
  k6-005 shows the same ~42 ms body stall as T2. Every event built from these fields says
  `site policy` in its detail.
* **Tests:** `Z4WireTimesAndReuse`; `AgreementWithPcap` (Zeek and pcap agree on dns, app and
  transfer for 8 requests; clock offset 0.0 ms on 64 shared edges).

### Z5: conn.log duration is not request latency

* **Observed:** k6-001's connection has `duration 2.755976` s in conn.log. REA call 15 shows the
  response complete 2.37 ms after the request (frame 12, `http.time 0.002370`). k6 keeps the
  connection open until the test ends (FIN at frame 63).
* **Decision:** nir never uses conn.log duration as a request time. The only use is the Z3 reply
  time of a one-transaction UDP DNS flow.
* **Test:** `Z5ConnDurationIsNotRequestTime`.

### JSON vs TSV (non-REA, our parser)

With `LogAscii::use_json=T`, Zeek writes intervals such as `rtt` at full double precision
(`0.8008530139923096`), while TSV writes microseconds (`0.800853`). nir stores microseconds, so both
give the same events. `tests/test_zeek.py::Parsing` compares the two at 1 µs.

## Browser HAR: Playwright 1.66.0 `recordHar` with Chrome 158 (findings B1-B4)

Scenario: the same lab (800 ms DNS, 1500 ms app, lost first DNS query, two pages on one host),
loaded as five page navigations with `X-Request-ID` set through `setExtraHTTPHeaders`. REA call
19 ran it (exit 0); call 20 decoded the HAR; calls 21-23 are REA's TShark view of the capture
taken at the same time. Limits: one headless Chrome build on Linux, HTTP/1.1 cleartext on
loopback, Playwright's HAR writer only (Chrome DevTools "Save as HAR" and Firefox were not run).

### B1: `ssl` on a cleartext URL, and `time` counts it twice

* **Observed (REA call 20):** entry 0 (`http://slow-dns-chrome.lab.test:8080/`) has
  `dns 796.014`, `connect 0.693`, `ssl 797.708`, `time 1598.89`. HAR 1.2 says ssl is part of
  connect, so ssl > connect is impossible. The wire (calls 21, 22) shows no TLS (the HTTP request
  follows the handshake directly, frame 8) and 805 ms from the first query to the response.
* **Decision:** the URL scheme decides. `http://` means `tls` skipped and `connect` is all TCP;
  `ssl` and `time` are not used. In any HAR, ssl > connect leaves TCP and TLS unknown.
* **Test:** `test_browser.py::B1CleartextSsl` (3 tests).

### B2: `dns`/`connect` = -1 does not mean the connection was reused

* **Observed:** entry 1 (`app-chrome`) has `dns -1`, `connect -1`. On the wire, Chrome sent the
  A query (frame 17) and opened a **new** TCP connection (frame 20, stream 1) about 1 ms before the
  entry's `startedDateTime`. Every page in the run used a new connection (streams 0-4).
* **Decision:** for browser-made HARs a -1 emits nothing, so the phase is `unknown` (never
  `skipped`) unless another source measured it. With the pcap, nir measures DNS 0.6 ms and TCP
  0.2 ms for that request. mitmproxy keeps its M1 rule, which was verified separately.
* **Test:** `B2MinusOneIsNotReuse` (3 tests).

### B3: the request id header also goes on `/favicon.ico`, which the HAR leaves out

* **Observed (REA call 23):** each page's `X-Request-ID` is also on the page's favicon request on
  the same connection (10 requests on the wire). The HAR has only 5 entries (call 20,
  `total_records 5`).
* **Decision:** the pcap importer keeps the id on the earliest exchange that carries it. Later ones
  become `<id>~2`, `~3`, ... with a correlation note naming the first frame. Before this, the
  favicon was merged into the page's request, and its TCP phase became `ambiguous`.
* **Test:** `B3RepeatedRequestId` (2 tests).

### B4: Chrome's resolver also retries with a new id

* **Observed (REA call 21):** for `drop-first-chrome` the first A query (frame 36, id 0x8d2f) gets
  no answer, and the retry (frame 41, id 0xe8be) is not flagged as a retransmission.
  `dns.time = 0.000469`. Chrome also sends an HTTPS-record query (type 65) beside each A query.
* **Decision:** no new rule. The T3 chaining already measures 1011 ms, which agrees with the
  HAR's `dns 1009.152`.
* **Test:** `B4ChromeDnsRetry`.

## TLS timing: curl 8.5.0 (OpenSSL 3.0.13) over HTTPS, TLS 1.3 and 1.2 (findings L1-L2)

Lab: `lab/run_tls_capture.sh` (REA call 24, `capture_process_scenario`, exit 0) records
`evidence/lab-tls/`: `tls.pcap` (tcpdump), curl `--write-out %{json}` per run, and
`tls-keylog.txt` (SSLKEYLOGFILE from curl). The certificate and key are made per run and deleted;
only the session keys of this throwaway lab run are kept so the capture can be decrypted. Requests:
`tls-001` TLS 1.3, `tls-002` server stalls 600 ms inside the handshake (SNI callback),
`tls-003` TLS 1.2 (`--tls-max 1.2`), `tls-004`/`tls-005` two transfers on one TLS connection.
REA call 25 lists every TLS record and SYN as TShark decodes it **without** keys (REA's
`inspect_packet_capture` has no key-log input); call 26 lists the DNS transactions.

How nir measures TLS from a pcap: start = ClientHello; end = the later of the client's and the
server's ChangeCipherSpec/Finished flight after ServerHello. For TLS 1.3 that is the client's
Finished (frames 10, 29, 72 in call 25); for a full TLS 1.2 handshake it is the server's Finished
(frame 51). Later requests on the same TLS connection get `tls skipped`.

### L1: after a TLS 1.3 handshake, session tickets look like the first response bytes

* **Observed (REA call 25):** on stream 3 the request goes out in frame 73; the server then sends
  frame 74 (+0.01 ms) and frame 76 (+44 ms), each one 282-byte record with opaque type 23
  (application data), before the response record in frame 78 (+101 ms, the server waits 100 ms).
  Stream 0 shows the same with frame 12.
* **Non-REA check (TShark 4.2.2 with the lab key log):** frames 12, 74 and 76 decrypt to
  handshake type 4 (NewSessionTicket); the HTTP response starts in frames 14 and 78.
* **Effect:** "first server payload after the request" (the rule used for cleartext HTTP, T2)
  gives a TTFB of 0.01 ms instead of 101 ms on an encrypted stream.
* **Decision:** with `--tls-keylog`, only decrypted application-data records count as response
  bytes. Without keys, nir reports TCP, TLS and DNS (joined by the ClientHello SNI) for each TLS
  connection and leaves app and transfer `unknown`, rather than report a wrong TTFB. A slow
  handshake is still found without keys (`tls-002`: 602 ms).
* **Test:** `test_tls.py::TlsWithKeys::test_session_ticket_is_not_the_first_response_byte` (fails
  before the fix), `TlsWithoutKeys` (3 tests).

### L2: curl's TLS time starts at TCP connect, before the ClientHello is sent

* **Observed:** curl's TLS phase is `time_appconnect - time_connect`. For `tls-001` that is
  5.5 ms; the wire handshake (ClientHello frame 6 to client Finished frame 10, call 25) is 3.0 ms.
  The ClientHello leaves 2.4 ms after the SYN-ACK (frames 4 and 6). `tls-003`: curl 3.8 ms, wire
  1.8 ms, gap 1.9 ms. In an earlier, unrecorded trial run (non-REA) the gap on the first transfer
  was 7 ms, which looks like the client loading its CA file.
* **Decision:** no change; both numbers are kept as separate sources and agree within the roadmap
  tolerance of max(5 ms, 10%). Read curl's TLS figure as "client TLS setup + handshake"; the pcap
  figure is the handshake on the wire.
* **Test:** `test_tls.py::TlsWithKeys::test_agrees_with_curl_within_tolerance`.

### Limits (honest)

* HTTP/2 inside TLS is not decoded (the lab forces `--http1.1`); browsers and curl use h2 by
  default, so with keys an h2 connection still yields only TCP/TLS/DNS.
* TLS 1.3 0-RTT over TCP was not tested. QUIC/HTTP3 (including 0-RTT): see findings Q1-Q4.
* REA could not decrypt; the decrypted view is TShark with the key log (non-REA).

## QUIC / HTTP/3: aioquic 1.9.3 client and server, TShark 4.2.2 (findings Q1-Q4)

Why: a 20 s Chrome browsing capture from Ahmed's laptop (not committed) was about 79% QUIC by
bytes, and nir showed none of it. Lab: `lab/run_quic_capture.sh` (REA call 33,
`capture_process_scenario`, exit 0) records `evidence/lab-quic/`: `quic.pcap` (tcpdump),
`quic-keylog.txt` (aioquic's SSLKEYLOGFILE-format secrets for this throwaway run) and
`client-*.json` (the client's own clock). aioquic is a lab-only dependency
(`lab/quic-requirements.txt`); nir does not import it. The lab kernel has no netem, so
`lab/udp_delay_proxy.py` adds 25 ms each way; only the client side of the proxy is captured.
Runs: `quic-001` new connection; `quic-002` server answers after 300 ms; `quic-003` the server
ignores the first two client datagrams (the whole first Initial flight is lost); `quic-004` DNS
answer after 300 ms; `quic-005` resumed session with 0-RTT data. REA call 34 lists every QUIC
datagram as TShark decodes it **without** keys, call 35 the DNS transactions; call 36
(`search_guidance "quic http3"`) has no matches, so REA has no bundled QUIC guidance.

How nir measures a QUIC connection from a pcap: `tls` start = the client's first Initial packet;
`tls` end = the client's Finished. `tcp` = skipped. `app` and `transfer` are not emitted (unknown).
DNS is joined by SNI and order, as for TCP. Each connection is one entry named
`<pcap>:quic<n>#1` (TShark's `quic.connection.number`). No schema change was needed.

### Q1: without keys the client's Finished is not visible, but its packet is

* **Observed (REA call 34):** TShark decrypts Initial packets without any key (their keys come from
  the connection ID), so the ClientHello, SNI and ServerHello are visible. Handshake and 1-RTT
  packets are opaque. In every lab connection the client sends a Handshake packet and then, 0.2 to
  1.8 ms later, its first short-header (1-RTT) packet (frames 9/10, 47/48, 90/91, 129/130, 173/174).
* **Ground truth (non-REA: TShark with `quic-keylog.txt`):** the decrypted Finished
  (`tls.handshake.type` 20) is in exactly that Handshake packet for all five connections.
* **Rule:** without keys, the end is the client's last Handshake packet sent before its first 1-RTT
  packet. Chrome also sends ACK-only Handshake packets; when more than one client Handshake packet
  follows the server's last Handshake packet, the `detail` names them and their spread. In
  Ahmed's Chrome capture the spread was 0 to 5.3 ms on handshakes of 53 to 137 ms. **Not verified
  with Chrome's own keys**: the capture has no key log.
* **Tests:** `test_quic.py::QuicWithKeys::test_inferred_finished_is_the_decrypted_finished`,
  `QuicWithoutKeys::test_handshake_edges_are_the_frames_rea_shows`, `test_finished_window_reported`.

### Q2: app and transfer stay unknown for HTTP/3 without keys

(Updated 22 December 2026: with a key log they are now measured, see H1-H4.)

* **Observed (REA call 34, client-quic-002.json):** after the handshake both sides send only
  short-header packets. The request, the 300 ms server wait, the response and the server's
  NewSessionTicket (decrypted: frame 11 carries handshake type 4) are all in them. Without keys the
  wire cannot tell a response byte from a ticket or an ACK (the same problem as L1, but worse:
  even the record type is encrypted).
* **Decision:** no `app` or `transfer` events. The 300 ms server wait of `quic-002` is reported as
  `app unknown`, not moved into `tls` and not guessed. With a key log TShark 4.2.2 decrypts the
  packets, but nir does not decode HTTP/3 (QPACK headers, stream frames) yet: still unknown.
* **Tests:** `test_tcp_skipped_app_and_transfer_unknown`, `test_slow_server_is_not_blamed_on_anything`.

### Q3: QUIC has no separate connect phase

* **Source (RFC 9000 7, RFC 9001 4, non-REA):** the transport handshake and the TLS 1.3 handshake
  are one exchange; the first round trip already carries the ClientHello.
* **Decision:** `tcp` is `skipped` (the source shows the phase did not happen; schema rule). The
  `tls` phase of a QUIC connection covers about one round trip, like TLS 1.3 over TCP, but the
  connection set-up is inside it. Compare QUIC `tls` with TCP `tcp + tls` when judging the whole
  cost of a new connection. The default `tls` threshold (200 ms) is unchanged.

### Q4: a lost Initial is resent; the clock is not restarted

* **Observed (REA call 34):** in `quic-003` the ClientHello starts at CRYPTO offset 0 in frame 82
  and again in frame 84, 201 ms later (the client's probe timeout). The handshake ends at frame 90.
  The client's own clock says 268.7 ms; the wire says 264.1 ms from the first Initial.
* **Decision:** as with DNS retransmissions (T1), the phase starts at the first Initial and the
  resend is named in `detail`. A Retry and 0-RTT data (`quic-005`, frame 164) are noted the same
  way. With a key log the decrypted Finished also starts at CRYPTO offset 0 (of the Handshake
  level); datagrams holding a Handshake packet are therefore not counted as a resent ClientHello.
* **Tests:** `test_lost_initial_keeps_the_first_initial_as_start`, `test_zero_rtt_is_noted`,
  `test_decrypted_finished_is_not_a_resent_clienthello`, `test_agrees_with_the_clients_own_clock`
  (wire 57 to 264 ms; the client's clock is 5 to 10 ms longer because it starts before Python
  builds the first Initial).

### Limits (honest)

* Only TShark 4.2.2 (here) was run on the QUIC lab; Windows CI uses 4.6.10. Chrome was not run in
  the lab; its behaviour comes from one real capture without keys.
* ECH (Encrypted Client Hello) hides the real server name: the SNI is then the provider's public
  name and the DNS join will not match. Not seen in Ahmed's capture; not tested.
* Connection migration and several connection IDs are left to TShark's `quic.connection.number`;
  a capture that starts after the first Initial gives no QUIC entry for that connection.
* DNS over HTTPS (browser setting) leaves no DNS packets to join: `dns` is then `unknown`.

## Requests inside HTTP/2 and HTTP/3 (findings H1-H4)

**Not REA findings.** They come from our own lab captures, read with TShark 4.2.2 and a key log
(`evidence/lab-h2-h3/`, `evidence/lab-browser-h2-h3/`), with delays added on purpose. Code:
`nir/adapters/pcap_streams.py`; tests: `tests/test_streams.py`.

* **H1, the stream is the request.** Many requests share one connection, so timing by connection mixes
  them. Each stream is followed alone; three overlapping requests, one delayed 600 ms, gave 601 ms.
* **H2, the first byte is the first final HEADERS frame.** A 1xx answer is not the response.
* **H3, the last packet of an HTTP/3 answer is not always its last piece.** UDP packets arrive in any
  order, so the end is the packet that completes the stream's bytes up to its FIN.
* **H4, without keys there is nothing to follow.** TShark shows no frames, so app and transfer stay unknown.

## Firefox HAR: Firefox 162 (findings F1-F3)

**Not REA findings.** The real Firefox was recorded against servers with known delays, and its HAR was
compared with the packets (`evidence/lab-browser-h2-h3/`). Code: `nir/adapters/har.py`.

* **F1:** `ssl` is not part of `connect`; in Chrome's HAR (and HAR 1.2) it is.
* **F2:** 0 for dns, connect or ssl can mean "not measured", so it is treated as unknown.
* **F3:** a refused request has status 0 and `wait` 0. There was no answer, so there is no app or transfer.

After the fix, Firefox and Chromium HAR files agree with the packets within 7 ms.

## OpenTelemetry: Go SDK v1.48.0, otelhttp + otelhttptrace v0.73.0, OTLP/JSON (findings O1-O3)

Lab: `lab/run_otel_capture.sh` (REA call 28, `capture_process_scenario`, exit 0) records
`evidence/lab-otel/`: `otel.pcap` (tcpdump) and `otel-traces.jsonl`. A Go client
(`tools/otel-lab/client`) wraps its transport with otelhttp and otelhttptrace; a Go server
(`tools/otel-lab/server`) uses otelhttp's handler; both export over OTLP/HTTP to
`tools/otel-lab/receiver`, which writes each export request as one line with the Collector's pdata
`ptrace.JSONMarshaler` (the encoder the Collector's file exporter uses). **The receiver is ours,
not the Collector binary.** REA call 29 (`inspect_go_binary`) confirms what the client was built
with: go1.26.0, otel v1.48.0, otelhttp/otelhttptrace v0.73.0, proto/otlp v1.11.0. Calls 30/31 list
the DNS and HTTP packets; every request carries `Traceparent: 00-<trace id>-<span id>-01`.

How nir reads it (`nir/adapters/otel.py`): request_id = trace id; dns/tcp/tls from the
`http.dns`/`http.connect`/`http.tls` spans; reused connections from `http.getconn`
(`http.conn.reused=true`); app = end of `http.send` to start of `http.receive`; the SERVER span is a
separate observer. The pcap converter now takes the trace id from `traceparent` when there is no
`X-Request-ID`, so wire and traces join **exactly**, not by inference. All six requests agree with
the wire within max(5 ms, 10%), including the 1001 ms DNS lookup where the first A query was lost.

### O1: no span covers the wait for the server

* **Observed (otel-traces.jsonl; non-REA reading of the spans):** for `/delay/1500` the client spans
  are `http.send` 12.8 ms after start and `http.receive` 1516.4 ms after start; nothing covers the
  1.5 s between them. In a trace viewer the slow part is a gap. The SERVER span (1500.9 ms) is the
  only span that shows it. Source (`clienttrace.go` v0.73.0, non-REA): `http.receive` starts at
  `GotFirstResponseByte`.
* **Decision:** nir derives app from the two span edges; it agrees with the wire (1501 ms).

### O2: `http.receive` ends when the connection goes back to the pool

* **Source reading (non-REA):** `putIdleConn` ends `http.receive`. In the lab (keep-alive on, body
  read) it agrees with the wire (0.1 ms). With keep-alive off or an unread body that hook may never
  run, so the span would not be exported and transfer stays `unknown`. Not tested in the lab.

### O3: where OpenTelemetry is better than TShark

* The `http.dns` span measures what the application waited for: 1001.3 ms when the A query was
  lost and the Go resolver retried with a new id. TShark times that retry alone
  (`dns.time 0.000377`, REA call 30 frame 38: finding T3). The OTel span needs no chaining rule.

### Limits (honest)

* Only Go's otelhttptrace span names are mapped. Clients without sub-spans (most auto-instrumented
  Java, Python, .NET HttpClient) give one CLIENT span that is not split (`meta["unsplit"]`).
* The OpenTelemetry Collector binary itself was not run; only its pdata JSON encoder.
* Several HTTP client requests in one trace are named `<trace id>-<span id>`; a pcap cannot tell
  them apart by `traceparent` alone and repeats get `~2` (rule B3).

## Wireshark 5.0.0: which program sent each packet (P1, not REA)

* **Observed** (`evidence/lab-programs/loopback.pcapng`, real `dumpcap --process-info`, and the v5.0.0
  source): a packet carries the IDs of the processes that had its socket open. Between two programs on
  one computer it carries both, the sender first. A short-lived client can be missed; then only the
  server is listed, on every packet of the connection.
* **Decision:** the program that asked is the one listed first in the client's packets and last in the
  server's. If only one program was seen on a connection inside one computer, none is named. In a
  recording made on the server, the server's program is not presented as the one that asked.
* **Privacy:** NIR asks TShark for `frame.process.pid` and `frame.process.name` only. A recording made
  with the "full" setting still holds paths, command lines and users in the file itself.
* **Limits:** not yet run on a Windows recording. A connection opened by a VPN or an antivirus on behalf
  of another program carries the name of the VPN or antivirus.
