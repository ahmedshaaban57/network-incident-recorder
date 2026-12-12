# Upstream findings (REA and non-REA)

Every finding says which tool produced the evidence. **REA** means a real call to the REA MCP
server (`rea-agents` 7.0.0, from github.com/morluto/rea commit
`b4d749b0cfa03c13e2e5185b61874b5bc6d8d195`, MIT) made through `tools/rea_mcp.py`; the raw
JSON-RPC transcripts are in `evidence/rea/`. **Non-REA** means the upstream program's own output
or my reading of documentation.

## How REA was reached

The Claude cloud session that built this had no REA connector (no `rea` tools, `ListConnectors`
empty). REA is a local stdio MCP server, so I installed `rea-agents@7.0.0` (the version pinned in
the repo's `mcp.json`) under `/home/user/rea-runtime`, outside the project, and drove its real MCP
server with a minimal JSON-RPC client. The repo's `.mcp.json` registers the same server for a
local Claude Code session.

| # | REA tool | input | result file |
|---|---|---|---|
| 0 | `tools/list` | none | `evidence/rea/00-tools-list.json` (274 tools) |
| 1 | `inspect_pcap_client` (read-only check) | none | `01-inspect_pcap_client.json`: provider `pcap`, TShark 4.2.2 `verified` |
| 2 | `inspect_pcap_capture` | `evidence/lab/capture.pcap` | `02-inspect_pcap_capture.json` |
| 3 | `inspect_packet_capture` (DNS fields) | same | `03-inspect_packet_capture-dns.json` |
| 4 | `inspect_packet_capture` (SYN + HTTP fields) | same | `04-inspect_packet_capture-tcp-http.json` |
| 5 | `inspect_packet_capture` (TCP segments, stream 3) | same | `05-inspect_packet_capture-reuse-segments.json` |

## Artifacts studied

| product | version | license | how obtained |
|---|---|---|---|
| curl (client) | 8.5.0 (Ubuntu 24.04 package `8.5.0-2ubuntu10.16`) | curl license (MIT-style) | Ubuntu archive; run as a client in the lab |
| Wireshark TShark (dissector engine) | 4.2.2 (`4.2.2-1.1build3`) | GPL-2.0-or-later | Ubuntu archive; used by REA and, as a separate process, by our pcap importer |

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
* **REA tool and input:** `inspect_packet_capture`, filter `(tcp.flags.syn==1 && tcp.flags.ack==0) || http`.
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
