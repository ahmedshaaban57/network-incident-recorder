# Competitor study (Phase 2a)

Date of research: 2026-12-20. Scope: nine tools, listed in `docs/archive/plans/phase-2.md`. Docs only, no code
was copied and nothing was installed or run. Line numbers refer to the file as fetched on that date from the
tip of the default branch (the commit SHA was **not** recorded; GitHub's REST `repos/` endpoints were not
reachable from this session, so a line number may drift. Re-check against the URL before relying on it).

Source URLs below use these prefixes:
`RAW` = `https://raw.githubusercontent.com/`. Examples: `RAW zeek/zeek/master/scripts/base/protocols/conn/main.zeek` is
the file `scripts/base/protocols/conn/main.zeek` of the Zeek repo. File names are given as `repo:path:line`.

## 0. What NIR does today (read from the repo, not assumed)

* Phases `dns|tcp|tls|app|transfer`, edges `start|end|skipped` (`docs/SCHEMA.md`). Missing edge => `unknown`;
  `*` = composite phase standing in for its parts (e.g. `dns+tcp` from a HAR); `~` = DNS joined by name and order,
  not by an identifier.
* `nir/adapters/pcap.py` asks TShark for 40-odd fields (`FIELDS`, lines 53-65). It does **not** ask for any
  `tcp.analysis.*` field, for the DNS response code, or for TCP flags other than SYN/ACK. TCP is measured
  from the first SYN to the first SYN-ACK (lines 335-340). DNS retransmissions are handled (T1), plus the Go-resolver retry chain.
* `run_tshark` (pcap.py:100-122) raises `PcapError` for **any** non-zero TShark exit status.

## 1. Summary table

Legend: where NIR is better / worse is about the question "where did the delay start for one request".

| Tool | License | What it does | Strengths | Weaknesses | Bugs / gaps found | NIR better | NIR worse |
|---|---|---|---|---|---|---|---|
| **Zeek** | BSD-3 ([COPYING](https://raw.githubusercontent.com/zeek/zeek/master/COPYING)) | Passive network monitor, writes one log per protocol (conn, dns, http, ssl, quic) | Rich `history` string with retransmit/gap letters; `missed_bytes`; DNS `rtt`; `rejected` flag | Logs are per protocol; no per-request timeline; no TCP/TLS/HTTP phase durations in the logs | #5701 (open) DNS analyzer does not log hostname for responses with no answer; #6027 (closed) CAA replies left `rtt` unset; #499 (closed) duplicate TCP packets not detected as retransmissions. Issue bodies not read, titles only | One answer, `unknown` instead of blank, joins explained | Has real packet-loss accounting; handles far more protocols; scales |
| **Suricata** | GPL-2.0 ([COPYING](https://raw.githubusercontent.com/OISF/suricata/main/COPYING)) | IDS/IPS; EVE JSON events (flow, http, dns, tls, quic) | Stream engine flags retransmissions as events; per-flow `age`, TCP flags | No request-phase timings in the HTTP/DNS records I read (no `rtt`/`duration` in `output-json-dns.c` / `output-json-http.c`) | Tracker is Redmine, not searched (unverified) | Gives timings at all | Detection, volume, protocol decode |
| **Arkime** | Apache-2.0 ([LICENSE](https://raw.githubusercontent.com/arkime/arkime/main/LICENSE)) | Full-packet capture + search (Elasticsearch/OpenSearch) | Keeps pcap; `initRTT` field; QUIC SNI extraction with decryption of Initial packets | One session = one row; RTT is a halved estimate; no per-request phases | #3526 (open) reassembling TCP sessions across linked sessions (title only) | Phases per request; no database stack | Storage, search at scale, pcap retention |
| **Zui (Brim)** | BSD-3 (LICENSE path moved; not verified) | Desktop app to query Zeek/Suricata logs with SuperDB | Drag-and-drop ingest of pcap (runs Zeek/Suricata), pivots | It is a viewer; timing questions are left to the user | Not studied beyond README | Answer-first output | Interactive exploration |
| **NetworkMiner (free)** | Source "open source", license not named on the product page | Extracts hosts, files, credentials, certificates from pcap | Host inventory, JA3/JA4, QUIC parsers added in 3.0 | Page mentions no timing or retransmission analysis; pcapng parsing is Professional only | PcapNG limit is a documented gap | Timing at all | File carving, credential extraction |
| **ntopng (community)** | GPL-3.0 ([COPYING](https://raw.githubusercontent.com/ntop/ntopng/dev/COPYING)) | Live traffic monitor with flows, alerts, nDPI | Per-flow client/server RTT from the 3-way handshake, application latency, retransmit/out-of-order/lost counters, alerts | Numbers are live aggregates, not tied to a request | Zero-RTT guard hides RTT above 5 s (`Flow.cpp:6593`) | Offline, evidence trail, `unknown` not 0 | Live dashboards |
| **TShark / Wireshark** | GPL-2.0 ([COPYING](https://raw.githubusercontent.com/wireshark/wireshark/master/COPYING)) | Packet dissector | Best primitives: `dns.time`, `http.time`, `tcp.analysis.*` flags, QUIC decrypt | Per-packet; the user does the joining | Own T1 finding (REA): `dns.time` of a retransmission is not from the first query | One answer; DNS chaining | Every field NIR uses comes from it |
| **Fiddler Everywhere** | Proprietary EULA (Telerik) | HTTP(S) debugging proxy | Timeline with DNS, TCP, TTFB, TTLB | Sees only what passes through the proxy | Doc admits `ServerGotRequest` is misnamed and unreliable | Passive, no MITM | Easy to use |
| **HttpWatch Basic** | Proprietary, free Basic (Neumetrix) | Browser plugin (Chrome/Edge) time chart | Clear segment definitions | Basic hides details of popular sites | n/a | Offline, any source | Browser view of the page |
| **Charles Proxy** | Proprietary, 30-day trial (XK72) | HTTP(S) debugging proxy | Simple latency definition | Proxy-side view | n/a | Passive | Easy to use |

## 2. Per-problem comparison

### 2.1 DNS query to response time
* **Zeek**: `rtt` is `network_time() - c$dns$ts` set when the answer arrives; zero is deleted
  (`zeek:scripts/base/protocols/dns/main.zeek:639-646`). Unanswered rows stay without `rtt`. The `rejected` flag marks server refusals
  (lines 97-98, 590). A retransmission with the same transaction id is one row (`trans_id`, line 57; pending-query lookup near line 520).
* **Wireshark**: `dns.time` set from the matching request (`wireshark:epan/dissectors/packet-dns.c:5407`), with `dns.retransmission`
  and an expert info `dns.retransmit_request` "DNS query retransmission" (line 8532). Our finding T1 says its `dns.time` does not start at the first query.
* **Arkime**: `parsers/dns.c` has an rcode table (line 100) but the lines I searched contain no response-time field.
* **Suricata**: `output-json-dns.c` contains no latency field (searched for `rtt|latency`).
* **NIR**: first query to last answer, retries chained (T1, T3). **Gap**: the response code is not read, so a `SERVFAIL` answer
  looks like a finished lookup.

### 2.2 TCP RTT / connect
* **Wireshark**: `tcp.analysis.initial_rtt` (`packet-tcp.c:11015`).
* **ntopng**: two numbers: SYN to SYN-ACK is the server side, SYN-ACK to ACK is the client side (`ntopng:src/Flow.cpp:6575-6593`; `clientRTT3WH`,
  `serverRTT3WH`, Flow.h:46); it drops a client RTT above 5 s as a coherence check.
* **Arkime**: `initRTT = (ackTime - synTime) / 2` (`arkime:capture/db.c:899-900`), i.e. a guess that the path is symmetric.
* **Zeek**: `conn.log` has no handshake duration; `duration` is the whole connection, and `history` letters show `S`/`h` (conn/main.zeek:111-142). Own finding Z5.
* **NIR**: SYN to SYN-ACK (what the client waited). It does not use the third leg and does not halve anything.

### 2.3 TLS handshake
* **Zeek**: `ssl.log` fields are `version`, `cipher`, `established` (ssl/main.zeek:34-39, 76-78); I found no handshake duration field there.
* **Suricata / Arkime / ntopng**: parse client hello (SNI, JA3) but no duration in the files I read
  (`suricata:rust/src/quic/quic.rs:68-71`, `arkime:capture/parsers/quic.c:75`).
* **NIR**: ClientHello to the later Finished flight, TLS 1.2 and 1.3, plus QUIC (Q1-Q4). Nobody else I read does this.

### 2.4 HTTP time to first byte
* **Wireshark**: `http.time` = request to response, whole response frame (`packet-http.c:5089`); REA T2 shows it is not time to the first byte.
* **ntopng**: `applLatencyMsec` = first client payload to first server payload on the flow (`Flow.cpp:6213-6224`), per flow not per request.
* **Zeek**: `http.log` has `ts` of the request; no response-time field in base script (`http/main.zeek:36`), hence our site policy.
* **Closed tools (documented behavior only)**: Fiddler "TTFB: delay from the client app making a request to the client receiving the first byte"
  (https://www.telerik.com/fiddler/fiddler-everywhere/documentation/inspect-traffic/overview-insights); Charles "Latency" = finishing sending the request to starting to receive the response
  (https://charlesproxy.com/documentation/faqs/how-does-charles-calculate-latency); HttpWatch "Wait" = idle time waiting for a response (https://help.httpwatch.com/time_chart.html).
  Fiddler splits "Stalled/Send" and warns `ServerGotRequest` is unreliable (https://www.telerik.com/fiddler/fiddlercore/documentation/api/fiddler.sessionmetrics).

### 2.5 Transfer
* HttpWatch "Receive" = time to read the response message (help page above); Fiddler "Transfer"/"Download Body"; Charles has none in the page read.
  NIR's `transfer` = first to last response byte, same idea. Zeek `conn.log` `duration` is not it (Z5).

### 2.6 Loss, retransmission, out-of-order, truncated captures
* **Wireshark** flags: retransmission, fast retransmission, spurious retransmission, out-of-order (`packet-tcp.c:4075-4105`, definitions 493-496, 11798).
* **Zeek**: `missed_bytes` "representative of packet loss" (conn/main.zeek:101-109), `history` letters `t` (retransmitted payload), `g` (content gap), `w`,
  logarithmic counts (lines 125-139). `content_gap` event adds to the counter (line 298-301). Open question: issue #499 (closed) said duplicate packets were not seen as retransmissions.
* **Suricata**: stream engine sets `STREAM_PKT_RETRANSMISSION` events in three cases (`stream-tcp.c:1315-1329`) and detects spurious retransmission (`3650-3660`).
* **ntopng**: tracks `retr/ooo/lost` and `last_network_issues` (`Flow.h:47`), alert based.
* **Arkime**: nothing found in `packet.c` for retransmission (search returned none); not verified further.
* **Truncated file**: verified locally with TShark 4.2.2: a pcap cut 37 bytes short exits with status 2, message "appears to have been cut short in the middle of a packet",
  but `-T json` still prints a valid array (62 of 63 packets). NIR's `run_tshark` raises on any non-zero status, so the whole capture would be rejected (read from code; `nir convert` itself was not run on the cut file).
* **NIR**: nothing about loss in the report, apart from DNS.

### 2.7 QUIC
* **Zeek** `quic.log`: version, connection ids, SNI, history; no handshake duration (quic/main.zeek:33-60).
* **Suricata**: QUIC parser with SNI, JA3/JA4 (`rust/src/quic/quic.rs`).
* **Arkime**: decrypts client Initial to read the SNI, gives up if ClientHello is not assembled in a few Initials (`quic.c:419-434`).
* **Wireshark**: decrypts with a key log; tracks retry (`packet-quic.c:424, 1536`).
* **NIR**: handshake time from first Initial to client Finished (Q1-Q4), the only timing in the set. App time unknown (Q2).

### 2.8 Joining DNS to the connection that used it
* Zeek has `uid` per UDP flow, not a link from DNS to the TCP flow; Arkime/Suricata/ntopng: no join found (not exhaustively checked).
* Fiddler/Charles/HttpWatch see the lookup because they perform it, so no join problem.
* **NIR**: name + order, `~` mark, ambiguity listed. This is better than the passive tools I read; the weakness is that the join rule is untested on IPv6 and DoH/DoT (see nice-to-have N2).

### 2.9 Explaining "unknown"
* No passive tool I read explains missing data: Zeek logs leave fields unset (e.g. `rtt` unset when zero, dns/main.zeek:645), Suricata and Arkime omit keys, ntopng shows 0.
  Wireshark's Expert Info is the only explanatory channel (`PI_NOTE`, `PI_WARN` severities, `packet-tcp.c:11798`, `packet-dns.c:8532`). NIR already prints a reason; it does not say what evidence would fix it.

### 2.10 Plain-English answer for a non-expert
* Zeek/Suricata/Arkime/ntopng/NetworkMiner: tables and logs. Zui: queries. Wireshark: packet list. Fiddler/HttpWatch/Charles: waterfalls with labelled segments (the most readable of the set).
* NIR: one finding sentence per request with `file:line` proof. No competitor gives a sentence.

## 3. Improvements for NIR

Must-have = needed for "anyone can use it and trust the answer" in phases 3-7, buildable tonight, no new runtime dependency.
All use fields TShark already provides (TShark is already required). Ideas come from the sources named; no code was copied.

### Must-have

| # | Idea | Source of the idea | Effort | How a test proves it |
|---|---|---|---|---|
| **M1** | **Partial capture instead of failure.** Accept TShark exit 2 + "cut short" in stderr, keep the packets read, and record a warning ("capture ends mid-packet, last N frames missing") in `meta` and the report. Phases that need the missing tail become `unknown`. | Own observation (local TShark 4.2.2 run above); contrast with Zeek's `x` "analysis partial" history letter (conn/main.zeek:136) | S | Cut `fixtures/lab-capture/capture.pcap` by 37 bytes; `convert` succeeds, warning present, events equal those of the full file except the last frame, no exception. |
| **M2** | **Retransmission notes on TCP.** Request `tcp.analysis.retransmission`, `fast_retransmission`, `spurious_retransmission`; when the SYN (or SYN-ACK) was retransmitted, say "SYN retransmitted, frames X,Y; measured from the first SYN" in the `tcp` detail, and count retransmitted segments inside an exchange in the `app`/`transfer` detail. Durations stay unchanged. | Wireshark flags (`packet-tcp.c:4075-4105`), Zeek `history` letter `t` (conn/main.zeek:125), ntopng retr counters | S | Rows with `tcp.analysis.retransmission` on a second SYN: tcp duration measured from first SYN, detail names both frames. Rows without flags: output byte-identical to today (regression test). |
| **M3** | **Capture-gap honesty.** If `tcp.analysis.lost_segment` / `ack_lost_segment` appears in a stream before the first response byte or before the end of the response, mark that edge's evidence as "capture incomplete" and downgrade the phase to `ambiguous` (not observed). | Zeek `missed_bytes` + `g` letter (conn/main.zeek:101-109, 298-301) | M | Synthetic rows with a lost-segment flag on the response: transfer is `ambiguous` with the frame number in the reason; same rows without the flag: `observed`. |
| **M4** | **DNS failure is not success.** Read `dns.flags.rcode`; an answer with rcode other than NOERROR (NXDOMAIN, SERVFAIL, REFUSED) is reported as "lookup failed with X after N ms" in the detail and the finding text, never as a normal resolution. | Zeek `rejected` flag (dns/main.zeek:97-98, 590); Arkime rcode table (`parsers/dns.c:100`) | S | Row with rcode 2 (SERVFAIL): finding text contains "SERVFAIL"; NOERROR rows unchanged. |
| **M5** | **"What would fix this" hint for every `unknown`/`ambiguous`.** A fixed table maps each reason to one plain sentence: HTTPS without keys => "record with SSLKEYLOGFILE and pass --tls-keylog"; QUIC app time => "needs HTTP/3 qlog or app-side events"; DNS start missing => "capture must start before the query"; no SYN => "capture started mid-connection". Appears in text, Markdown and viewer. | Wireshark Expert Info as the only competitor that explains (`packet-tcp.c:11798`); none of the passive tools do | S | Table-driven test: every reason string the timeline can emit has a non-empty hint (iterate the table; fail if a new reason has none); golden test of the HTTPS-no-keys report containing "SSLKEYLOGFILE". |

### Nice-to-have

* **N1 Split `app` into network RTT and server time** using the third handshake leg (`SYN-ACK -> ACK`) and the first request round trip. Source: ntopng `clientRTT3WH`/`serverRTT3WH`/`applLatency` (`Flow.cpp:6575-6593, 6213-6224`); Charles latency FAQ. Effort M. Test: synthetic stream with known 20 ms RTT and 300 ms think time gives both numbers within 1 ms. Do **not** halve a round trip (Arkime's `initRTT`).
* **N2 IPv6 and dual-stack fixtures.** The join rule is family-neutral by code reading, but untested. Effort S. Test: IPv6 pcap fixture gives the same phases as the IPv4 one.
* **N3 Explain "connection never opened"**: SYN with RST, or SYN with no answer, reported as "refused" / "no reply after N SYNs". Source: Zeek `history` letters `s`,`r` (conn/main.zeek:113-120). Effort S.
* **N4 Zeek importer: use `history` and `missed_bytes`** to add loss notes (same note types as M2/M3). Source as above. Effort S.
* **N5 Capture started mid-connection** warning when a stream has data but no SYN (Zeek's `^` / missing `s` history; Arkime needs `synTime`, db.c:899). Effort S.
* **N6 Surface reused-connection DNS cache** more clearly in the plain-English line. Effort S.
* **N7 Evidence-grade tag** (wire-measured / app-reported / inferred join) next to each number. Effort S.

## 4. Future work (not this release)
* Importers for Suricata `eve.json` (flow/http/dns) and Arkime session JSON; both give coarse timings only, so they would be low-trust sources.
* HTTP/3 request/response timing from qlog or server-side events (QUIC hides everything after the handshake: Q2).
* TLS 1.3 without keys: no way to separate session tickets from data (L1); would need server cooperation.
* Live capture agent, multi-hop correlation (two taps), baselines over time, alert integration.
* A small web "explain this number" view that links every number to the packet frames (partly exists).

## 5. Local oracles for phase 3 (independent second opinion on the same pcap)

Sizes are from this Ubuntu 24.04.5 container (`apt-cache show`; `apt-get install --print-uris -qq`). Nothing was installed.

| Tool | Source | Size | Use as oracle for | Notes |
|---|---|---|---|---|
| TShark 4.2.2 | already installed (apt `tshark` 4.2.2-1.1build3) | package 157,810 B; installed 406 KB (+ wireshark-common 587 KB) | the source NIR already uses; **not** independent | |
| tcpdump 4.99.4 | apt | 478,824 B (installed 1.3 MB) | recording only | |
| Suricata 7.0.3 | apt `suricata` 1:7.0.3-1build3 | package 3,110,408 B; install pulls 67 packages, 9,243,210 B download (installed size of the whole set not computed; the suricata package alone is 9.5 MB) | flow `age`, TCP flags, stream retransmission events (M2/M3 cross-check) | no phase timings (section 2) |
| tcptrace 6.6.7 | apt | 159,300 B; 327,572 B download with dependencies | per-connection RTT and retransmit counts | **Capabilities not verified from docs** (I did not read its manual) |
| ntopng 5.2.1 | apt | 4,843,318 B package; 14,653,662 B download (20 packages); installed 15 MB | handshake RTT, application latency | needs redis/services; heavy for a test lab; community build is older than the `dev` source read above |
| Zeek 9.0.2 | **not in Ubuntu 24.04 apt** (no candidate). Already used in this repo by `tools/fetch_zeek.sh` (official image by digest), `docs/THIRD_PARTY.md:26` | image size not measured here (unverified) | conn history `t`/`g`, `missed_bytes`, dns `rtt`/`rejected` | |
| Arkime | official release `.deb` / Docker (sizes **not checked**) | unverified | `initRTT` only | needs OpenSearch; not worth it for a test lab |
| NetworkMiner | Windows/.NET app | not checked | none (no timing) | |

Recommendation for phase 3: TShark (already there) as the primary check of sources, Zeek (already pinned) for retransmission/gap/rcode fields, Suricata via apt for a third opinion on stream retransmissions.

## 6. Closed tools: documented behavior only

| Tool | License text read | Reverse engineering clause | Treatment |
|---|---|---|---|
| Fiddler Everywhere | "End User License Agreement", Rev. TMPLT14SEPT2023-FIDDLER-EVERYWHERE-22APRIL2024, https://www.telerik.com/purchase/license-agreement/fiddler-everywhere | §1.2.4 "Restrictions", (b): **"disassemble, decompile or 'unlock', decode or otherwise reverse translate or engineer"** and "or attempt in any manner to reconstruct or discover the source code or underlying structure" except where the law of the user's jurisdiction expressly allows (the fetch tool returned only fragments, so the quote is partial and the middle wording is paraphrased) | Forbidden => documented behavior only |
| HttpWatch Basic 16.x | "HttpWatch Basic License Agreement", https://download.httpwatch.com/buy/basiclicense.aspx; free "for commercial and non-commercial use" per https://www.httpwatch.com/editions | **None found.** A summary of the page lists five restrictions (no rental, original setup only, no separating DLLs, no bundling, keep notices) and says the words reverse/decompile/disassemble do not occur. I could not read the raw page (host blocked from the shell), so this is second-hand | Silence in the licence is not permission, I could not read the page verbatim, and the task forbids downloading closed tools => documented behavior only |
| Charles Proxy | "End User License Agreement" dated 8 June 2024, https://www.charlesproxy.com/buy/eula/; 30-day trial | **None found** by the same method (clause 4 bans copying, selling, sublicensing "Charles or any software code"; the words "reverse", "decompile" do not occur per the summary). Second-hand, as above | Same decision => documented behavior only |

Documented behavior used: HttpWatch time chart definitions (https://help.httpwatch.com/time_chart.html), Fiddler Overview timings and
`SessionMetrics` (URLs in 2.4), Charles latency FAQ (URL in 2.4). The Charles Timing-tab page and the Fiddler timers KB page could not be fetched.

## 7. Second look (2026-12-23)

Stallmark was used as a new user would (empty start, refused site, silent site, phone-size page) and
compared again with the tools above. Two were read again on the web that day:
[Wireshark 5.0](https://www.wireshark.org/docs/relnotes/wireshark-5.0.0) and
[PingPlotter](https://pingplotter.com/). Neither was installed or run.

Found and fixed:

| Fault | Now |
|---|---|
| A refused or silent connection was not listed at all (N3) | Listed, with "refused" or "never answered" as the answer |
| No way to see which version is running | Written at the bottom of every page |
| A second double-click started a second copy on another port | It opens the page that is already running |
| Pages were wider than a phone screen | They fit |
| Wireshark can save compressed captures; ours were refused as unknown | `.gz` and `.zst` are read |

Where others are better:

| Tool | What it does better | For Stallmark |
|---|---|---|
| Wireshark 5.0 | Can record which program sent each packet (`--process-info`) | Done on 24 December: we read those names (`docs/UPSTREAM_FINDINGS.md`, P1). Wireshark's own window records them by default |
| PingPlotter | Watches all the time and shows each hop on the way | Our check takes seconds and tells only "router" from "beyond it". Continuous watching is a product decision |
| Browser developer tools | Nothing to install, and they see inside HTTPS at once | We read their HAR files instead |

Still open: split the server wait into network trip and server time (N1), warn when a capture starts in
the middle of a connection (N5). Grouping many identical refusals into one line was open here too, and is
now done (`nir/failures.py`).

## 8. Third look (2026-12-28)

The field was searched again. "Run" means it was started here and its answers were compared with ours; "read" means only its
public pages, code page or documentation were read that day. No code was copied from any of them.

| Tool | Kind | Run or read | Source |
|---|---|---|---|
| Wireshark / TShark 4.2.2 and 5.0.1 | free, GPL | **run** (ours is built on it; `-z expert`, `-z http,stat` too) | [release notes](https://www.wireshark.org/docs/relnotes/wireshark-5.0.1.html) |
| Zeek 9.0.2, Suricata 7.0.3, curl, Chrome | free | **run**, as judges in the lab | [`HARD_TESTS_REPORT.md`](HARD_TESTS_REPORT.md) |
| k6, blackbox_exporter, mitmproxy | free | run in December 2026, section 6 of the findings | [`UPSTREAM_FINDINGS.md`](UPSTREAM_FINDINGS.md) |
| netverdict 0.11 | free, GPL-2.0 | read | [PyPI](https://pypi.org/project/netverdict/) |
| PcapAnalyzer (sebaandrada-cell) | free, Apache-2.0 | read | [GitHub](https://github.com/sebaandrada-cell/PcapAnalyzer) |
| TracePcap | free, AGPL-3.0 | read | its GitHub page |
| it-pcap-triage | free | read | [PyPI](https://pypi.org/project/it-pcap-triage/) |
| Sniffnet 1.5 | free | read | its GitHub page |
| PacketSafari | commercial | read | [pricing](https://www.packetsafari.com/pricing) |
| CloudShark (QA Cafe) | commercial | read | [slow applications](https://www.qacafe.com/resources/slow-application-troubleshooting-with-packet-captures/) |
| SolarWinds NPM, Quality of Experience | commercial | read | its documentation |

**Where we stand**

| Question | Stallmark | netverdict | PcapAnalyzer | PacketSafari | CloudShark | SolarWinds QoE |
|---|---|---|---|---|---|---|
| One sentence: which step was slow | **yes** | yes: network, app, host or ambiguous | a list of problems | yes, written by AI, "inconclusive" allowed | no, you read graphs | network or application time |
| All five steps of one request (DNS, TCP, TLS, wait, download) | **yes** | TCP, DNS, UDP | partly | partly | with graphs | two numbers |
| Inside HTTP/2 and HTTP/3 with a key log | **yes** | QUIC not covered | not stated | not stated | yes (Wireshark inside) | no |
| Every number names its packet or line | **yes** | partly | partly | not stated | yes (packet view) | no |
| Says "unknown" and how to record it next time | **yes** | "ambiguous" | not stated | "inconclusive" | no | no |
| Other evidence beside captures (HAR, curl, Zeek, OpenTelemetry, Sysmon, k6) | **yes, 8 kinds** | no | no | no | Zeek logs | no |
| Works without Wireshark installed | no | **yes** | yes (Docker) | yes (cloud) | yes (cloud) | yes (sensors) |
| Number of different network problems it knows | few, on purpose | more TCP detail | **58 checks** | **many** | many | few |
| Records by itself, all the time | no | on demand | no | no | no | **yes** |
| Many users, alerts, dashboards | no | no | no | **yes** | **yes** | **yes** |
| Files stay on your computer, free | **yes** | **yes** | **yes** | no (or on-premises, price on request) | no (or appliance) | paid, own server |
| Arabic | **yes** | no (English, French) | no (Spanish, English) | no | no | no |

* **Better:** one request followed through all five steps, many kinds of evidence joined with rules, every number traceable, and an
  honest "unknown" with advice.
* **Equal:** telling network time from server time (netverdict and SolarWinds do it too, and ours is labelled as an estimate).
* **Behind:** the number of network problems recognised (PcapAnalyzer, PacketSafari, Wireshark's expert list), and needing Wireshark.
* **Not competing on purpose:** recording all the time, alerts, accounts and many users (a monitoring product), finding attackers
  (Zeek, Suricata, it-pcap-triage), and looking at single packets (Wireshark).

**What this look changed.** Small captures with a known fault were given to Stallmark, and three common ones were answered with "No
requests found": a name that DNS cannot find, a connection that is cut, and anything that is not HTTP. The tools above name these.
Now they are named here too, with the packet that proves it (`nir/adapters/pcap_broken.py`, `nir/trouble.py`): failed and unanswered
lookups, connections cut or still waiting, "unreachable" answers from routers and firewalls, TLS alerts, HTTP errors, unused
connections, and requests through a company proxy. For databases, SSH and other protocols the longest silence is shown as a clue and
never as a measurement. A page to see and delete the saved data, and printing to PDF, came from the same look.

## 9. Fourth look (2026-12-30)

Before calling the project finished, the field was searched once more. Everything new here was only **read about**, not run.

| Tool | Kind | What it does | Compared with Stallmark |
|---|---|---|---|
| [kyanos](https://github.com/hengyoush/kyanos) | free, Apache-2.0, Linux only | Watches requests live from inside the Linux kernel (eBPF): HTTP, DNS, Redis, MySQL, Kafka and more, and reads HTTPS without a key log | **Better** on a Linux server you control: no capture, no keys, more protocols. Its page describes live traffic only. It does not run on Windows |
| [VisualEther](https://eventhelix.com/visualether) | commercial, free edition with limits | Sequence diagrams from a capture; groups sessions by result; the paid editions let an AI answer "why did it fail?" | **Better** in diagrams and telecom protocols. Its page does not describe a time for each step of each request |
| [Meraki AI PCAP Analyzer](https://documentation.meraki.com/Platform_Management/Dashboard_Administration/Troubleshooting_and_Support/Troubleshooting/AI_PCAP_Analyzer) | commercial, Cisco Meraki Wi-Fi only | Explains why a device could not join the Wi-Fi | Another question: joining the Wi-Fi, not a slow request |
| [ai-packet-analyzer](https://jph4cks.github.io/ai-packet-analyzer/) | free, MIT | About 20 checks for connection and security problems; an AI model is optional | More kinds of problems, but its page does not say that it follows one request |
| [netverdict](https://pypi.org/project/netverdict/) | free, GPL-2.0 | Still 0.11 | As in section 8 |

**The conclusion of section 8 holds.** For its one question ("this request was slow: which step, and what proves it?") on a
recording from any computer, no tool found here does all of this together: five steps for each request, the packet behind every
number, an honest "unknown", and evidence from eight other sources. For more kinds of problems, for live watching, or for a team,
the tools above and in section 8 are the better choice. This is a reading of public pages: only running them all on the same
captures would prove it.
