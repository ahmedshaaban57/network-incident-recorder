# Morning report: nir, the offline network incident recorder

## Update 2026-12-16: QUIC / HTTP/3 handshakes in pcaps (PR open, not merged)

- A pcap with QUIC traffic (Chrome uses HTTP/3 for Google services, claude.ai and many others)
  now gives one entry per QUIC connection: DNS (joined by SNI, marked `~`), `tcp skipped`, and
  `tls` = the QUIC handshake. `app` stays `unknown`: everything after the handshake is
  encrypted (finding Q2). Findings Q1-Q4 in `docs/UPSTREAM_FINDINGS.md`, REA calls 33-36.
- Verified in the lab against decrypted packets (key log) and the client's own clock. On
  Ahmed's real capture: 16 QUIC connections, handshakes 53-137 ms; the exact Finished packet is
  inferred there (no Chrome key log), with at most 5.3 ms of spread.
- Tests: 137 run, 137 OK locally (TShark 4.2.2).

## Update 2026-12-16: Sysmon importer (PR, not merged)

* `nir add` / `nir convert sysmon` read Sysmon **Event 3** (network connection) and **Event 22**
  (DNS query) from XML, JSON or EVTX (EVTX via Windows' built-in wevtutil). No new dependencies.
* Sysmon logs one moment per event, so it gives `tcp end` and `dns end` edges only: durations
  stay unknown, never estimated. Its value is "which program talked to which host, and did DNS fail".
* Tested on 3 small files from splunk/attack_data (64 Event 3, 8 Event 22, 1 non-Sysmon) plus
  synthetic cases for joins and formats. How to export your own log: `docs/SYSMON.md`.

## Update 2026-12-14: v0.3 (TLS, OpenTelemetry, upload, Windows installer, CI)

**Honest status by roadmap stage** (`DEVELOPMENT_ROADMAP.md`):

| Stage | Status |
|---|---|
| 1. MVP hardening (v0.3) | Done: Unicode fix, Windows file locks, "branch" confirmed by Ahmed, CI on Windows + Ubuntu (green). |
| 2. Alpha (v0.5) | Done: viewer upload + `nir add`, TLS timing (REA L1-L2), OpenTelemetry importer (REA O1-O3), INSTALL.bat + wheel. Left: Firefox / DevTools-exported HAR under REA, HTTP/2 inside TLS, a single `.exe`. |
| 3. Beta (v0.8) | Not started: per-branch collector (always-on capture), baselines, pilot on a real network. |
| 4. Stable (v1.0) | Not started. |

**What it means for the laptop:** the full suite (120 tests, none skipped) passes on a clean GitHub
Windows runner with Wireshark 4.6.10, *including* `INSTALL.bat` and `NIR.bat`. CI found two
Windows-only bugs that are now fixed (the installer could not detect Python under Windows
PowerShell 5.1; Git turned evidence logs into CRLF and broke their SHA-256). Not yet done on
Ahmed's own laptop: run `INSTALL.bat`, then `START_PROJECT.bat` and upload a real capture.

**New:**
- HTTPS pcaps: the TLS handshake is measured with or without keys, so a slow handshake is found
  either way. With the browser's SSLKEYLOGFILE the server response time is measured too. Without
  keys it stays `unknown`, because TLS 1.3 session tickets look like the first response byte
  (finding L1, REA call 25). curl's TLS time includes local setup before the ClientHello (L2).
- OpenTelemetry traces (OTLP JSON): request id = trace id, which is also in the `traceparent`
  header, so traces and pcaps now join exactly. Where OTel is better: its DNS span already
  includes a Go resolver's retry, which TShark's `dns.time` misses (O3).
- `nir add` and the viewer's **Add evidence** box: drop pcap/HAR/curl/k6/Zeek/OTLP/zip files, no
  commands. `INSTALL.bat`, `NIR.bat`; `START_PROJECT.bat` now opens your own `incidents.db`.

**Next upstream apps to analyse with REA** (in order of value for the laptop):
1. Chrome/Edge DevTools "Export HAR" and Firefox HAR (only Playwright's HAR writer is verified).
2. Windows `pktmon` (built into Windows; `pktmon etl2pcap`) and Wireshark's `dumpcap` ring buffer
   on Windows: needs the laptop, so it is a pending local task.
3. HTTP/2 inside TLS (browsers' default), with a key log.
4. The OpenTelemetry Collector binary itself, plus a non-Go instrumentation (Java/.NET/Python).
5. Zeek on a live interface with `ssl.log` for TLS timing without keys.

**Tests:** 120 run, 120 OK locally (TShark 4.2.2) and on Windows CI (TShark 4.6.10); `sh demo.sh`
exit 0 with new sections 3d (TLS) and 3e (OpenTelemetry). REA calls 24-32 are in
`evidence/rea-7.1.0/`; findings in `docs/UPSTREAM_FINDINGS.md`.

**بالمصري باختصار:** المرحلة 1 و2 خلصوا تقريباً. البرنامج دلوقتي بيقيس الـ TLS في الـ HTTPS، وبيقرا
OpenTelemetry، وتقدر ترفع الملفات من المتصفح من غير أوامر، وفي `INSTALL.bat` للتسطيب. الـ tests كلها
(120) نجحت على Windows نظيف في GitHub. فاضل تشغّل `INSTALL.bat` على اللابتوب بتاعك وتجرّب capture حقيقي.

## Update 2026-12-12 (after "continue"): Zeek importer

nir now reads Zeek 9.0.2 logs (`nir convert zeek DIR`, TSV or JSON `conn.log`/`dns.log`/`http.log`).
Zeek is the official image, pinned by manifest digest `sha256:72ce114e…` and fetched by
`tools/fetch_zeek.sh`. It read the same lab captures under REA `capture_process_scenario`
(call 13), and REA's TShark view of the capture (calls 14, 15, 18) is the ground truth.

What REA showed about Zeek's default logs, each pinned by a test in `tests/test_zeek.py`:

| Finding | What Zeek's logs say | Wire (REA) | nir |
|---|---|---|---|
| Z1 | curl's lost first query: an extra dns.log row with no rtt/rcode (looks like a failed lookup) | frame 144 is a retransmission; answer 1001.6 ms | DNS 1001.6 ms; the row is a duplicate start |
| Z2 | k6's lost query: unanswered row on its own uid; the retry's rtt is 0.4 ms | same as TShark T3 | DNS 1000.5 ms, chained from the first attempt |
| Z3 | empty AAAA answer: rcode NOERROR but rtt unset, rejected=T | reply with 0 answers after 0.384 ms (frame 3) | reply time from conn.log; without conn.log, `unknown` |
| Z4 | SYN and request times exact, but no handshake end and no response time | slow server 1500.7 ms (frame 25) | tcp/app `unknown` from default logs; with our site policy, app 1500.7 ms |
| Z5 | conn.log duration 2756 ms for k6-001 | response complete after 2.37 ms | conn duration never used as request time |

With the optional site policy `lab/zeek/nir-request-id.zeek` (ours, not Zeek's, and labelled so
in every event), Zeek logs X-Request-ID and two response times. Then Zeek joins the k6/curl
request ids and agrees with the pcap on every shared edge (clock offset 0.0 ms over 64 edges).
Full table: `examples/zeek-comparison.md`.

**Where Zeek is better:** it is a passive, always-on sensor that needs no client changes, decodes
far more protocols, and keeps small logs instead of pcaps. nir only explains evidence afterwards.

**Tests:** 77 run, 77 OK (54 before, plus 23 Zeek tests). `sh demo.sh` exited 0.
Repeat: `sh demo.sh` (Zeek logs are committed). To re-create the Zeek evidence:
`sh tools/fetch_zeek.sh && sh lab/run_zeek_all.sh`. To repeat the REA calls: `sh tools/rea_evidence.sh`.

## Run this first

```sh
cd network-incident-recorder && sh demo.sh --serve
```

It builds a fresh `demo.db` from five datasets (now including Zeek logs) and prints every
timeline. It writes the reports to `examples/`, runs the 77 tests, and then serves the web viewer at http://127.0.0.1:8765/.
Use `sh demo.sh` to skip the viewer. Needs Python 3.10+. TShark 4.x is needed for the pcap parts;
without it, those steps are skipped. The recorded output is in `examples/demo-output.txt`.

## What you see in the demo (section 3: same scenario, pinned upstreams vs nir)

One lab run inside a private network namespace: slow DNS (800 ms), slow app (1500 ms), a lost
first DNS query (1 s retry), and a reused connection with a ~40 ms body stall. It was run by curl
8.5.0, k6 v2.4.0 and blackbox_exporter 0.30.0, with one tcpdump capture of all of it. The run was
recorded under REA `capture_process_scenario`. Full table: `examples/upstream-comparison.md`.

**Upstream strengths nir combines (visible in the timeline):**
1. **TShark's frame-level DNS and TCP view** (pcap converter). Every pcap number cites a frame.
2. **The tools' own per-request clocks and ids** (k6 `request_id` tag, curl `%{json}`,
   blackbox phases). nir measures each source separately and prints `(agrees)` or `!` when they
   disagree.

**Problem solved:** k6 shows `looking_up 0` and `http_req_duration 2.6 ms` for a request that
spent 802 ms resolving DNS. The DNS time is hidden in `blocked` (finding K1). TShark's `dns.time`
reports **0.4 ms** for k6's 1-second lookup, because Go retries with a new transaction id
(finding T3). nir reports k6-001 as **DNS 801 ms**, with k6's blocked time shown as `dns+wait`
802 ms (agrees). It reports k6-003 as **DNS 1001 ms**, chained from the first lost query. Both
are pinned as regression tests in `tests/test_compare.py` (K6Shortcoming, GoDnsRetry).

**Where upstream is better (honestly):** curl and blackbox_exporter measure DNS correctly on
their own, without a capture. blackbox_exporter probes continuously and alerts, and k6
generates load. nir does none of that; it explains evidence after the fact. TShark decodes far
more protocols, including TLS.

## Evidence

* REA (rea-agents **7.1.0**, project-local in `tools/rea`, client `tools/rea_mcp.py`). Calls
  00–18 are in `evidence/rea-7.1.0/` and can be repeated with `tools/rea_evidence.sh`. Every
  finding below names its REA tool and limits in `docs/UPSTREAM_FINDINGS.md`.

  | Finding | Upstream | What REA showed | Acceptance test agrees? |
  |---|---|---|---|
  | T1 | TShark 4.2.2 | same-id DNS retransmission: `dns.time` from first query (1.0019 s) | yes (test_pcap) |
  | C1 | curl 8.5.0 | reused connection: no SYN/DNS on wire, `time_connect=0` | yes (test_pcap; curl side in test_curl) |
  | C2 | curl 8.5.0 | `-H` applies to every URL | yes (test_pcap) |
  | T2/C3 | TShark + curl | `http.time` 143.97 ms includes ~43 ms stall; TTFB 100.7 ms | yes (test_pcap) |
  | M1 | mitmproxy 12.3.1 | HAR has no dns; connect includes DNS; wait overlaps connect | yes (test_har) |
  | K1 | k6 v2.4.0 | `looking_up 0`, DNS in `blocked` (801.96 ms) | yes (test_compare) |
  | T3 | TShark 4.2.2 | Go retry with new id; `dns.time` 0.4 ms for ~1 s lookup | yes (test_compare) |
  | Z1-Z5 | Zeek 9.0.2 | see the update at the top | yes (test_zeek) |

* Non-REA evidence, labeled as such in the docs: k6 v2.4.0 source review of why DNS lands in
  `blocked`; release and license checks in `RESEARCH.md`; the tools' own clocks.
* **Tests:** `python3 -m unittest discover -s tests` gave **77 run, 77 OK** in the demo run after
  the Zeek milestone (54 before it).
* **Honesty note:** REA analysed the upstream tools and artifacts. It did not write code. The
  code was written by Claude (Opus), and every feature is traced to the finding or requirement
  behind it in `docs/FEATURES.md`.

## Completed

Importer (dedupe, out-of-order, rejects, idempotent by file hash), schema v1.1
(`docs/SCHEMA.md`), timeline, report and summary commands, and a JSON output. Converters for
pcap (TShark), curl, HAR (mitmproxy and generic), k6 and blackbox_exporter. Multi-source
agreement checks, clock-offset estimate, and a local web viewer with waterfalls. Acceptance
fixture: 3 requests (slow DNS, slow app, missing DNS start reported as `unknown`), with
out-of-order events and a duplicate that does not inflate durations. Observed delay is shown
separately from claimed root cause. Research and license table in `RESEARCH.md`.

## Incomplete

* No live capture mode: nir imports files only.
* No TLS decryption, so TLS phases come only from tool timings (curl/k6/blackbox), not the wire.
* Browser-generated HAR (Chrome/Firefox) is handled by the generic HAR path but not verified
  with REA.
* No OpenTelemetry importer yet (researched, not built).
* Zeek: only offline pcap input was exercised, HTTP/1.1 only (no ssl.log/TLS timing). Default
  Zeek logs cannot give TCP handshake end or response time; those stay `unknown` unless the site
  policy is loaded.
* Wire-only DNS joins are inferred by name and order (marked `~`). blackbox probes carry no
  request id, so they are shown beside the matching pcap requests, not joined.
* "Branch" = network site is still my interpretation; please confirm.

## Next step

An OpenTelemetry span importer (server-side view to pair with Zeek's passive view), or Zeek on a
live interface during a fresh `--record` lab run including TLS (`ssl.log`).
