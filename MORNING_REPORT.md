# Morning report: nir, the offline network incident recorder

## Run this first

```sh
cd network-incident-recorder && sh demo.sh --serve
```

It builds a fresh `demo.db` from four datasets and prints every timeline. It writes the reports
to `examples/`, runs the 54 tests, and then serves the web viewer at http://127.0.0.1:8765/.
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
  00–12 are in `evidence/rea-7.1.0/` and can be repeated with `tools/rea_evidence.sh`. Every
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

* Non-REA evidence, labeled as such in the docs: k6 v2.4.0 source review of why DNS lands in
  `blocked`; release and license checks in `RESEARCH.md`; the tools' own clocks.
* **Tests:** `python3 -m unittest discover -s tests` gave **54 run, 54 OK** in the final demo
  run of 2026-12-12.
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
* No Zeek or OpenTelemetry importers yet (researched, not built).
* Wire-only DNS joins are inferred by name and order (marked `~`). blackbox probes carry no
  request id, so they are shown beside the matching pcap requests, not joined.
* "Branch" = network site is still my interpretation; please confirm.

## Next step

Build a Zeek `conn.log`/`dns.log`/`http.log` importer and verify it under REA against a Zeek
run of the same lab scenario. That would add a passive, always-on evidence source without
needing full pcaps.
