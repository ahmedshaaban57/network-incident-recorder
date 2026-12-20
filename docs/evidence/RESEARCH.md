# Research: tools that answer "where did the request's time go?"

The user problem: an on-call engineer has a slow request at one branch and wants to know which
phase (DNS, TCP, TLS, server, transfer) the delay started in. They also need to trust that
answer: evidence, gaps, and no double counting. Details of every REA call are in
[`docs/UPSTREAM_FINDINGS.md`](../UPSTREAM_FINDINGS.md). The feature-to-evidence map is in
[`docs/FEATURES.md`](../FEATURES.md).

## Candidates (verified 2026-12-12 against official repos)

"Run" means we ran the pinned build on the shared lab scenario. "Read" means docs and source
only.

| Tool | Kind | Evaluated | Latest tag seen | License | Run? |
|---|---|---|---|---|---|
| curl | client, `--write-out` phase timings | 8.5.0 (Ubuntu 24.04) | curl-8_24_0 | curl (MIT-style) | run |
| Wireshark / TShark | packet dissector, `dns.time`, `http.time` | 4.2.2 (Ubuntu 24.04) | v4.7.4 (dev series) | GPL-2.0-or-later | run (via REA and our importer) |
| mitmproxy | intercepting proxy, HAR export | 12.3.1 (PyPI) | v12.3.1 | MIT | run |
| Grafana k6 | load tester with per-request timings | v2.4.0 release, sha256 `5a5ecf23…` | v2.4.0 | AGPL-3.0 | run |
| Prometheus blackbox_exporter | synthetic probe, per-phase durations | 0.30.0 release, sha256 `91a606bb…` | v0.30.0 | Apache-2.0 | run |
| Zeek | passive network monitor (conn/dns/http logs) | 9.0.2 official image, manifest `sha256:72ce114e…` | v9.0.2 | BSD-3-Clause | run (offline over the lab captures, under REA) |
| Jaeger / OpenTelemetry Collector | distributed tracing | docs only | v2.23.0 / v0.167.0 | Apache-2.0 | read |
| Grafana Tempo | trace store | docs only | v3.1.2 | AGPL-3.0 | read |
| Pixie | eBPF auto-telemetry (CNCF sandbox) | docs only | (no release tag found) | Apache-2.0 | read |
| Arkime | full packet capture + session index | docs only | v6.9.3 | Apache-2.0 | read |
| ntopng | traffic analytics | docs only | 7.0 | GPL-3.0 (community; enterprise editions are commercial) | read |
| Elastic Packetbeat (beats) | wire-level app metrics | docs only | v9.6.0 | Apache-2.0 outside `x-pack`; **Elastic License (source-available, not open source)** inside `x-pack` | read |
| httpstat (reorx / davecheney) | curl/Go phase visualiser | docs only | v1.1.3 / v1.3.0 | MIT | read |
| httptap | phase-by-phase HTTP CLI | docs only | v0.9.0 | Apache-2.0 | read |
| Kentik | commercial network observability SaaS | not evaluated | - | proprietary | no |

## Why people switch, and what we checked

| Complaint (lead) | Source | Our evidence | Status |
|---|---|---|---|
| DNS time vanishes in k6: the `looking_up` timing exists but stays 0, the metrics reference lists no DNS metric, and `blocked` is documented as connection-slot waiting | k6 metrics reference: <https://grafana.com/docs/k6/latest/using-k6/metrics/reference/>, DNS options PR <https://github.com/grafana/k6/pull/1612>, "total duration incl. connection" request closed as not planned: <https://github.com/grafana/k6/issues/2692> | **Reproduced under REA (call 09):** k6 v2.4.0 reports `looking_up: 0`, `blocked: 802 ms`, `http_req_duration: 2.6 ms` for an 800 ms lookup | still present in v2.4.0 |
| `dns.time` doesn't give "first query to final answer" across retries | Wireshark Q&A <https://osqa-ask.wireshark.org/questions/21694/dnstime-from-first-dns-request>; bug 10657 (negative `dns.time` on ID reuse, unconfirmed) <https://lists.wireshark.org/archives/wireshark-bugs/201411/msg00056.html> | **REA calls 05 and 10:** TShark 4.2.2 measures from the first query when the retry reuses the ID (glibc/curl), but Go resolvers (k6, blackbox_exporter) retry with a **new** ID, so `dns.time` = 0.4 ms for a 1 s lookup | same-ID case fixed in 4.2.2; new-ID case remains |
| HAR timings that add up to more than the real elapsed time | mitmproxy HAR support post <https://mitmproxy.org/posts/har-support>; HAR spec <https://w3c.github.io/web-performance/specs/HAR/Overview.html> | **REA call 08 + source:** mitmproxy 12.3.1's `wait` contains `connect`. HAR `time` 1607 ms vs curl 808 ms | present in 12.3.1 |
| blackbox phases summing to more than `probe_duration_seconds` | prometheus-users thread <https://groups.google.com/g/prometheus-users/c/ocvjNfwK2YU> | Not reproduced: in our three probes the phases sum to 0.2–1.3 ms **less** than `probe_duration_seconds` (`evidence/compare/bbe-*.prom`) | not reproduced (lead only) |
| `time_connect = 0` on connection reuse reads like a 0 ms connect | curl tracker (e.g. <https://github.com/curl/curl/issues/3602>) | **REA call 06 + curl output:** `num_connects=0`, `time_connect=0.0 < time_namelookup` | by design in curl |

## Who handles each task best

| User task | Best upstream | Evidence | Tradeoff | What nir does |
|---|---|---|---|---|
| Phase breakdown of one request from the client | curl, blackbox_exporter | call 09: both get DNS right, including the lost first query | no correlation across requests or sources | imports both as observers |
| Ground truth on the wire | TShark | calls 03–07, 10 | per-transaction DNS timing misses Go retries | pcap importer chains unanswered query + retry (regression test) |
| Timings under load | k6 | call 09 | DNS hidden in `blocked` | `dns+wait` composite. With a pcap, DNS is attributed and agreement checked |
| Passive, always-on view of a link | Zeek | calls 13-15, 18 (Z1-Z5) | default logs: no handshake end, no response time; retransmission looks like a failed query; empty answers have no rtt; conn duration includes keep-alive | Zeek importer: DNS chained and recovered, unknowns kept, optional site policy for request id + reply times |
| Proxy-side view | mitmproxy HAR | call 08 | `wait` overlaps `connect`, no DNS key | composite `dns+tcp`, app = wait − connect |
| Correlating everything for one incident | none of the above | - | - | one timeline per request, per-source measurement, inferred joins marked, unknowns kept |

Telemetry detail vs storage: nir stores only edges (start/end/skipped) plus the raw source line,
not packets. A pcap stays the user's file and is referenced by SHA-256 and frame number. The
default is to keep raw lines, because traceability was a hard requirement. A full-packet store
in the style of Arkime is out of scope.

## Design decisions from the research

1. Measure each source on its own clock and compare. Never mix edges across sources (k6, curl,
   pcap and HAR disagree on definitions: T2/C3, M1).
2. Represent "cannot separate" honestly with composite phases (`dns+tcp` for mitmproxy,
   `dns+wait` for k6) rather than guessing a split.
3. DNS lookup = first attempt to final answer, across same-ID retransmissions **and** new-ID
   retries (T1 + Go retry finding).
4. Reuse is `skipped`, never `0 ms` (C1, k6 `connecting=0`).
5. First deliverable (done): k6's load-test timings plus TShark's wire truth, fixing k6's hidden
   DNS and TShark's per-transaction `dns.time`. Regression tests are in `tests/test_compare.py`,
   and the side-by-side results are in [`examples/upstream-comparison.md`](../../examples/upstream-comparison.md).
