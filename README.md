# nir: offline network incident recorder

Answers the on-call question **"Where did the delay start?"** for one branch, service and time
window. It imports evidence (its own event files, packet captures incl. HTTPS with or without TLS keys and
QUIC/HTTP3 handshakes, curl, HAR, k6, blackbox_exporter, Zeek logs, OpenTelemetry traces, Sysmon Event 3/22), rebuilds
each request's timeline, and reports observed durations for **DNS resolution, TCP connect, TLS,
application response (time to first byte) and response transfer**. Every number traces back to
a `file:line` of evidence, and through that to a pcap frame number where there is one.

> **"Branch" means a network branch**, i.e. the site or location where the evidence was
> observed (e.g. `branch-north`), not a git branch.

## Quick start

Requirements: Python 3.10+ (standard library only). TShark 4.x is needed only for packet
captures (`apt-get install tshark`). Node 22+ is needed only to re-run the REA analysis.

```sh
sh demo.sh           # fresh demo.db, all demo datasets + upstream comparison, reports in examples/, runs the tests
sh demo.sh --serve   # same, then open http://127.0.0.1:8765/ for the web viewer
sh demo.sh --record  # records a NEW lab capture first (root + tcpdump + tshark)
```

The captured output of `./demo.sh` is in [`examples/demo-output.txt`](examples/demo-output.txt).
The generated reports are [`examples/incident-report.md`](examples/incident-report.md),
[`examples/lab-report.md`](examples/lab-report.md) and
[`examples/upstream-comparison.md`](examples/upstream-comparison.md) (the same scenario run through
curl 8.5.0, k6 v2.4.0, blackbox_exporter 0.30.0, TShark 4.2.2 and nir, including where the
upstream tools do better). Research and license notes: [`RESEARCH.md`](docs/evidence/RESEARCH.md); dependency and tool licenses: [`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md); cleanup report: [`docs/CLEANUP.md`](docs/CLEANUP.md).

**Windows laptop:** double-click `INSTALL.bat` once, then `START_PROJECT.bat` and use the
**Add evidence** box in the viewer, or `NIR.bat --db incidents.db add FILES... --branch B --service S`.
Step by step: [`BEGINNER_GUIDE_EN.md`](docs/BEGINNER_GUIDE_EN.md) section 4a /
[`BEGINNER_GUIDE_AR.md`](docs/BEGINNER_GUIDE_AR.md) (Egyptian Arabic).

## The one-step way

```sh
# detect, convert and import in one go (files, folders or .zip); copies kept in incidents.db.evidence/
python3 -m nir --db incidents.db add capture.pcapng tls-keys.txt browser.har traces.jsonl \
        --branch branch-north --service payments-api
python3 -m nir --db incidents.db serve     # the viewer has an "Add evidence" upload form too
```

## A realistic workflow (step by step)

```sh
# 1. Convert whatever evidence you have into the event schema (one JSONL file each)
python3 -m nir convert pcap  branch-north.pcap --branch branch-north --service payments-api --out pcap.jsonl
python3 -m nir convert curl  probe.json        --branch branch-north --service payments-api \
        --started-at 2026-12-10T09:00:00Z --request-id req-001 --out curl.jsonl
python3 -m nir convert har      mitmproxy.har  --branch ... --service ... --out har.jsonl   # mitmproxy or browser HAR (Playwright/Chrome checked)
python3 -m nir convert k6       k6-out.json    --branch ... --service ... --out k6.jsonl    # k6 --out json
python3 -m nir convert blackbox probe.prom     --branch ... --service ... --out bbe.jsonl   # blackbox_exporter /probe
python3 -m nir convert zeek     zeek-logs/     --branch ... --service ... --out zeek.jsonl  # dir with conn/dns/http.log (TSV or JSON)
python3 -m nir convert otel     traces.jsonl   --branch ... --service ... --out otel.jsonl  # OTLP/JSON (Collector file exporter)
python3 -m nir convert sysmon   sysmon.xml     --branch ... --service ... --out sysmon.jsonl # Sysmon Event 3/22 (XML, JSON, EVTX on Windows); see docs/SYSMON.md
python3 -m nir convert pcap https.pcapng --tls-keylog keys.txt --branch ... --service ... --out tls.jsonl  # SSLKEYLOGFILE
# 2. Import (idempotent; duplicates and bad lines are recorded, never silently dropped)
python3 -m nir --db incidents.db import pcap.jsonl curl.jsonl app-events.jsonl claims.jsonl
# 3. Ask the question
python3 -m nir --db incidents.db timeline --branch branch-north --service payments-api \
        --since 2026-12-10T08:55:00Z --until 2026-12-10T09:10:00Z      # or --format json
python3 -m nir --db incidents.db report   --branch branch-north --service payments-api --out report.md
python3 -m nir --db incidents.db serve    # browse timelines and waterfalls locally
```

Run commands from the folder you imported from, so the stored `file:line` references resolve.

## What it guarantees

* **Raw evidence is kept.** Each stored event keeps its source path, line number and raw line.
  Converted pcap events name their frame numbers and the capture's SHA-256.
* **Ordering comes from timestamps.** Input order doesn't matter, and events that arrived out
  of order are counted.
* **Duplicates never inflate a duration.** They are set aside and listed, matched by
  `event_id` or else by content. A retransmitted DNS query is a duplicate of the first query,
  so the delay is measured from the query that was lost (see REA finding T1).
* **Missing means `unknown`.** A core phase without both edges is `unknown`, never estimated.
  A phase that provably didn't happen, such as TCP on a reused connection, is `skipped`.
* **A truncated capture is read, not refused.** If TShark says the pcap was cut short, the packets
  before the cut are converted and every event carries a caveat that the report lists. Phases
  whose edge was after the cut stay `unknown`.
* **Retransmissions are noted, never subtracted.** A repeated SYN still counts from the first
  one, and retransmitted segments TShark flags inside the app/transfer phases are counted in the
  evidence detail. Durations are not adjusted.
* **A gap in the capture makes a phase `ambiguous`.** If TShark flags a missing segment inside a
  phase (`lost_segment`), that phase is not reported as observed, and the reason names the frame.
* **A failed DNS lookup is not a healthy one.** An answer with SERVFAIL, NXDOMAIN or another
  error code keeps its measured time but is shown as `FAIL`, and the finding says
  "lookup failed: SERVFAIL after N ms".
* **Every gap says how to close it.** Each `unknown`, `ambiguous` or `not recorded` result (and
  each event that could not be joined) comes with one plain sentence on what to record next time,
  for example "record with SSLKEYLOGFILE and pass `--tls-keylog`" for HTTPS without keys.
* **No guessing on joins.** Records join exactly on `request_id`, or on a connection bound to
  one request. A DNS lookup seen only on the wire is joined by name and order **only** when
  that is unambiguous, and it is marked `~` (inferred). Everything else is listed under
  *Ambiguities*.
* **Several sources are compared, not mixed.** Each source is measured on its own clock. When a
  pcap and curl both saw a phase, the pcap value leads. A difference over max(5 ms, 10 %) is
  flagged `!`, contradictions (observed vs skipped) become `ambiguous`, and the clock offset
  between sources is reported.
* **Observation is not cause.** Reports say where time was spent. Claims made during an incident
  are stored separately and only checked for consistency with the timings.

Zeek (9.0.2) logs are a passive source: default `conn.log`/`dns.log`/`http.log` give DNS
lookups, the SYN and the request time; the optional site policy `lab/zeek/nir-request-id.zeek`
adds X-Request-ID and response times. What Zeek's logs get wrong for this question, and how nir
handles it: [`examples/zeek-comparison.md`](examples/zeek-comparison.md), findings Z1-Z5.

Schema and rules: [`docs/SCHEMA.md`](docs/SCHEMA.md). Upstream behaviour that shaped these rules,
verified with REA: [`docs/UPSTREAM_FINDINGS.md`](docs/UPSTREAM_FINDINGS.md).

## Demo datasets

**`fixtures/incident-2026-12-10/`** is synthetic and hand-written. It has three requests to
`payments-api` at `branch-north`: req-001 has slow DNS (2140 ms), req-002 a slow application
(3200 ms), and req-003 lost its DNS start event, so its DNS is `unknown`. Lines are out of order,
one event is duplicated, one resolver line has no identifiers (reported as ambiguous), one event
belongs to another branch (excluded by scope), and there are two claims (one partly contradicted).

**`fixtures/lab-capture/`** is a real recording. curl 8.5.0 talked to lab DNS and HTTP servers
inside a private network namespace, and tcpdump recorded the traffic. It covers slow DNS, a slow
application, a lost first DNS query (the resolver retransmits after 1 s), and a reused connection
that shows the ~43 ms response-transfer stall. curl's own `--write-out` timings for the same
requests are included, so both sources can be compared.

## REA (Reverse Engineer Anything)

REA 7.1.0 is pinned in `tools/rea/package.json`. Install it with `(cd tools/rea && npm ci)`.
`tools/rea_mcp.py` is a minimal MCP stdio client, and `tools/rea_evidence.sh` repeats every REA
call behind the findings, writing the raw transcripts to `docs/evidence/rea-7.1.0/`. `.mcp.json`
registers the same server for a Claude Code session opened in this folder.

## Layout

```
nir/schema.py           schema v1.1 validation, timestamps, dedupe keys
nir/store.py            SQLite tables: sources, events, duplicates, rejects, claims
nir/importer.py         JSONL importer
nir/timeline.py         correlation, per-source phase measurement, findings, claim checks
nir/report.py           text / Markdown / JSON
nir/web.py              local web viewer (stdlib http.server, no external assets)
nir/adapters/pcap.py    pcap -> events via TShark (separate process)
nir/adapters/curl.py    curl --write-out '%{json}' -> events
lab/                    isolated capture lab (namespace, DNS + HTTP servers, tcpdump)
tools/                  REA client, evidence script, sync script
evidence/               REA transcripts and the capture REA analysed
```
