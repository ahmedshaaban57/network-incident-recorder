# Stallmark

**Find where the delay started.** An offline network incident recorder.

**When a web request was slow, Stallmark tells you where the time went.** You give it the evidence you
already have (a packet capture, a browser HAR file, curl output, a Sysmon export and more), and it
answers in one plain sentence, for example *"Most of the delay was TLS handshake to
collector.example.com: 447 ms."* Every number links back to the exact file line or packet it came
from, and what the evidence cannot show stays **unknown**: Stallmark never guesses. The one estimate it makes, how much of a wait was network
travel, is labelled as an estimate.

Your files stay on your own computer (Windows, Linux, macOS). It needs only Python, and uses
Wireshark's TShark for packet captures. The one feature that contacts the internet is the live
check below, and only when you press its button.

![Stallmark: one answer for a slow request, with the slowest connections](docs/images/gui-simple.png)

**New here?** [How to use it](how-to-use/README.md) · [How we made it, step by step](how-we-make/README.md)
(both in Egyptian Arabic and English).

> The command is called `nir` (network incident recorder), so you will see that name in commands.
> "Branch" means a network site (for example `cairo-office`), not a git branch.

## Quick start (3 steps)

**Windows**

1. Install [Python 3.10 or newer](https://www.python.org/downloads/) (tick "Add python.exe to PATH")
   and, for packet captures, [Wireshark](https://www.wireshark.org/download.html).
2. Download this repository (**Code** > **Download ZIP**, then right-click the zip and choose **Extract All**) and
   double-click **`START_NIR.bat`** in the extracted folder. The first time it installs Stallmark
   into the folder (about a minute), then your browser opens on http://127.0.0.1:8765/.
3. Drop your file on the page, type the branch and service, and press
   **Find where the delay started**. (`START_NIR.bat demo` shows an example incident.)

Optional: double-click **`DESKTOP_ICON.bat`** once to get a Stallmark icon on your desktop.
The version you are running is written at the bottom of every page.

**Linux / macOS**

1. Install Python 3.10+ and TShark (`sudo apt install tshark`, or Wireshark on macOS).
2. In the repository folder: `python3 -m nir --db incidents.db dashboard`
3. Drop your file on the page, as above.

Step-by-step guides for beginners: [English](how-to-use/README.en.md) ·
[العربي المصري](how-to-use/README.ar.md).

## What you see

**First page**: drop a file, or press the example button to look around.

![Welcome page with the upload box and the example button](docs/images/welcome.png)

**Simple view** (the picture at the top): one answer, what it means, and the slowest connections.
Click a connection to follow it step by step. There is a dark mode too.

![One request step by step, in dark mode](docs/images/journey-dark.png)

**More details**: every step of every request in plain words, and where each number came from
(file and line, or packet number). An unknown step says why and what to record next time.

![More details view: each step with its result, its meaning and its source line](docs/images/gui-details.png)

**Check my internet now**: is it the router (or Wi-Fi), or the line beyond it (usually the internet
provider)? One button, no commands. It pings the router and three public servers for about 12
seconds, and says "cannot tell" when the evidence is not clear (the picture shows made-up numbers).

![The live check: the router is quick, the line beyond it is slow](docs/images/check.png)

**Was it the network or the server?** Click "Waiting for the server" on any request: the wait is divided into
network travel and the server's own work, as a labelled estimate, or with the reason why it cannot be divided.

**Compare**: a good day beside a slow one, and the step that grew most (made-up data).

![Two days side by side, with the step that grew most](docs/images/compare.png)

**Arabic**: one press switches every page to Egyptian Arabic, right to left. Reports stay in English.

![The simple view in Egyptian Arabic](docs/images/gui-arabic.png)

Marks used everywhere: `unknown` = the evidence does not show this step; `ambiguous` = sources or
packets disagree or are missing, so no number is given; `*` = slower than the limit; `~` = joined
by name and order (inferred), not by an ID; `!` = two sources disagree by more than max(5 ms, 10 %);
`FAIL` = the step failed (for example DNS SERVFAIL). All screenshots use the synthetic example
incident in `fixtures/`, not real data.

## How well does it work? (hard tests)

Stallmark is checked against known answers and against independent tools, not only against itself.
Full report with every failure and its root cause: [`docs/HARD_TESTS_REPORT.md`](docs/HARD_TESTS_REPORT.md).

| what was tested | cases | pass | fail | not run |
|---|---:|---:|---:|---:|
| Known-answer lab: delays added on purpose (slow DNS, high RTT, slow TLS, slow server, lost packets), real curl and headless Chrome; Stallmark must blame the right step and match TShark within 1 ms | 88 | 68 | 8 | 12 |
| Honesty: evidence or packets deleted; Stallmark must say `unknown`, never guess | 538 | 529 | 0 | 9 |
| Public captures (Wireshark and Zeek test files) compared with TShark's own timings, plus IPv6, out-of-order and truncated copies | 151 | 125 | 4 | 22 |
| Bad input: 2,200 fuzzed files for 11 importers and 29 command-line mistakes; no crash, a clear message | 2229 | 2229 | 0 | 0 |
| Very large capture (427 MB, 4.1 million packets) | 3 | 3 | 0 | 0 |
| **all** | **3009** | **2954** | **12** | **43** |

Before the fixes of phase 4 the same suite had 676 failures. None of the 12 left is a wrong number:
8 are browser behaviour or a wrong lab expectation, and 4 are a known design limit for cut-off captures. Each has its root cause in the report.

## Honest limitations

- **It measures, it does not explain.** Stallmark says which step was slow and by how much, not why the
  server or network was slow.
- **It sees only what your evidence saw.** Without a TLS key log saved during the recording, the time
  inside HTTPS, HTTP/2 and HTTP/3 (server wait and download) is unknown. `RECORD_WITH_KEYS.bat`
  opens a browser that saves one. Never share that file: with the capture, it opens your traffic.
- **Browser tricks are invisible.** Chrome opens spare and backup connections; time spent waiting
  for one of them (for example after a lost SYN) is visible neither to Stallmark nor in Chrome's own HAR.
- **Per request, not per connection.** A connection that was refused or never answered is listed.
  One that opened but was cut off before a request was sent does not appear at all.
- **Memory follows the number of requests, not the file size.** A 1 GB recording of large downloads needed about 0.5 GB of memory, but 427 MB of very small packets (4 million packets, more than 300,000 requests) needed about 4 GB. Big captures are divided by
  connection and read in parts, so no connection is cut or counted twice.
- **Lab delays were added in user space.** The cloud machine has no kernel `netem`; the same lab
  with real `tc netem` (for example in WSL) has not been run yet.
- **"Beyond the router" is strong evidence, not proof.** The live check cannot see inside the
  provider's network, and a VPN changes what is measured.
- **Little Windows testing.** On one Windows laptop the viewer opened in English and Arabic, adding a
  file gave the right answer for the lab capture, and the Compare page, the desktop icon, the sync at
  start and the live check worked. A real recording with `RECORD_WITH_KEYS.bat` there gave the
  server's time, after a fault with packets captured out of order was fixed. No other computer has been tried.

## Future work (not built yet)

The plan is to **first ship one strong version that anyone can use**, and only then grow it, so
that the hard tests find problems while the project is still small. These come later, as a new
stage:

- **A data collector running in each branch**: a small service that records captures and timings
  all the time, so the evidence is already there when an incident happens.
- **Multiple users and an API**: shared incidents, accounts, and an HTTP API for other tools.
- **An enterprise edition**: central dashboards across many branches, alerting and
  long-term storage.

Other ideas from the competitor study (`docs/COMPETITOR_STUDY.md`) are listed there as
nice-to-have.

## Reference

Supported evidence: Stallmark's own event files, packet captures (HTTP/1.1, HTTP/2 and
HTTP/3; with a TLS key log also inside HTTPS), curl, HAR (Chrome, Firefox and others), k6, blackbox_exporter, Zeek logs, OpenTelemetry traces and
Sysmon Event 3/22. It reports DNS resolution, TCP connect, TLS, application response (time to
first byte) and response transfer. Dependencies and tool licenses:
[`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md). Decisions taken while building:
[`docs/DECISIONS.md`](docs/DECISIONS.md). Roadmap: [`docs/ROADMAP.md`](docs/ROADMAP.md).
Developers: `sh demo.sh` builds the demo database and runs the tests; the captured output is in
[`examples/demo-output.txt`](examples/demo-output.txt).

### The one-step way (command line)

```sh
# detect, convert and import in one go (files, folders or .zip); copies kept in incidents.db.evidence/
python3 -m nir --db incidents.db add capture.pcapng tls-keys.txt browser.har traces.jsonl \
        --branch branch-north --service payments-api
python3 -m nir --db incidents.db serve     # the viewer has an "Add evidence" upload form too
```

### A realistic workflow (step by step)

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

### What it guarantees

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

### Demo datasets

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

### REA (Reverse Engineer Anything)

REA 7.1.0 is pinned in `tools/rea/package.json`. Install it with `(cd tools/rea && npm ci)`.
`tools/rea_mcp.py` is a minimal MCP stdio client, and `tools/rea_evidence.sh` repeats every REA
call behind the findings, writing the raw transcripts to `docs/evidence/rea-7.1.0/`. `.mcp.json`
registers the same server for a Claude Code session opened in this folder.

### Layout

```
nir/schema.py           event schema validation, timestamps, dedupe keys
nir/store.py            SQLite tables: sources, events, duplicates, rejects, claims
nir/importer.py         JSONL importer
nir/timeline.py         correlation, per-source phase measurement, findings, claim checks
nir/report.py           text / Markdown / JSON
nir/web.py              local web viewer (stdlib http.server, no external assets)
nir/ui.py               the pieces of the page: chart, tiles, request journey
nir/static/             the page's CSS and JavaScript
nir/brand.py            the product name and slogan
nir/gui.py              plain-English answer and step explanations for the viewer
nir/hints.py            what to record next time, for every unknown step
nir/adapters/pcap.py    pcap -> events via TShark (separate process)
nir/adapters/curl.py    curl --write-out '%{json}' -> events
lab/                    isolated capture lab (namespace, DNS + HTTP servers, tcpdump)
tests/hard/              hard tests: known-answer lab, independent oracles, fuzzing
tools/                  REA client and evidence script
evidence/               captures and lab evidence used by tests and docs
how-to-use/             user guide (Arabic, English)
how-we-make/            concepts, technologies, REA, the story, the code, questions
docs/evidence/          REA transcripts and research notes
START_NIR.bat           one-click start on Windows
DESKTOP_ICON.bat        puts a Stallmark icon on the Windows desktop
```

## License

[MIT](LICENSE). Test data and tools from others keep their own licenses: [`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md).
