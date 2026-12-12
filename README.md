# nir: offline network incident recorder

Answers the on-call question **"Where did the delay start?"** for one branch, service and
time window. It imports event files, rebuilds each request's timeline, and reports observed
durations for DNS resolution, TCP connection establishment and application response, with
every number traceable to a `file:line` of evidence.

Python 3.10+ standard library only (SQLite via `sqlite3`). No capture privileges needed: it
works on imported event files.

> **"Branch" means a network branch**, i.e. the site or location where the events were
> observed (e.g. `branch-north`), not a git branch.

## Run the demo

```sh
./demo.sh
```

This creates a fresh `demo.db`, imports `fixtures/incident-2026-12-10/`, prints the timeline,
writes [`examples/incident-report.md`](examples/incident-report.md) and runs the tests. The
captured output is in [`examples/demo-output.txt`](examples/demo-output.txt).

## Commands

```sh
python3 -m nir --db incidents.db import FILE.jsonl [...]
python3 -m nir --db incidents.db timeline --branch B --service S \
    [--since ISO] [--until ISO] [--threshold app=500] [--format text|json]
python3 -m nir --db incidents.db report --branch B --service S [...] --out report.md
python3 -m unittest discover -s tests
```

Run commands from the repository root so the stored `file:line` references resolve.

## What it guarantees

* **Raw evidence kept.** Each event row stores the source path, line number and raw line.
* **Ordering from timestamps.** Input order is irrelevant; out-of-order arrivals are counted.
* **Duplicates never inflate.** Duplicates are set aside (by `event_id`, else by content) and listed.
* **Missing means `unknown`.** A phase without both edges is reported as `unknown`, never estimated.
* **No guessing on joins.** Records join only on `request_id`, or on a `conn_id` bound to exactly one
  request. Everything else is listed under *Ambiguities* with candidate requests as a hint.
* **Observation is not cause.** The report says where time was spent. Claims made during the
  incident are stored separately and only checked for consistency with the timings.

Schema, join rules and measurement rules: [`docs/SCHEMA.md`](docs/SCHEMA.md).

## Fixture

`fixtures/incident-2026-12-10/` has three requests to `payments-api` at `branch-north`:

| request | scenario | expected |
|---|---|---|
| req-001 | slow DNS | dns 2140 ms, delay starts in DNS |
| req-002 | slow application | app 3200 ms, delay starts in application response |
| req-003 | DNS start event lost | dns `unknown`, delay in DNS cannot be ruled out |

Also included: lines out of timestamp order in every file, a duplicated DNS end event
(`ct-002`), TCP events that only carry `conn_id` (joined through the proxy's binding), a
resolver log line with no identifiers (reported as ambiguous, not joined), an event from
another branch (excluded by scope), and two claims (one partly contradicted by the timings).

## Layout

```
nir/schema.py     schema v1 validation, timestamp parsing, dedupe keys
nir/store.py      SQLite tables: sources, events, duplicates, rejects, claims
nir/importer.py   JSONL importer
nir/timeline.py   correlation, phase measurement, findings, claim checks
nir/report.py     text / Markdown / JSON rendering
nir/cli.py        command line
```

## Not in this slice

Live packet capture, pcap/HAR/log-format adapters (write a converter to schema v1), TLS as a
separate phase, baselines learned from history instead of fixed thresholds.
