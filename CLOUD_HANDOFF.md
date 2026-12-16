# CLOUD_HANDOFF: how any new session continues this project

Read this first, then `PROJECT_STATUS.md`, `REMAINING_TASKS.md` and `PROGRESS.md`.
You do not need the original conversation.

## What this is

**nir**, an offline network incident recorder. It answers the on-call question *"where did the
delay start?"* for one network **branch** (a site/location such as `branch-north`, *not* a git
branch), service and time window. It imports evidence (its own JSONL events, pcaps via TShark,
curl `--write-out` JSON, mitmproxy/browser HAR, k6 JSON, blackbox_exporter probe output, Zeek
logs), rebuilds each request's timeline and reports DNS, TCP connect, TLS, application response
(TTFB) and transfer durations. Every number cites a `file:line` and, where there is one, a pcap
frame. Owner: Ahmed.

## Where things are

| What | Where |
|---|---|
| Private GitHub repo | `https://github.com/ahmedshaaban57/network-incident-recorder` (see PROJECT_STATUS.md for whether the push is done) |
| Branches | `master` = verified checkpoints; `cloud-dev` = ongoing cloud work (the laptop sync follows this one) |
| Cloud project folder (Claude project) | `/mnt/project-files/network-incident-recorder/` (has `.git`; mount drops exec bits, so run `sh demo.sh`, not `./demo.sh`) |
| Laptop | Windows, clone at `C:\Users\Asus\Desktop\Projects\Network Incident Recorder\network-incident-recorder` (since 2026-12-13, branch `cloud-dev`). `..\Reports` holds copies of the report files; `..\Backups` holds bundles |

## How to run and test

```sh
python3 -m unittest discover -s tests     # 137 tests; the pcap ones skip without tshark on PATH
sudo apt-get install -y tshark            # makes all 88 run
sh demo.sh                                # fresh demo.db, all datasets, reports in examples/, runs tests
sh demo.sh --serve                        # plus web viewer on http://127.0.0.1:8765/
python3 -m nir --db demo.db timeline --branch branch-north --service payments-api \
        --since 2026-12-10T08:55:00Z --until 2026-12-10T09:10:00Z
```

Python 3.10+, standard library only (SQLite). Node 22+ only to re-run REA.

## Code map

- `nir/` core: `cli.py` (import, convert, timeline, report, summary, serve), store (SQLite),
  timeline reconstruction, `web.py` (viewer).
- `nir/adapters/`: `pcap.py` (TShark, TLS, `--tls-keylog`), `curl.py`, `har.py`, `k6.py`, `blackbox.py`,
  `zeek.py`, `otel.py` (OTLP/JSON). `nir/ingest.py`: auto-detect + `nir add` + viewer upload.
- Windows: `INSTALL.bat` (`scripts/windows/install.ps1`), `NIR.bat`; CI `.github/workflows/tests.yml`
  (Ubuntu + Windows, approved by Ahmed). `tools/otel-lab/` Go lab (`sh tools/otel-lab/build.sh`).
- `docs/SCHEMA.md` event schema v1.1; `docs/FEATURES.md` feature traceability;
  `docs/UPSTREAM_FINDINGS.md` REA and non-REA findings.
- `fixtures/` synthetic incident + loopback lab capture; `evidence/` upstream outputs and REA
  transcripts; `lab/` scripts that recorded them; `examples/` generated reports.
- `tools/rea/` pinned `rea-agents` 7.1.0 (`npm ci` there); `tools/rea_mcp.py` MCP client;
  `tools/rea_evidence.sh` repeats every REA call.

## Architecture decisions (keep them)

1. Schema v1.1 JSONL: phases `dns|tcp|tls|app|transfer`, edges `start|end|skipped`, composites
   `dns+tcp` (mitmproxy) and `dns+wait` (k6 blocked).
2. Each source is measured separately and compared (`(agrees)` or `!`); clock offsets estimated.
3. Join only on `request_id` or a uniquely bound `conn_id`; wire DNS joins are inferred and marked.
4. Never invent a number: unknown stays `unknown`; reused connections are `skipped`, not 0.
5. DNS retries are chained from the first attempt (findings T1, T3, Z1, Z2).
6. Stdlib only; no network access needed at runtime.

## Rules from Ahmed (must follow)

- Use REA where the project calls for upstream analysis. **Never simulate or fabricate REA output**,
  test results or completed features. Label non-REA evidence as such.
- Be honest about where upstream tools are better.
- Keep `PROGRESS.md` (and `MORNING_REPORT.md` for overnight work) current after every milestone.
- Commit milestones with meaningful messages; push to `cloud-dev`; merge to `master` only after
  `python3 -m unittest discover -s tests` passes.
- Never force-push, rewrite published history, or touch Ahmed's other repositories.
- Exclude secrets, keys, tokens, certificates and non-lab captures (see `.gitignore`).
- Do not purchase services or enable billing.

## REA in the cloud

No REA connector exists in claude.ai cloud sessions. REA runs project-locally:
`(cd tools/rea && npm ci)` then `python3 tools/rea_mcp.py ...` or `sh tools/rea_evidence.sh`.
Details and results: `REA_RESEARCH.md`. If a REA capability needs Ahmed's Windows machine, add it
to `REMAINING_TASKS.md` under "Pending local tasks" and continue other work.

## Acceptance criteria for any new feature

- A converter or feature has unit tests in `tests/`, including a regression test for each upstream
  shortcoming it addresses.
- `sh demo.sh` exits 0 and the full suite passes (with tshark installed).
- Docs updated: README (usage), `docs/FEATURES.md`, `PROGRESS.md`; findings in
  `docs/UPSTREAM_FINDINGS.md` with REA call numbers or a "non-REA" label.

## Next task

The first unchecked item in `REMAINING_TASKS.md`.
