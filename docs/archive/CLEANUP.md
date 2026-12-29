# Phase 1 cleanup report

Branch `claude/project-thread-5vxbdr`. Plan: `docs/plans/phase-1.md`. Nothing was pushed and no
history was rewritten. Every move below used `git mv`, so `git log --follow` still works.

## Moved (kept, not deleted)

| from | to | why |
|---|---|---|
| `CLOUD_HANDOFF.md`, `PROJECT_STATUS.md`, `PROGRESS.md`, `MORNING_REPORT.md`, `REMAINING_TASKS.md`, `PROJECT_AUDIT.md`, `DEVELOPMENT_ROADMAP.md`, `SYNC_README.md`, `COMPETITOR_COMPARISON.md` | `docs/archive/` | Old session notes. Not maintained (`docs/archive/README.md`). The roadmap is now `docs/ROADMAP.md`; the competitor table is replaced by phase 2. Links *inside* these files were left as written (they are historical). |
| `BEGINNER_GUIDE_EN.md`, `BEGINNER_GUIDE_AR.md` | `docs/` | Keep the root short. Links in README and in the guides fixed. |
| `evidence/rea-7.0.0/`, `evidence/rea-7.1.0/` | `docs/evidence/` | REA transcripts are research evidence, not test inputs of the lab. |
| `REA_ANALYSIS_REPORT.md`, `REA_RESEARCH.md`, `RESEARCH.md` | `docs/evidence/` | Same. |

References updated in: `tests/helpers.py`, `tests/test_{browser,compare,har,otel,pcap,quic,tls,unicode,zeek}.py`,
`tools/compare_upstream.py`, `tools/rea_evidence.sh` (output path), `nir/schema.py` (comment),
`README.md`, `docs/FEATURES.md`, `docs/UPSTREAM_FINDINGS.md`, `docs/ROADMAP.md`, both beginner guides,
`SYNC_NOW.bat`, `scripts/windows/*.ps1` (comment/message text only), and the generated
`examples/upstream-comparison.md` and `examples/demo-output.txt` (`demo.sh` regenerates them
identically). `git grep` finds the old paths only in `docs/archive/` and `docs/plans/`.

Lab evidence (`evidence/lab*`, `evidence/compare`, `evidence/zeek`) stays: tests load it.

## Removed

| file | reason |
|---|---|
| `lab/out-compare/` (20 files: curl/k6/blackbox/tcpdump output, `compare.pcap`) | An older run of `lab/run_upstream_compare.sh`. Its bytes differ from the verified copy in `evidence/compare/`, and nothing (test, doc, script) referenced `lab/out-compare`. |
| `lab/out-har/` (5 files) | Byte-identical to `evidence/lab-har/` (checked by SHA-256 on `mitmproxy.har` and `curl-har-001.json`). |
| `tools/sync_to_project_files.sh` | Copied the repo into a Claude cloud folder. Internal, unused. |
| `license = {text = "MIT"}` in `pyproject.toml` | No license has been chosen (decision D3). |

Lab scripts that defaulted to `lab/out-<name>/` (`run_{har,tls,otel,quic,browser}_capture.sh`,
`run_upstream_compare.sh`) now default to `lab/out/<name>/`; `lab/out/` is gitignored.

Looked at and kept:
- Every `examples/*` file is linked from README, `demo.sh` or a doc, so none was removed.
- The other tracked `*.log` files are lab evidence (`evidence/**`, loaded by tests or cited in docs)
  or the splunk/attack_data samples in `fixtures/sysmon/attack_data/`. None removed.
- `SYNC_NOW.bat`, `CHECK_STATUS.bat`, `scripts/windows/*sync*` stay where they are (the laptop's
  Scheduled Task calls those paths). They are maintainer-only and a candidate to drop before going
  public. `START_PROJECT.bat` stays until phase 6.

## Copied-code scan

Scope: every tracked file outside `evidence/` and `fixtures/`, plus the REA transcripts.

- Searched for license/copyright headers, SPDX tags, `vendor`/`node_modules` paths and pasted
  library code. **None found** in `nir/`, `tests/`, `tools/`, `lab/`, `scripts/`. The only license
  strings are in `tools/*/package*.json` (lockfiles of pinned dependencies) and our own docs.
- `nir/` imports only the Python standard library. The Go lab programs (`tools/otel-lab/*/main.go`,
  40-51 lines each) are short programs that *use* the OpenTelemetry SDK through its public API;
  `lab/zeek/nir-request-id.zeek`, `lab/k6_scenario.js`, `lab/blackbox.yml`, `lab/chrome_har.mjs` are
  small config/driver scripts of our own. Nothing is copied from the tools' sources.
- `fixtures/sysmon/attack_data/*.log` is third-party **data** (splunk/attack_data, Apache-2.0,
  unchanged, with `SOURCES.md`). Kept; listed in `docs/THIRD_PARTY.md`.
- REA transcripts (`docs/evidence/rea-*`): no decompiled or disassembled code. The `inspect_go_binary` /
  `inspect_elf_dependencies` calls list module names and versions only. What is not ours there:
  `rea-*/00-tools-list.json` (0.8 to 0.9 MB each) is the REA server's own tool catalogue (names and
  descriptions of 285 tools), and `*search_guidance*.json` hold short REA guidance snippets (about
  5 to 7 KB each). REA (`rea-agents`) is MIT licensed (npm registry and its GitHub LICENSE), so
  keeping them is allowed, but they are REA's text and not ours. **Ahmed's call** whether to trim
  `00-tools-list.json` to a tool-name list.
- `tools/rea/package.json` says `"license": "UNLICENSED"` for the private helper package. That is
  npm's way of saying "all rights reserved, not published"; it is not a license choice for NIR.

## ResourceWarning

`python3 -X dev -W error::ResourceWarning -m unittest discover -s tests` and the same with
`PYTHONTRACEMALLOC=5`: 151 run, OK, 1 skipped, and no `ResourceWarning` or "Exception ignored"
text anywhere in the output (also checked with `-W default`). No code change was needed; the
earlier fix (database handles and HTTP responses closed) holds.

## Test results

| run | ran | ok | skipped | failed |
|---|---|---|---|---|
| `python3 -m unittest discover -s tests` | 151 | 150 | 1 | 0 |
| `python3 -X dev -W error::ResourceWarning -m unittest discover -s tests` | 151 | 150 | 1 | 0 |
| same with `PYTHONTRACEMALLOC=5` | 151 | 150 | 1 | 0 |
| `sh demo.sh` (offline; runs the suite at the end) | exit 0, 151 run, OK, 1 skipped | | | |

## Still in git history

Audit only. `git log --all` covers 34 commits before this phase, 7 remote branches, 2 author identities for Ahmed
Shaaban plus Claude, pack size 723 KiB. Nothing was rewritten.

**Files ever committed and later removed or moved**
- `lab/out/*` (capture.pcap, curl-lab-00N json/meta, resolv.conf, tcpdump.log): a lab run once
  committed, deleted later and now gitignored. Our own lab output.
- `evidence/rea/*` renamed to `evidence/rea-7.0.0/*` (commit d538d63), and in this phase everything
  moved as listed above. Renames keep history.
- This phase's deletions (`lab/out-compare/`, `lab/out-har/`, `tools/sync_to_project_files.sh`)
  remain readable in earlier commits.

**node_modules, vendor, binaries**: no path under `node_modules/`, `vendor/`, `bin/`, and no
`.exe`, `.dll`, `.so`, `.zip` or `.tar` was ever committed on any branch (checked over all 322
paths ever committed).

**Largest blobs (top 20, bytes)**: all are REA transcripts and our own generated output or
captures, the biggest being `13-capture_process_scenario-zeek.json` (1.19 MB),
`rea-7.1.0/00-tools-list.json` (two versions, 0.89 MB each), `rea-7.0.0/00-tools-list.json`
(0.84 MB), `examples/demo-output.txt` (192 KB, plus three older versions of 60 to 158 KB),
`evidence/lab-quic/quic.pcap` (157 KB), `tools/rea/package-lock.json` (97 KB) and the Sysmon sample
`sysmon_scanning_events.log` (92 KB).

**Not ours but in history**
1. REA tool catalogue and guidance snippets (MIT, see above), in three blob versions.
2. splunk/attack_data Sysmon samples (Apache-2.0, in the tree on purpose).
3. Lab output of third-party programs (curl, k6, blackbox_exporter, tcpdump, mitmproxy, Zeek logs):
   program output generated here, not source code.
4. No third-party source code, no secrets or key files found by file name (`*.pem`, `*.key`, `.env`,
   `id_rsa*`, `credentials*.json` are also in `.gitignore`).

A history rewrite is **not needed** for license reasons. If Ahmed still wants the REA catalogue gone
from history, it would need `git filter-repo --path docs/evidence/rea-7.0.0/00-tools-list.json
--path docs/evidence/rea-7.1.0/00-tools-list.json --path evidence/rea-7.1.0/00-tools-list.json
--invert-paths` (path names as they were at each commit), then a force-push of every branch and
re-clone by everyone, and it would change every later commit id and break the open PRs. Not done.
