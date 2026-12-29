# Phase 1 plan: cleanup

Branch: `claude/project-thread-5vxbdr` (base = PR 3 + PR 4 merged). One PR, base = PR 4's branch.

## Goals
1. Root holds only what a new user needs: README.md, pyproject.toml, demo.sh, INSTALL.bat, NIR.bat,
   START_PROJECT.bat (kept until phase 6 replaces it), .gitignore/.gitattributes/.github, `nir/`,
   `tests/`, `docs/`, `examples/`, `fixtures/`, `evidence/`, `lab/`, `tools/`, `scripts/`.
2. Nothing that isn't ours, or isn't needed, stays in the tree. Everything removed is listed with a
   reason in `docs/CLEANUP.md`.
3. Dependency and tool license table in `docs/THIRD_PARTY.md`. No license is chosen for NIR.
4. ResourceWarning: proven gone (or fixed) under `python -X dev -W error::ResourceWarning`.
5. Git history audit: what non-ours content is still reachable in history (report only; never
   rewrite history).

## Steps
A. **Old status/handoff files** -> `docs/archive/` with `git mv` (history is kept; safer than
   deleting, Ahmed may still want them): CLOUD_HANDOFF.md, PROJECT_STATUS.md, PROGRESS.md,
   MORNING_REPORT.md, REMAINING_TASKS.md, PROJECT_AUDIT.md, DEVELOPMENT_ROADMAP.md (superseded by
   docs/ROADMAP.md), SYNC_README.md, COMPETITOR_COMPARISON.md (superseded by phase 2). Add
   `docs/archive/README.md`: "historical notes, not maintained".
B. **Beginner guides** -> `docs/BEGINNER_GUIDE_EN.md`, `docs/BEGINNER_GUIDE_AR.md` (git mv; fix links).
C. **REA evidence** -> `docs/evidence/`: `git mv evidence/rea-7.0.0 docs/evidence/rea-7.0.0`,
   `git mv evidence/rea-7.1.0 docs/evidence/rea-7.1.0`, and REA_ANALYSIS_REPORT.md, REA_RESEARCH.md,
   RESEARCH.md -> `docs/evidence/`. Update EVERY reference (tests/helpers.py, tests/*.py docstrings,
   tools/compare_upstream.py, tools/rea_evidence.sh OUT path, docs, README). Lab evidence
   (`evidence/lab*`, `evidence/compare`, `evidence/zeek`) stays where it is: tests load it.
D. **Overnight logs / stale outputs**: delete `lab/out-compare/` and `lab/out-har/` (old copies of
   lab runs; the kept, verified copies are `evidence/compare` and `evidence/lab-har`; check with
   grep that nothing references `lab/out-`, and make lab scripts write to `lab/out/`, which is
   gitignored, if they write to those paths). Delete `tools/sync_to_project_files.sh` (copies the
   repo to a Claude cloud folder; internal, unused). Look for any other `*.log` that is not lab
   evidence referenced by a test or doc, and any leftover `examples/` output that no doc links;
   remove only if clearly unused, list each.
E. **Laptop sync scripts** (SYNC_NOW.bat, CHECK_STATUS.bat, scripts/windows/*sync*): KEEP in place
   (Ahmed's laptop auto-sync and its Scheduled Task call these paths; moving them could break it).
   Add a one-line note in docs/CLEANUP.md that they are maintainer-only and are a candidate to drop
   before going public.
F. **Copied code from other tools**: scan every tracked file outside `evidence/` and `fixtures/` for
   code not written in this project (license headers, vendored libraries, pasted snippets). Also
   scan REA transcripts (now `docs/evidence/rea-*`) for decompiled/disassembled upstream code or
   large copied source excerpts. Report findings in docs/CLEANUP.md. If you find copied code in a
   source file, rewrite it in our own words or remove it. Third-party **data** (splunk/attack_data
   Sysmon logs, Apache-2.0, with SOURCES.md) is test data, not code: keep and list it in
   THIRD_PARTY.md.
G. **pyproject.toml**: remove `license = {text = "MIT"}` (Ahmed has not chosen a license; it is
   phase 8). Keep everything else. Add a note in docs/DECISIONS.md (append a row D3).
H. **ResourceWarning**: run `python3 -X dev -W error::ResourceWarning -m unittest discover -s tests`
   and with `PYTHONTRACEMALLOC=5`. If any warning appears, fix it at its source (close files /
   sqlite connections / sockets / HTTP responses with context managers). Record the result.
I. **docs/THIRD_PARTY.md**: one table: name | role (runtime / called at runtime / test-lab only /
   test data / dev tooling) | version used | license | where referenced. Must include at least:
   Python stdlib (PSF), SQLite (public domain), TShark/Wireshark (GPL-2.0-or-later), Windows
   wevtutil (Microsoft, part of Windows), web browser (user's own), curl (curl license), tcpdump
   (BSD-3), iproute2/tc (GPL-2.0), mitmproxy (MIT), k6 (AGPL-3.0), blackbox_exporter (Apache-2.0),
   Zeek (BSD-3-Clause), Playwright (Apache-2.0), Chromium/Chrome headless, Go + OpenTelemetry Go
   SDK/contrib (Apache-2.0, check tools/otel-lab/go.mod for every module), aioquic (BSD-3, see
   lab/quic-requirements.txt and every pinned package there), rea-agents (check its license in
   the npm registry: `npm view rea-agents license` or the lockfile), every direct dependency in
   tools/browser/package.json and tools/rea/package.json, splunk/attack_data (Apache-2.0).
   Verify licenses from official sources (registry metadata / project repo), not memory; mark any
   you could not verify as "unverified". Note: being GPL, TShark is called as a separate program
   and never linked or bundled.
J. **Git history audit** (report only, in docs/CLEANUP.md section "Still in git history"): list
   files that were ever committed and later removed or moved (`git log --all --diff-filter=D
   --name-only`), anything ever committed under node_modules/ or vendor dirs, large blobs
   (`git rev-list --objects --all` + `git cat-file --batch-check`, top 20 by size), and whether
   any of it is not ours. Do NOT rewrite history; say what a rewrite would need (Ahmed's call).
K. Update README.md and docs links for every move. Keep README changes minimal (phase 7 rewrites it).
L. Run the whole test suite (`python3 -m unittest discover -s tests`), and `sh demo.sh` if it does
   not need the network. All must pass. Record the numbers in docs/CLEANUP.md.

## Done when
Tests green; `git grep` finds no stale paths to moved files; docs/CLEANUP.md (removed list + why,
copied-code scan, history audit, ResourceWarning result) and docs/THIRD_PARTY.md exist.
