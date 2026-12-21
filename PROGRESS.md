# PROGRESS

Status: DONE through milestone 9 (browser HAR, 2026-12-12 ~20:00Z); GitHub push pending (owned by the backup thread)
Heartbeat: 2026-12-12T20:00:00Z
Start here: CLOUD_HANDOFF.md, then PROJECT_STATUS.md and REMAINING_TASKS.md.
Resume rule: the overnight one-time resume tasks (04:00Z) are past. Nothing is scheduled.
Canonical copy: /mnt/project-files/network-incident-recorder/ (includes .git). Remote (once pushed): private GitHub ahmedshaaban57/network-incident-recorder, branches master + cloud-dev. Working copy during the night: /home/user/nir (synced after each milestone).

## Done
1. Milestone 1 (first acceptance scenario): importer, SQLite store, timeline query, report, fixture, 20 unit tests. `./demo.sh` passes.
2. REA setup and verification (2026-12-12 ~01:40Z):
   - No REA connector is available in this cloud session (no rea tools; ListConnectors empty).
   - Installed rea-agents **7.1.0** (npm latest) project-locally in tools/rea, pinned exactly in tools/rea/package.json + package-lock.json (integrity sha512-hUVnKHWF5V2E6S8q...). No global install, no system settings changed. Setup: `(cd tools/rea && npm ci)`.
   - Client: tools/rea_mcp.py (MCP stdio JSON-RPC). Repeat all calls: tools/rea_evidence.sh.
   - Real calls (transcripts in evidence/rea-7.1.0/): tools/list -> server "rea" version "7.1.0", 285 tools; search_guidance {"query":"packet capture"} -> status "matches", 1 match (SKILL.md, "Route the target first"); search_guidance {"query":"pcap DNS retransmission"} -> "no_matches"; inspect_pcap_client -> TShark 4.2.2 identity "verified".
   - Earlier exploration used 7.0.0 outside the project (evidence/rea-7.0.0/); re-run on 7.1.0 gave identical packet results.
   - REA findings T1, C1, C2, T2/C3 on curl 8.5.0 and TShark 4.2.2: see docs/UPSTREAM_FINDINGS.md.
3. Resume: send_later refused (trusted-device protection). Created a one-time scheduled task for 06:00 Cairo that starts a fresh session and resumes only if Status is not DONE and Heartbeat is >45 min old. It is saved switched OFF until Ahmed taps Allow on the card in the thread.

## Next steps
1. (done) Capture lab: lab/run_capture.sh, evidence/lab/capture.pcap.
2. (done) REA questions on curl 8.5.0 and TShark 4.2.2.
3. (done 01:55Z) Schema v1.1 (tls/transfer phases, skipped edge, observer, correlation), multi-source measurement, pcap converter (nir/adapters/pcap.py), curl converter (nir/adapters/curl.py), `nir convert`. Tests: 36 ran, 36 OK (`python3 -m unittest discover -s tests`), incl. 4 REA-agreement tests in tests/test_pcap.py.
3b. (done 02:00Z) Clock-offset estimate between sources; web viewer `nir serve` (nir/web.py); demo.sh runs all datasets.
3c. (done 02:10Z) Third upstream: mitmproxy 12.3.1 HAR (lab/run_har_capture.sh) -> REA inspect_web_network_capture (call 08) -> finding M1 -> HAR importer (nir/adapters/har.py) with composite dns+tcp. Tests: 46 ran, 46 OK.
3d. (done) `nir summary` (per-phase stats across requests).
3e. (done) Research: RESEARCH.md (candidates with verified versions and licenses, source-available flags, why people switch, best tool per task).
3f. (done) Same scenario against pinned upstreams (k6 v2.4.0, blackbox_exporter 0.30.0, curl 8.5.0, TShark 4.2.2) under REA capture_process_scenario (calls 09-12). Findings K1 (k6 hides DNS in blocked) and T3 (Go DNS retry defeats dns.time). Fixes: k6 and blackbox converters, `dns+wait` composite, DNS retry chaining. Regression tests: tests/test_compare.py. Table: examples/upstream-comparison.md (tools/compare_upstream.py).
3g. (done) demo.sh section 3 runs the comparison; README updated; MORNING_REPORT.md written.
3h. (done) Final run: `sh demo.sh` rc=0; tests 54 ran, 54 OK.
4. (done) Local web viewer.
5. (done) MORNING_REPORT.md.

6. (done 2026-12-12 morning, after Ahmed said "continue") Zeek 9.0.2 importer:
   - Zeek: official image zeek/zeek:9.0.2-amd64, manifest sha256:72ce114e..., fetched without a Docker daemon and digest-verified by tools/fetch_zeek.sh, unpacked outside the project (/home/user/upstream/zeek-9.0.2), run with chroot by lab/run_zeek.sh. Repeat all Zeek runs: `sh lab/run_zeek_all.sh`.
   - Zeek read the two existing lab captures (no new traffic). Logs: evidence/zeek/{compare,lab} (default, TSV) and evidence/zeek/compare-rid-json (site policy lab/zeek/nir-request-id.zeek, JSON).
   - REA calls 13-18 (evidence/rea-7.1.0/): 13 capture_process_scenario of lab/run_zeek_all.sh (exit 0, SHA-256 of every log), 14/15/18 inspect_packet_capture on compare.pcap (DNS rcode/answers, SYN/HTTP/FIN, server payload), 16 inspect_elf_dependencies on the zeek binary, 17 search_guidance "zeek" -> no_matches.
   - Findings Z1-Z5 in docs/UPSTREAM_FINDINGS.md: Z1 same-id retransmission = extra "failed" dns.log row; Z2 Go new-id retry timed alone; Z3 empty NOERROR answer has rtt unset + rejected=T; Z4 default logs have SYN + request time but no handshake end or response time; Z5 conn.log duration includes keep-alive (2756 ms vs 2.37 ms).
   - nir/adapters/zeek.py, `nir convert zeek DIR`, tests/test_zeek.py (23 tests), tools/compare_zeek.py -> examples/zeek-comparison.md, demo.sh section 3b.
   - Final: `sh demo.sh` rc=0; tests 77 ran, 77 OK.

7. (2026-12-12 14:30-14:50Z) Backup and handoff session:
   - Checkpoint: c164f92 (working tree was clean). Tests re-run: 77 ran, 77 OK (TShark 4.2.2 installed in the cloud).
   - Added CLOUD_HANDOFF.md, PROJECT_STATUS.md, REMAINING_TASKS.md, REA_RESEARCH.md; committed the audit thread's PROJECT_AUDIT.md, DEVELOPMENT_ROADMAP.md, COMPETITOR_COMPARISON.md, REA_ANALYSIS_REPORT.md, BEGINNER_GUIDE_EN/AR.md.
   - Windows sync kit (SYNC_NOW.bat, CHECK_STATUS.bat, START_PROJECT.bat, scripts/windows/*.ps1, SYNC_README.md). Simulated on Linux PowerShell 7.7.1 (8 cases pass); NOT tested on Windows.
   - .gitignore extended (secrets, keys, certs, .env, node_modules, .venv, *.pcapng, captures/, .nir-sync/); .gitattributes (CRLF for .bat/.ps1).
   - GitHub push: pending (see PROJECT_STATUS.md).

8. (2026-12-12 ~19:40Z) Fixed the audit's Unicode bug: nir/cli.py writes files and stdout/stderr as UTF-8 (surrogateescape for undecodable argv); curl/blackbox sidecar JSON read as UTF-8 (blackbox no longer leaks a file handle). Regression tests tests/test_unicode.py reproduce the crash under LC_ALL=C, PYTHONUTF8=0 (failed before, pass after). `sh demo.sh` rc=0; 79 ran, 79 OK. Not run on Windows.

9. (2026-12-12 ~19:40-20:00Z) Browser HAR milestone:
   - Lab: lab/run_browser_capture.sh (+ browser_inner.sh, chrome_har.mjs): Chrome 158.0.8127.88 driven by Playwright 1.66.0 recordHar (pinned project-locally in tools/browser/package.json; `(cd tools/browser && npm ci)`), with tcpdump, in the isolated namespace. Evidence: evidence/lab-browser/{chrome.har,browser.pcap,chrome-steps.json}.
   - REA calls 19-23: 19 capture_process_scenario of the lab run (exit 0), 20 inspect_web_network_capture on chrome.har, 21-23 inspect_packet_capture on browser.pcap. Repeat: tools/rea_evidence.sh (RERUN_BROWSER=1 re-records).
   - Findings B1-B4 in docs/UPSTREAM_FINDINGS.md: B1 ssl>0 on http:// and `time` double counts (1599 ms vs ~805 ms); B2 dns/connect=-1 although a new lookup + connection happened just before startedDateTime; B3 X-Request-ID repeated on /favicon.ico, which the HAR omits; B4 Chrome DNS retry with a new id (covered by T3 chaining).
   - Fixes: nir/adapters/har.py (browser-made rules), nir/adapters/pcap.py (repeated id => `<id>~n`). tests/test_browser.py (9 tests; 4 failed and 1 errored before the fix). demo.sh section 3c.
   - Final: `sh demo.sh` rc=0; tests 88 ran, 88 OK. Not run on Windows; Firefox and DevTools "Save as HAR" not tested.

10. (2026-12-13) First run on Ahmed's Windows laptop:
   - Before: 88 ran, 4 errors (WinError 32: the SQLite file was still open when the temp folder was removed), 18 skipped.
   - Fix: nir/cli.py and nir/web.py now close the database after every command and page request; tests/test_browser.py closes its own. tests/test_compare.py closes its fixture files.
   - After: 88 ran, 88 OK with TShark 4.6.10 on PATH (it is in C:\Program Files\Wireshark, not on PATH by default); without it 88 ran, OK, 18 skipped. `nir import` and the web viewer were tried on Windows and work.
   - Not tried on Windows: demo.sh, START_PROJECT.bat, SYNC_NOW.bat, the Scheduled Task.

11. (2026-12-13) GitHub and laptop sync:
   - Pushed `master` and `cloud-dev` to the private GitHub repo; a fresh clone had the same tree as the laptop.
   - nir-sync.ps1 failed under Windows PowerShell 5.1: `$PSScriptRoot` is empty in a `param()` default with `-File`. Moved into the body.
   - After the fix, with local changes it stops with SKIPPED and changes nothing.
   - Also run: already current gives UP TO DATE; a clone one commit behind gives UPDATED (fast-forward).
   - The Scheduled Task is not installed, and START_PROJECT.bat has not been run on Windows.

12. (2026-12-14, thread "Finish incident recorder for laptop use") v0.3:
   - Ahmed confirmed: "branch" = network site. Ahmed approved GitHub Actions CI.
   - TLS handshake timing from pcaps (ClientHello -> handshake-completing Finished, TLS 1.3 and 1.2),
     `--tls-keylog` (SSLKEYLOGFILE) to read HTTPS; without keys app/transfer stay unknown.
     Lab lab/run_tls_capture.sh; REA calls 24-27; findings L1 (TLS 1.3 session tickets look like
     the first response byte), L2 (curl's TLS time includes client setup before ClientHello).
     tests/test_tls.py (10; the L1 test fails before the fix).
   - OpenTelemetry importer (`nir convert otel`, OTLP/JSON): request_id = W3C trace id; phases from
     Go otelhttptrace spans; SERVER spans as a separate observer. pcap now takes the trace id from
     `traceparent`, so traces and the wire join exactly. Lab tools/otel-lab (Go 1.26.0, otel
     v1.48.0, contrib v0.73.0; receiver is ours using the Collector's pdata encoder, labelled);
     REA calls 28-32; findings O1-O3. tests/test_otel.py (7).
   - One-step `nir add FILE|FOLDER|ZIP` and the viewer's "Add evidence" upload form (auto-detect,
     per-run token, same-origin check, size limit; evidence kept in `<db>.evidence/`, gitignored).
     tests/test_ingest.py (15). importer: no crash for evidence on another Windows drive.
   - Windows: INSTALL.bat (scripts/windows/install.ps1: Python check, .venv, pip install -e,
     NIR_TSHARK), NIR.bat, START_PROJECT.bat serves incidents.db.
   - CI (.github/workflows/tests.yml): Ubuntu Python 3.10/3.13 with tshark, Windows (Python from
     `py -3`, Wireshark 4.6.10 via choco) running INSTALL.bat -RunTests and NIR.bat. CI found and we
     fixed: the installer's Python probe failed under Windows PowerShell 5.1 (quotes dropped), and
     Windows checkouts turned evidence logs into CRLF (SHA mismatch) -> evidence/** and fixtures/** -text.
     Final: all three CI jobs green; Windows 120 ran, 120 OK, 0 skipped.
   - Local: `sh demo.sh` rc=0 (new sections 3d TLS, 3e OpenTelemetry); 120 ran, 120 OK.
   - Not done: Ahmed's own laptop run of INSTALL.bat (CI ran it on a clean Windows Server), the
     Scheduled Task, HTTP/2, Firefox/DevTools HAR, the Collector binary itself.

- 2026-12-16 QUIC/HTTP3 in the pcap importer (branch claude/project-thread-jyl426, PR not merged):
   - Why: Ahmed's 20 s Chrome capture was ~79% QUIC by bytes and nir showed none of it.
   - Lab: lab/run_quic_capture.sh (aioquic 1.9.3, lab only; udp_delay_proxy.py adds 25 ms each
     way) under REA call 33 -> evidence/lab-quic/; REA calls 34-36. Findings Q1-Q4.
   - nir: QUIC connection -> tcp skipped, tls = first client Initial -> client Finished
     (decrypted with a key log, otherwise the last client Handshake packet before the first
     1-RTT packet), app/transfer unknown, DNS joined by SNI. No schema change. Captures without
     QUIC convert byte-identical to before (checked on all five lab pcaps).
   - Ahmed's capture: 16 QUIC connections now listed, handshakes 53-137 ms; Finished window
     0-5.3 ms (not verified with Chrome keys).
   - Tests: 137 ran, 137 OK (TShark 4.2.2).

## Possible next work (not started)
- Firefox / Chrome DevTools HAR export (only Playwright's writer is verified).
- Zeek on a live interface during a fresh lab run (`--record`), and Zeek ssl.log TLS timing.
- HTTP/2 inside TLS (needs keys); Windows pktmon captures (Windows-only, needs the laptop).
