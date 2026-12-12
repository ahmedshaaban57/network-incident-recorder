# PROGRESS

Status: DONE (resume tasks must change nothing; see MORNING_REPORT.md)
Heartbeat: 2026-12-12T02:04:39Z
Resume rule: two one-time resume tasks fire at 04:00Z (06:00 Cairo). If your resume prompt mentions "rea-agents@7.0.0", you are the superseded task: stop and change nothing. Only the "v2" task (prompt mentions tools/rea 7.1.0) may resume.
Canonical copy: /mnt/project-files/network-incident-recorder/ (includes .git). Working copy during the night: /home/user/nir (synced after each milestone).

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

## Possible next work (not started)
- Zeek conn/dns/http log importer, verified with REA on the same lab scenario.
- OpenTelemetry span importer.
- REA check of a browser-generated HAR.
