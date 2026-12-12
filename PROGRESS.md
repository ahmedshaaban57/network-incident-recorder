# PROGRESS

Status: IN PROGRESS
Heartbeat: 2026-12-12T01:35:40Z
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
3. IN PROGRESS: schema v1.1 (phases tls/transfer, edge skipped, observer, correlation); then importers: curl --write-out JSON, pcap (via tshark), HAR.
4. Local web viewer.
5. MORNING_REPORT.md.
