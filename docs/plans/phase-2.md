# Phase 2 plan: competitor study, then must-have improvements

Branch `claude/project-thread-5vxbdr-p2-study` (stacked on phase 1, PR #5). The study is its own PR;
each must-have improvement is a further PR stacked on it.

## 2a. Study (docs only)

Tools (9): open source: **Zeek**, **Suricata**, **Arkime**, **Zui (Brim)**, **NetworkMiner (free
edition)**, **ntopng (community)**, **TShark/Wireshark**; closed with a legal free/trial version:
**Fiddler Everywhere** (Progress, trial/free tier), **HttpWatch Basic** (Neumetrix, free edition),
**Charles Proxy** (XK72, 30-day trial). Swap a closed tool only if its free version no longer exists.

For each open-source tool, read its official docs and the relevant source in its official GitHub
repo (raw.githubusercontent.com / codeload are reachable; read, never copy into our repo):
- how it gets per-connection timing: DNS query->response, TCP SYN->SYN/ACK->ACK (RTT), TLS
  ClientHello->ServerHello/Finished, HTTP request->first response byte, transfer;
- how it treats missing packets, out-of-order, retransmissions, truncated files, QUIC, IPv6;
- how it joins DNS to the connection that used it;
- what the user sees (one answer vs raw logs), how it explains numbers;
- bugs or gaps (open issues in its tracker on these topics, limits stated in its docs).
Cite every claim with a URL (doc page, source file + line or commit, issue number).

For each closed tool: first find and read its license/EULA (official URL) and quote the clause on
reverse engineering. If it forbids reverse engineering (expected for all three), study only its
documented behavior and published output formats (e.g. HttpWatch/Fiddler timing phase
definitions, their HAR/export output), never its insides; list these tools explicitly in the study
("documented behavior only"). Only for a closed tool whose terms allow analysis, add an entry to
`docs/rea-requests.md`: exact file/app (official download URL, version), what to analyze, the exact
questions. Write docs/rea-requests.md anyway (explain if it has no entries and why).

Deliverable `docs/COMPETITOR_STUDY.md`:
1. Summary table: tool | license | what it does | strengths | weaknesses | bugs/gaps found (with
   links) | where NIR is better | where NIR is worse.
2. Per-problem comparison (DNS timing, TCP RTT, TLS, TTFB, transfer, loss/retransmits, QUIC,
   joining DNS to connections, explaining "unknown", plain-English answer for a non-expert).
3. Improvements for NIR, each marked **must-have** or **nice-to-have**, with the idea's source
   (ideas only, never code), effort (S/M/L) and how a test would prove it.
   Must-have = needed for "anyone can use it and trust the answer" in phases 3-7, small enough to
   build tonight, no new runtime dependency.
4. Future work (big items, not for this release).
5. Which tools can run locally in the cloud test lab as independent oracles for phase 3, with
   install size and source (apt/official image/release).

## 2b. Must-have improvements
Picked by the reviewer from the study's must-have list. Each gets its own short plan section
appended here, its own PR, tests, and no new runtime dependency.
