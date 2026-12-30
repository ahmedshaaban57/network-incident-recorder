# REA research summary

Only real REA calls are listed. Raw transcripts are in `docs/evidence/rea-7.1.0/` (calls 00-18) and
`docs/evidence/rea-7.0.0/` (first exploration; now only in the Git history, see `docs/UPSTREAM_FINDINGS.md`). Full write-ups: `docs/UPSTREAM_FINDINGS.md`.
Non-REA research (versions, licenses, competitors): `docs/evidence/RESEARCH.md`.

## Availability

| Where | REA available? | How |
|---|---|---|
| claude.ai cloud sessions | No connector | Project-local `rea-agents` 7.1.0 in `tools/rea` (pinned in `package-lock.json`); `(cd tools/rea && npm ci)`; client `tools/rea_mcp.py`; repeat all calls with `sh tools/rea_evidence.sh` |
| Local Claude Code in this folder | Yes, via `.mcp.json` | same server |

REA analyses upstream tools and captures. It does not write nir's code.

## Calls and findings

| Finding | Upstream | REA calls | What REA showed | Pinned by |
|---|---|---|---|---|
| T1 | TShark 4.2.2 | 04, 05 | same-id DNS retransmission: `dns.time` measured from the first query (1.0019 s) | tests/test_pcap.py |
| C1 | curl 8.5.0 | 06, 07 | reused connection: no SYN/DNS on wire, curl reports `time_connect=0` | test_pcap, test_curl |
| C2 | curl 8.5.0 | 06 | repeated `-H` applies to every URL | test_pcap |
| T2/C3 | TShark + curl | 07 | `http.time` 143.97 ms includes a ~43 ms body stall; TTFB 100.7 ms | test_pcap |
| M1 | mitmproxy 12.3.1 | 08 | HAR has no DNS; `connect` includes DNS; `wait` overlaps `connect` | test_har |
| K1 | k6 v2.4.0 | 09, 10, 11 | DNS time lands in `blocked`; `looking_up` stays 0 | test_compare (K6Shortcoming) |
| T3 | TShark 4.2.2 | 10 | Go resolver retries with a new transaction id; `dns.time` reports 0.4 ms for a 1 s lookup | test_compare (GoDnsRetry) |
| Z1-Z5 | Zeek 9.0.2 | 13-18 | duplicate DNS rows, Go retry timed alone, NOERROR/empty answer has no rtt, no handshake-end/response time in default logs, conn duration includes keep-alive | tests/test_zeek.py |

Searches with no REA guidance: call 01 `"pcap DNS retransmission"`, call 17 `"zeek"` (both
`no_matches`). Call 02 `"packet capture"` returned one match (SKILL.md "Route the target first").

## Status in this session (2026-12-12 14:30Z)

REA was not re-run in the backup session. The evidence above is from the overnight and Zeek
sessions of 2026-12-12 and is unchanged. Next REA work: browser HAR (docs/archive/REMAINING_TASKS.md item 4).
