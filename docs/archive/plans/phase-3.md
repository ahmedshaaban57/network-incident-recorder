# Phase 3 plan: hard test suite with independent oracles

Branch `claude/project-thread-5vxbdr-p3-hard` (stacked on M5, PR #11). Built in two parallel parts
(3A lab, 3B data) on their own branches, then merged here; report written last.

## Ground rules
- Everything lives in `tests/hard/` (plus lab helpers in `lab/` when they are lab programs). No new
  runtime dependency. Test-only tools available in the cloud machine: tshark/editcap/mergecap/
  randpkt 4.2.2, tcpdump, iproute2, curl 8.5, Suricata 7.0.3 (`suricata`), Zeek 9.0.2 (chroot at
  `/home/user/upstream/zeek-9.0.2/rootfs`, see `lab/run_zeek.sh`), Chromium headless + Playwright
  (preinstalled: `require('playwright')` works from node; browsers in /opt/pw-browsers), node 22.
- **Nothing skipped silently.** Every case ends as PASS, FAIL (with a root-cause note filled in by
  the reviewer) or NOT RUN with an explicit reason that is printed and written to the results JSON
  and to the report. A missing tool is NOT RUN, never a silent skip.
- The heavy suite runs with `sudo python3 -m tests.hard.run [--part lab|data|all] [--quick]`, writes
  `tests/hard/results/<part>.json` (gitignored except a committed `results/summary.json` from the
  run the report quotes). The light parts (honesty, fuzz with a small fixed iteration count) also
  run in the default `python3 -m unittest discover -s tests` through `tests/test_hard_light.py`.
- Downloaded public captures go to `~/.cache/nir-hard/` (or `$NIR_HARD_CACHE`), pinned by URL +
  SHA-256 in `tests/hard/captures.json`; they are **never committed** (not our files). Generated
  big files go to a temp dir and are deleted after.
- Fixed random seeds everywhere; each run records tool versions.

## 3A. Known-answer lab and oracle comparison (part `lab`)
**Delay engine.** The cloud kernel has no `sch_netem` (`tc qdisc add ... netem` -> "Specified qdisc
kind is unknown"), but `/dev/net/tun` and network namespaces work. So:
- `lab/tun_netem.py`: a userspace netem. One process opens a TUN device inside the client netns and
  another inside the server netns (use `setns` via `os.setns` on /var/run/netns/<name> or create the
  namespaces with `ip netns add`), assigns 10.77.0.1/30 (client) and 10.77.0.2/30 (server), and
  relays raw IP packets between them. Rules (JSON/CLI): per direction delay ms, jitter 0, random
  loss % with seed, drop the Nth packet matching a filter (e.g. "first SYN", "first server data
  segment"), delay only matching packets (UDP sport 53 = DNS answers; server->client TCP payload
  starting with 0x16 = TLS handshake records; all packets = RTT). It logs every action (time,
  rule, packet summary) to a JSONL file = the ground truth log. Order of packets within one
  direction is preserved.
- On a machine with real netem (WSL on Ahmed's laptop) `tests/hard/run.py --engine netem` uses
  `tc qdisc ... netem` on veth instead; same scenarios. Default `auto` = netem if available, else tun.
  The laptop/WSL run is on the morning list (not done tonight).
- Servers in the server netns: reuse `lab/dns_server.py` (authoritative for `*.lab.test`),
  `lab/http_server.py` (`/delay/<ms>`, `/bytes/<n>` if missing add it), `lab/https_server.py`
  (TLS 1.3 and 1.2). Client netns gets a private `resolv.conf` via a mount namespace (as in
  `lab/browser_inner.sh`). curl runs with `--noproxy '*'`.
- Capture: tcpdump on the client TUN (and, for comparison, on the server TUN).

**Scenarios** (each with N repetitions: curl N=5, Chrome N=3; `--quick` = 1 each):
| id | injected | expected blamed phase | ground truth |
|---|---|---|---|
| base | nothing | none ("No phase exceeded its threshold") | all phases small |
| dns300 | DNS answers +300 ms | dns | dns = 300 ms + base |
| rtt250 | every packet +125 ms each way, DNS server on client side of relay not delayed | tcp | tcp = 250 ms; tls (1.3) about 250 ms |
| tls400 | server TLS handshake records +400 ms (HTTPS) | tls | tls = 400 ms + base |
| ttfb800 | server `/delay/800` | app | app = 800 ms + base |
| synloss | drop the first SYN | tcp | tcp about 1000 ms (Linux initial RTO); detail names the retransmitted SYN (M2) |
| dataloss | drop the first server data segment of a 1 MB response | app or transfer (whichever segment), checked against TShark | phase includes about one RTO (>= 200 ms) and detail counts a retransmission |
| loss5 | 5% random loss both ways, 2 MB download, seed fixed | no crash; numbers equal TShark's; retransmissions noted | per-phase within tolerance of TShark |
| combo | dns +150, ttfb 600 | app (largest) and both slow phases listed | each phase within tolerance |
| https-nokeys | tls400 without key log | tls; app/transfer unknown with SSLKEYLOGFILE hint (M5) | tls = 400 ms + base |

**Pass rule**: NIR's finding blames the expected phase AND each injected phase's duration is within
**max(15 ms, 10%)** of the ground truth (relay overhead stated in the report, measured in `base`).
**Oracle comparison** on the same traffic (same pcap / same run), per phase, recorded in a table:
TShark's own fields (`dns.time`; SYN->SYN/ACK frame delta and `tcp.analysis.initial_rtt`; TLS
ClientHello->ServerHello and ->client Finished from frames; `http.time`), curl `-w`
(namelookup, connect-namelookup, appconnect-connect, starttransfer-pretransfer, total-starttransfer),
Chrome HAR timings (dns, connect, ssl, wait, receive), Zeek `dns.log` rtt and `conn.log` history
(retransmission letters), Suricata eve `anomaly`/`stats` retransmission counters (as a yes/no
oracle for loss scenarios). Agreement rule: NIR vs TShark within 1 ms (same packets); NIR vs
curl/HAR within max(15 ms, 10%) (different clock: client process vs wire), differences explained.

## 3B. Public captures, honesty, fuzzing (part `data`)
**Public real captures** (download pinned, cache, never commit). Prefer official sources:
`https://raw.githubusercontent.com/wireshark/wireshark/master/test/captures/<file>` (Wireshark's
own test captures; pick files with DNS, HTTP, TLS 1.2/1.3 with keylog if present, QUIC, IPv6,
pcapng), splunk/attack_data single files via `media.githubusercontent.com` (never clone), and any
other well-known public repository reachable from here (record URL, size, license/terms in
captures.json). Keep the total download under 150 MB. Cases:
- each capture converts without crash, every number has a frame reference, and NIR's per-phase
  numbers equal TShark's own fields for the same frames (DNS `dns.time` for non-retransmitted
  queries, `http.time` for app);
- QUIC capture: tls = handshake, app/transfer unknown (Q1-Q4);
- IPv6 capture: DNS AAAA and TCP over IPv6 measured;
- out-of-order: make one with `editcap` reordering / `reordercap` inverse (or a Python pcap rewriter)
  and check the same numbers as the ordered file;
- truncated: cut at 10 points (M1): no crash, warning, unaffected phases unchanged;
- very large: build a >= 300 MB pcap at run time with `mergecap`/`editcap -t` time-shifted copies of a
  lab capture; record wall time and peak memory (`resource.getrusage`), pass if it finishes within a
  stated limit (e.g. 10 min, 4 GB) or fails with a clear message; if NIR's design (TShark JSON into
  memory) cannot cope, that is a FAIL with root cause, not a skip.
**Honesty tests** (no guessing):
- For each lab fixture with a full timeline (`evidence/lab`, `evidence/lab-tls`, `evidence/compare`,
  `fixtures/incident-2026-12-10`), remove events one at a time (every start/end edge of every
  phase) and assert: that phase becomes `unknown` (or `ambiguous`), never a number; no other
  phase's number changes; the finding never blames a phase it cannot measure; the hint is present.
- Same at packet level: delete frames with `editcap -r` (the SYN-ACK, the DNS answer, the first
  response byte, the TLS ServerHello) and assert the matching phase is unknown, not 0 and not an
  estimate.
**Fuzzing every importer** (stdlib only, our own mutator, fixed seed): pcap, curl JSON, HAR, k6,
blackbox, Zeek logs, OTel JSON, Sysmon XML/JSON, NIR JSONL events and claims, plus `nir add`
auto-detection. Mutations: empty file, random bytes, bit flips, truncation at random points,
invalid UTF-8, BOMs, very long lines, deep nesting (10^5), wrong JSON types, huge numbers, NaN,
negative/odd timestamps, missing keys, duplicated keys. Run through the CLI (`python3 -m nir convert
<kind> ...`, `nir add`) with a timeout. PASS = exit 0, or a non-zero exit whose stderr is a clear
one-line message and contains no Python traceback; FAIL = traceback, hang (> 60 s), or crash.
Default iterations: 200 per importer in the heavy run, 20 in the light unittest.

## Report
`docs/HARD_TESTS_REPORT.md`: date, machine, tool versions, engine used, tolerance; a results table
per part (cases run / pass / fail / not run); per-scenario table (expected vs NIR vs oracles); every
FAIL with its root cause (file:line where known) and whether it is a NIR bug (-> phase 4), an oracle
or lab limitation, or a test bug; every NOT RUN with its reason; honest limitations.
