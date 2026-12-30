# Hard tests report

This is the honest record of NIR's hard test suite (`tests/hard/`, plan in `docs/archive/plans/phase-3.md`).
Numbers are copied from real runs; nothing was tuned after seeing results. Details per case:
`tests/hard/REPORT_LAB.md` (lab) and `tests/hard/REPORT_DATA.md` (data), raw totals in
`tests/hard/results/summary.json`. How to run: `tests/hard/README.md`.

## Results now (30 December 2026, version 0.4.1)

The whole suite was run again after the change that reads a capture with several TSharks side by side. Every group gave the
same totals as on 29 December (version 0.4.0rc2), and every lab capture gives exactly the same events both ways (`tests/test_split.py`).

| part | group | cases | pass | fail | not run |
|---|---|---:|---:|---:|---:|
| lab | known-answer scenarios (curl x5, Chrome x3, 11 scenarios) | 88 | 68 | 8 | 12 |
| data | CLI edge cases (bad paths, bad options) | 29 | 29 | 0 | 0 |
| data | honesty: remove every edge of every fixture | 425 | 425 | 0 | 0 |
| data | honesty: delete packets (SYN-ACK, DNS answer, first byte, ServerHello) | 113 | 109 | 0 | 4 |
| data | public captures vs TShark's own fields | 120 | 100 | 0 | 20 |
| data | out-of-order copies | 8 | 8 | 0 | 0 |
| data | truncated copies (cut at 10 points, 2 files) | 20 | 20 | 0 | 0 |
| data | synthetic IPv6 | 3 | 3 | 0 | 0 |
| data | fuzzing, 200 mutations x 11 importers | 2200 | 2200 | 0 | 0 |
| data | very large capture (427 MB, 4.1 million packets) | 3 | 3 | 0 | 0 |
| **all** | | **3009** | **2965** | **8** | **36** |

- **The 8 failures** are L3 (3) and L4 (5) in the table further down: Chrome's own behaviour, and a wrong expectation of the lab.
  None is a wrong number.
- **T1 is fixed.** A request whose packets were cut off no longer disappears: it stays listed, says where the recording
  stopped, and its DNS and TCP numbers stay.
- **Not run:** 12 lab runs that would repeat others or cannot be done with Chrome, and 24 checks on captures that hold nothing to
  check. Each has its reason in the two reports.
- **The 427 MB capture** (limit 4 GiB of memory): conversion 262 s and 3.73 GiB (all TSharks included), import 94 s and
  0.02 GiB, summary 79 s and 2.66 GiB. One day earlier, with one TShark at a time: 389 s, 129 s and 74 s. During the work it failed twice, with 4.21 GiB (conversion) and 4.44 GiB (summary), because the new features kept more
  about every connection. The limit was not moved; the program was changed.

### Mutation tests: do the tests notice a bug?

`tests/hard/mutate.py` puts one small bug at a time into a copy of the code (`<` becomes `<=`, a number changes, a condition is
turned round) and runs the tests. The places are drawn at random with a fixed seed.

| module | bugs put in | noticed |
|---|---:|---:|
| `saved.py` (deleting) | 46 | 36 |
| `trouble.py` (words for failures) | 60 | 48 |
| `adapters/pcap_broken.py` (finding failures) | 60 | 43 |
| `schema.py` | 40 | 34 |
| `failures.py` (grouping) | 40 | 33 |
| `gui.py` (the answer sentence) | 30 | 25 |
| `timeline.py` (measuring) | 25 | 22 |
| `adapters/pcap.py` | 25 | 20 |
| `importer.py` | 25 | 21 |
| `web.py` (pages) | 25 | 13 |
| **all** | **376** | **295 (78 %)** |

For the first five only the tests of that module were run, for the others the whole suite. This is the first count, before the new
tests. Each of the 81 missed bugs was read. Those that could change a number, a meaning or a deletion got a test. The rest was left:
code that does the same after the change, limits that only matter for speed, and drawing details such as a colour or a margin.

A first run of the tool gave 100 % for three modules. That was false: a test about the documents was failing at that moment, so
it "noticed" every bug. The tool now refuses to start when any test fails before a bug is put in.

### Found by using it, not by the suite

Every command in the documents was run by hand on a fresh copy. Two commands failed although all tests passed, so both got a fix and a test:

- `timeline` and the page stopped with an error when two sources disagreed about the slow step.
- `convert blackbox --started-at` accepted only epoch seconds, not the date that its own help promised.

After that, the lines that no test had ever run were listed with `coverage`, and the ones a user can reach got tests
(`tests/test_rare_paths.py`).

# History

> What follows was written on earlier days and is kept as it was. The phase-4 results are from 21 December 2026, the
> phase-3 results from before the fixes.

## Results after the fixes (phase 4, 21 December 2026)

| part | group | cases | pass | fail | not run | before fixes (pass / fail) |
|---|---|---:|---:|---:|---:|---|
| lab | known-answer scenarios (curl x5, Chrome x3, 11 scenarios) | 88 | 68 | 8 | 12 | 57 / 19 |
| data | CLI edge cases (bad paths, bad options) | 29 | 29 | 0 | 0 | 5 / 24 |
| data | honesty: remove every edge of every fixture | 425 | 425 | 0 | 0 | 417 / 8 |
| data | honesty: delete packets (SYN-ACK, DNS answer, first byte, ServerHello) | 113 | 104 | 0 | 9 | 104 / 0 |
| data | public captures vs TShark's own fields | 120 | 98 | 0 | 22 | 98 / 0 |
| data | out-of-order copies | 8 | 4 | 4 | 0 | 1 / 7 |
| data | truncated copies (cut at 10 points, 2 files) | 20 | 16 | 4 | 0 | 16 / 4 |
| data | synthetic IPv6 | 3 | 3 | 0 | 0 | 3 / 0 |
| data | fuzzing, 200 mutations x 11 importers | 2200 | 2200 | 0 | 0 | 1597 / 603 |
| data | very large capture (427 MB, 4.1 million packets) | 3 | 0 | 1 | 2 | 0 / 1 |
| **all** | | **3009** | **2947** | **17** | **45** | 2288 / 676 |

Lab: 88 runs on the final code (229 s of scenarios, about 25 min with captures and oracles). Data:
the full run took 796 s; the big-file group was run again after the last speed fix.

**Every remaining failure has a root cause, and none of them is a wrong number from NIR:**

| id | failing cases | root cause | kind |
|---|---:|---|---|
| L3 | 3 (lab Chrome `synloss`) | Chrome opens a backup connection 250 ms after the first SYN is lost and sends the request on it. NIR measures each connection correctly (the used one connects in under 1 ms, HAR agrees); the 1 s the lab expects is on the unused connection. Invisible to NIR and to Chrome's own HAR. | client behaviour (limit) |
| L4 | 5 (lab curl `dataloss`) | the lab expected a 200 ms retransmission timeout, but Linux did a fast retransmit in about 2 ms (TShark agrees). No phase was slow, so NIR rightly blamed none. | test expectation error (kept as FAIL, see D11) |
| O2 | 4 (out-of-order, `zeek-http_bro.org`) | this capture has runs of up to 9 packets with the **same** timestamp. Once shuffled, their true order cannot be recovered by sorting (reordercap keeps the shuffled order), so TShark sees out-of-order segments and NIR reports the transfer as `ambiguous` instead of a number. The other capture is now fully fixed (O1). | limit (honest: ambiguous, not a wrong number) |
| T1 (fixed on 28 December) | 4 (truncated) | when the cut removes the HTTP request, the request disappears and with it its complete DNS and TCP numbers (NIR reports per request). | design limit (Future work: per-connection entries) |
| B1 | 1 (+2 not run) (big file) | improved, not fully fixed: phase 3 needed 7.9 GiB; after streaming TShark's output and removing three quadratic steps in NIR's own code the 427 MB capture converts in 300 s with a peak of 4.35 GiB, still 9 % over the 4 GiB limit. The rest is the per-packet rows and events kept in memory (a design change, Future work). Import and summary are not run when conversion fails the limit. | NIR limit (partly fixed) |

**Update, 22 December 2026 (B1):** the data groups were run again after a memory change. Every group except the big file gave the
same counts as above. For the 427 MB capture: conversion passes (about 220 s, 3.79 GiB, mostly TShark's own memory), import passes
(0.02 GiB, was 4.2 GiB), and the summary, which runs for the first time, passes with 3.97 GiB (7.4 GiB before the change). That is
just under the 4 GiB limit, so a larger capture will need more. The totals are now 2950 pass, 16 fail, 43 not run. The known-answer lab also ran again in its short form (one try per case): 16 passed, 2 failed and 4 were not run. The 2 failures are the ones already explained.

**Second update, 22 December 2026 (PR 26):** run again after the HTTP/2, HTTP/3 and splitting work. All groups gave the same counts as before, and the lab again in its short form (one try per case) had only the same 2 failures. The 427 MB capture: conversion 306 s and 3.76 GiB, import 0.02 GiB, summary 3.97 GiB. One check was corrected: it said a QUIC number is always a guess, but a public capture with its keys inside is now readable. The check now demands that TShark itself shows the decrypted frames and that its times give the same number.

**Third update, 24 December 2026 (packets captured out of order, O2 fixed):** connections with packets out of order are now read
a second time with TShark's own reordering switched on, so the 4 O2 cases pass. The data groups were run again: out-of-order copies
8 of 8, every other group as before. The 427 MB capture still
passes: conversion 306 s and 3.95 GiB (3.76 before), import 0.02 GiB, summary 3.97 GiB, under the 4 GiB limit. The lab was not run again. The totals are now 2954 pass, 12 fail, 43 not run.

**Fixed in phase 4** (PR in brackets): E1 CLI errors (#13), F1-F5 importer crashes and an OTel hang
(#13), F6 a JSON file given as a capture made TShark 4.6 slow (#16), H1 hints for composite phases
(#14), O1 out-of-order captures (#15), B1 memory and quadratic time on big captures (#16), L1 late
retransmissions named (#17), L2 DNS joined to Chrome's spare connection (#18, two commits).

The hard-tests CI job (`.github/workflows/hard-tests.yml`, started by hand) runs both heavy parts and fails only on a
failure that is not in this table (`tests/hard/check_known.py`).

## History: results of phase 3, before the fixes

The rest of this file is the phase-3 report as written then.

### Results (phase 3, before fixes)

| part | group | cases | pass | fail | not run |
|---|---|---:|---:|---:|---:|
| lab | known-answer scenarios (curl x5, Chrome x3, 11 scenarios) | 88 | 57 | 19 | 12 |
| data | CLI edge cases (bad paths, bad options) | 29 | 5 | 24 | 0 |
| data | honesty: remove every edge of every fixture | 425 | 417 | 8 | 0 |
| data | honesty: delete packets (SYN-ACK, DNS answer, first byte, ServerHello) | 113 | 104 | 0 | 9 |
| data | public captures vs TShark's own fields | 120 | 98 | 0 | 22 |
| data | out-of-order copies | 8 | 1 | 7 | 0 |
| data | truncated copies (cut at 10 points, 2 files) | 20 | 6 (16 after test fix) | 14 (4 after test fix) | 0 |
| data | synthetic IPv6 | 3 | 3 | 0 | 0 |
| data | fuzzing, 200 mutations x 11 importers | 2200 | 1597 | 603 | 0 |
| data | very large capture (427 MB) | 3 | 0 | 1 | 2 |
| **all** | | **3009** | **2288** | **676** | **45** |

**Tolerance**: a lab phase passes when it is within max(15 ms, 10%) of the injected delay plus the
measured baseline; NIR vs TShark must agree within 1 ms (same packets); NIR vs curl / browser HAR
within max(15 ms, 10%) (different clocks). The userspace delay relay adds a median 52 µs per packet
(p95 0.16 ms), far below the tolerance.

**Key result**: in every lab run where both gave a number, **NIR equals TShark within 1 ms**, and
NIR blamed the right phase for slow DNS, slow server (TTFB), combined DNS+server delay, high RTT
and slow TLS with curl (8/8, 8/8, 8/8, 5/5, 5/5). Public captures: 98/98 comparable checks equal
TShark's own `dns.time` / `http.time` / handshake frames.

## Every failure and its root cause

| id | where | failing cases | root cause | kind | fix |
|---|---|---:|---|---|---|
| E1 | CLI edge cases | 24 | `nir/cli.py` had no top-level error handling: a missing file, a bad `--since`/`--threshold`, an unwritable `--out` ended in a Python traceback | NIR bug | phase 4 |
| F1-F5 | fuzzing | 603 | importers let `JSONDecodeError`, `UnicodeDecodeError`, `RecursionError`, wrong-type `AttributeError`/`TypeError`, `PcapError`/`ZeekError`/`OtelError` escape as tracebacks; `nir convert otel` **hung** on a span that is its own parent (`descendants()` had no visited set) | NIR bug | phase 4 |
| H1 | honesty (events) | 8 | removing an edge of a k6 `dns+wait` composite leaves it `unknown` **without** a hint (hints covered core phases only). It never showed a guessed number. | NIR bug (wording) | phase 4 |
| O1 | out-of-order | 7 | NIR relies on TShark's file-order TCP analysis; a capture whose packets are not in time order gives fewer numbers (some phases become ambiguous) and in a few cases a different number | NIR bug | phase 4 |
| T1 | truncated | 4 (+10 test bug) | when the cut removes the HTTP request frame, the request vanishes, and with it its already-complete DNS and TCP numbers (NIR reports per request). The other 10 FAILs were a **test bug**: requests without X-Request-ID are named after the capture file, and the cut copy has another name; fixed in review, re-run gives 16 pass / 4 fail | design limit | documented (Future work: per-connection entries) |
| B1 | very large file | 1 (+2 not run) | converting a 427 MB capture took 179 s and **7.9 GiB** of memory (limit 4 GiB): `run_tshark` loads TShark's whole JSON output into memory | NIR bug | phase 4 |
| L1 | lab `dataloss-rto` (server capture) | 5 | a retransmission that comes after the last phase edge (the response) is never mentioned; client-side numbers are correct (210 ms, equal to TShark) | NIR gap | phase 4 |
| L2 | lab Chrome `rtt250`, `tls400` | 6 | Chrome opens a spare connection; NIR joins the DNS lookup to the **first** connection to the host, which never carries the request, so the request's DNS is `unknown` (HAR and TShark put it on the used connection) | NIR bug | phase 4 |
| L3 | lab Chrome `synloss` | 3 | after the first SYN is lost Chrome opens a backup connection 250 ms later and sends the request on it; the 250 ms wait is invisible to NIR **and** to Chrome's own HAR | limit (client behaviour) | documented |
| L4 | lab curl `dataloss` | 5 | **lab expectation error**: with a 1 MB response, duplicate ACKs trigger fast retransmit in about 2 ms, not the 200 ms RTO the plan assumed. NIR correctly blamed nothing and marked app `ambiguous` (capture gap). Extra scenario `dataloss-rto` added | test bug | n/a |

## Not run, and why

- 12 lab runs: Chrome is not run for `dataloss`, `dataloss-rto`, `loss5` (large bodies, nothing new)
  and `https-nokeys` (same traffic as `tls400`). `--engine netem` as a whole: this kernel has no
  `sch_netem`; it is on the morning list for WSL on Ahmed's laptop.
- 9 packet-honesty cases and 22 public-capture checks: the capture has nothing to check (for
  example no IPv6 DNS answers, no complete QUIC handshake, no TCP handshake on a request stream).
  Each is listed with its reason in `REPORT_DATA.md`.
- 2 big-file stages: import and summary could not run because conversion failed (B1).

## Oracles used

TShark's own fields (same packets), curl `-w`, Chromium HAR (Playwright), Zeek 9.0.2 (`dns.log`
rtt, `conn.log` history letters), Suricata 7.0.3 (stream events). Zeek flagged the injected
retransmissions; Suricata 7.0.3 did not emit retransmission events for single-segment loss, so it
is a weak loss oracle here. Public captures: Wireshark's own test captures and Zeek's test captures
(pinned by SHA-256 in `tests/hard/captures.json`, downloaded at run time, never committed).

## Honest limitations

- The lab delays packets in user space (TUN relay) because the cloud kernel has no netem. Results
  with real `tc netem` (WSL) are not in this report yet.
- Chrome's spare and backup connections are a real-world source of time that NIR cannot see in a
  single capture (L3).
- NIR reports per HTTP request, so a connection without a visible request has no entry (T1).
