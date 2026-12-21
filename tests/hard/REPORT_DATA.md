# Hard tests, part data: results

Run: 2026-12-21T09:27:24Z (full heavy run), 795.9 s wall. Machine: Linux-6.18.44-fc-v3140-x86_64-with-glibc2.39, 4 CPUs.

Tools: python 3.13.18; tshark TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).; editcap Usage: editcap [options] ... <infile> <outfile> [ <packet#>[-<packet#>] ... ]; mergecap mergecap: an output filename must be set with -w; reordercap /usr/bin/reordercap: unrecognized option: V; tcpdump tcpdump version 4.99.4

Raw results with every case: `tests/hard/results/data.json` (git-ignored; the numbers below are copied from it). Re-run: `python3 -m tests.hard.data_main` (add `--quick` for 20 fuzz iterations and a scaled-down big file).

## Results

| group | cases | pass | fail | not run |
|---|---:|---:|---:|---:|
| cli-edge | 29 | 29 | 0 | 0 |
| honesty-events | 425 | 425 | 0 | 0 |
| honesty-packets | 113 | 104 | 0 | 9 |
| public | 120 | 98 | 0 | 22 |
| public-out-of-order | 8 | 4 | 4 | 0 |
| public-truncated | 20 | 16 | 4 | 0 |
| public-ipv6-synthetic | 3 | 3 | 0 | 0 |
| fuzz | 2200 | 2200 | 0 | 0 |
| big-file | 3 | 0 | 1 | 2 |
| **total** | 2921 | 2879 | 9 | 33 |

PASS/FAIL rules, FAIL = a NIR crash/traceback, a wrong number, a guess where `unknown` was required, or a number that differs from TShark's own field for the same frames. Nothing was tuned after seeing results; where a test itself was wrong, the fix is described under *Test bugs found and fixed while building*.

## NOT RUN (with reasons)

- [big-file] 1x, e.g. `summary over the imported capture`: an earlier stage did not complete
- [big-file] 1x, e.g. `import of the converted capture`: conversion did not finish, so there is no JSONL to import
- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 16`: the baseline analysis does not use frame 16 as the dns end of an observed dns phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 29`: the baseline analysis does not use frame 29 as the dns end of an observed dns phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 3`: the baseline analysis does not use frame 3 as the dns end of an observed dns phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 43`: the baseline analysis does not use frame 43 as the dns end of an observed dns phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `zeek-http_bro.org.pcap delete SYN-ACK frame 711`: the baseline analysis does not use frame 711 as the tcp end of an observed tcp phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `zeek-http_bro.org.pcap delete SYN-ACK frame 713`: the baseline analysis does not use frame 713 as the tcp end of an observed tcp phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `zeek-http_bro.org.pcap delete SYN-ACK frame 715`: the baseline analysis does not use frame 715 as the tcp end of an observed tcp phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `zeek-http_bro.org.pcap delete SYN-ACK frame 717`: the baseline analysis does not use frame 717 as the tcp end of an observed tcp phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `zeek-http_bro.org.pcap delete SYN-ACK frame 719`: the baseline analysis does not use frame 719 as the tcp end of an observed tcp phase (request None); nothing to compare against
- [public] 2x, e.g. `zeek-dns53.pcap: every number has a frame reference`: NIR emitted no start/end event for this capture (nothing to reference)
- [public] 1x, e.g. `zeek-quic_quicv2-http3-443.pcap: QUIC tls = handshake`: capture does not contain a complete handshake seen from both sides plus 1-RTT data; nothing to hold NIR to
- [public] 4x, e.g. `zeek-dns_long-connection.pcap: TCP over IPv6 measured`: capture has no IPv6 TCP handshake on a stream with an HTTP request or TLS handshake that TShark can dissect (NIR reports TCP per request, not per bare connection)
- [public] 9x, e.g. `zeek-dns_long-connection.pcap: DNS answers over IPv6 measured`: capture has no such answers
- [public] 1x, e.g. `zeek-dns53.pcap: dns = dns.time`: no DNS answer with dns.time in NIR's output for this capture
- [public] 3x, e.g. `zeek-ipv6-http-atomic-frag.pcap: tcp = SYN to SYN-ACK frames`: no observed tcp phase in this capture
- [public] 2x, e.g. `zeek-ipv6-http-atomic-frag.pcap: app + transfer = http.time`: no request with both app and transfer observed and an http.time on its last frame (0 without http.time)

## FAIL with root-cause guesses

### Non-fuzz

- **[public-truncated] lab-capture: cut at byte 365 of 6852**: 3 packets readable; lab-001/dns should be unchanged (800.733 ms, frames [1, 2] <= 3) but is None
  - root cause guess: not yet analysed
- **[public-truncated] lab-capture: cut at byte 491 of 6852**: 5 packets readable; lab-001/dns should be unchanged (800.733 ms, frames [1, 2] <= 5) but is None; lab-001/tcp should be unchanged (0.012 ms, frames [3, 4] <= 5) but is None
  - root cause guess: not yet analysed
- **[public-truncated] lab-capture: cut at byte 574 of 6852**: 5 packets readable; lab-001/dns should be unchanged (800.733 ms, frames [1, 2] <= 5) but is None; lab-001/tcp should be unchanged (0.012 ms, frames [3, 4] <= 5) but is None
  - root cause guess: not yet analysed
- **[public-truncated] lab-capture: cut at byte 634 of 6852**: 5 packets readable; lab-001/dns should be unchanged (800.733 ms, frames [1, 2] <= 5) but is None; lab-001/tcp should be unchanged (0.012 ms, frames [3, 4] <= 5) but is None
  - root cause guess: not yet analysed
- **[public-out-of-order] zeek-http_bro.org: shuffled in windows of 2 packets = same numbers as ordered**: 1 phase results only in ordered file, 1 only in shuffled (0 numbers in the shuffled run that the ordered run does not have; ordered run has 1 more numbers); e.g. ordered ["('transfer', 'observed', 494.338)"] shuffled ["('transfer', 'ambiguous', None)"]
  - root cause guess: not yet analysed
- **[public-out-of-order] zeek-http_bro.org: shuffled in windows of 4 packets = same numbers as ordered**: 2 phase results only in ordered file, 2 only in shuffled (0 numbers in the shuffled run that the ordered run does not have; ordered run has 2 more numbers); e.g. ordered ["('transfer', 'observed', 81.324)", "('transfer', 'observed', 494.338)"] shuffled ["('transfer', 'ambiguous', None)"]
  - root cause guess: not yet analysed
- **[public-out-of-order] zeek-http_bro.org: shuffled in windows of 16 packets = same numbers as ordered**: 2 phase results only in ordered file, 2 only in shuffled (0 numbers in the shuffled run that the ordered run does not have; ordered run has 2 more numbers); e.g. ordered ["('transfer', 'observed', 81.324)", "('transfer', 'observed', 494.338)"] shuffled ["('transfer', 'ambiguous', None)"]
  - root cause guess: not yet analysed
- **[public-out-of-order] zeek-http_bro.org: shuffled then reordercap = same numbers as reordercap(original)**: exit 0; phase results differ
  - root cause guess: not yet analysed
- **[big-file] convert of 427 MB capture**: peak memory 4.3 GiB > 4 GiB (427 MB capture, 300 s, peak RSS 4.35 GiB, exit 0)
  - root cause guess: not yet analysed

## Very large capture

File: 427 MiB (meets the 300 MB requirement), built in 4.0 s from 65536 time-shifted copies of `fixtures/lab-capture/capture.pcap` (editcap -t + mergecap, 16 doublings). Limits: 600 s per stage, 4 GiB peak RSS (ru_maxrss of the process tree), child capped at 8 GiB address space.

| stage | exit | wall seconds | peak RSS | note |
|---|---:|---:|---:|---|
| convert | 0 | 300.2 | 4.35 GiB |  |

Scaling of `convert pcap` (same traffic, doubled copies): 1.7 MiB / 16128 packets: 1.5 s, 0.15 GiB; 3.3 MiB / 32256 packets: 3.0 s, 0.16 GiB; 6.7 MiB / 64512 packets: 4.5 s, 0.19 GiB

## What each group checks

- **cli-edge**: missing files, bad option values; PASS = clean one-line message or exit 0, FAIL = traceback / hang / silent non-zero.
- **honesty-events**: every event of `fixtures/lab-capture` (+ its curl files), `evidence/lab-tls`, `evidence/compare`, `fixtures/incident-2026-12-10` removed one at a time; the phase must stop being a number unless another source measured it, no other phase may change its number, the finding must not blame it, a hint must exist.
- **honesty-packets**: `editcap` deletes the SYN-ACK, DNS answer, first response byte or ServerHello frame of each request; same rules.
- **public**: pinned public captures (`captures.json`): converts, every start/end event cites a frame whose timestamp matches TShark, tcp = SYN to SYN-ACK frames, app + transfer = `http.time`, dns = `dns.time`, QUIC and IPv6 expectations. **public-out-of-order**: packets shuffled inside windows; **public-truncated**: cut at 10 byte offsets; **public-ipv6-synthetic**: a generated IPv6 DNS/TCP/HTTP capture with known gaps.
- **fuzz**: own seeded mutator through the CLI (`convert <kind>`, `import`, `add`), see `data_fuzz.py`. PASS = exit 0, or non-zero with a message and no traceback.
- **big-file**: see above.

## Honest limitations

- The public captures are small protocol samples (Wireshark/Zeek test suites), mostly without DNS joined to HTTP; browser-scale captures were not reachable (GitHub raw only).
- No public capture combines DNS-over-IPv6 with TCP-over-IPv6; that combination is covered only by a generated capture (ground truth by construction).
- `http.time` is compared as app + transfer (request to last response frame); where TShark prints none the request is not compared (counted in the detail).
- Fuzz seeds come from repo fixtures; only classic libpcap files are mutated structurally (byte level), pcapng only through generic byte mutations (not in the seed set).
- Peak memory is the maximum over the process tree (wait4 `ru_maxrss`), not the sum of NIR and TShark.
- Light run (`tests/test_hard_light.py`) uses 20 fuzz iterations and the repo fixtures only; the numbers here come from the heavy run.
