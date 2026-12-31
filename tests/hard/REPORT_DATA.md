# Hard tests, part data: results

Run: 2026-12-30T11:04:14Z (full heavy run; three groups side by side, 389.9 s of work, and the big file by itself). Machine: Linux-6.18.44-fc-v5796-x86_64-with-glibc2.39, 4 CPUs.

Tools: python 3.13.18; tshark TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).; editcap Usage: editcap [options] ... <infile> <outfile> [ <packet#>[-<packet#>] ... ]; mergecap mergecap: an output filename must be set with -w; reordercap /usr/bin/reordercap: unrecognized option: V; tcpdump tcpdump version 4.99.4

Raw results with every case: `tests/hard/results/data.json` (git-ignored; the numbers below are copied from it). Re-run: `python3 -m tests.hard.data_main` (add `--quick` for 20 fuzz iterations and a scaled-down big file).

## Results

| group | cases | pass | fail | not run |
|---|---:|---:|---:|---:|
| cli-edge | 29 | 29 | 0 | 0 |
| honesty-events | 425 | 425 | 0 | 0 |
| honesty-packets | 113 | 109 | 0 | 4 |
| public | 120 | 100 | 0 | 20 |
| public-out-of-order | 8 | 8 | 0 | 0 |
| public-truncated | 20 | 20 | 0 | 0 |
| public-ipv6-synthetic | 3 | 3 | 0 | 0 |
| fuzz | 2200 | 2200 | 0 | 0 |
| big-file | 3 | 3 | 0 | 0 |
| **total** | 2921 | 2897 | 0 | 24 |

PASS/FAIL rules, FAIL = a NIR crash/traceback, a wrong number, a guess where `unknown` was required, or a number that differs from TShark's own field for the same frames. Nothing was tuned after seeing results; where a test itself was wrong, the fix is described under *Test bugs found and fixed while building*.

## NOT RUN (with reasons)

- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 16`: the baseline analysis does not use frame 16 as the dns end of an observed dns phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 29`: the baseline analysis does not use frame 29 as the dns end of an observed dns phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 3`: the baseline analysis does not use frame 3 as the dns end of an observed dns phase (request None); nothing to compare against
- [honesty-packets] 1x, e.g. `compare.pcap delete DNS answer frame 43`: the baseline analysis does not use frame 43 as the dns end of an observed dns phase (request None); nothing to compare against
- [public] 1x, e.g. `zeek-dns53.pcap: every number has a frame reference`: NIR emitted no start/end event for this capture (nothing to reference)
- [public] 1x, e.g. `zeek-quic_quicv2-http3-443.pcap: QUIC tls = handshake`: capture does not contain a complete handshake seen from both sides plus 1-RTT data; nothing to hold NIR to
- [public] 4x, e.g. `zeek-dns_long-connection.pcap: TCP over IPv6 measured`: capture has no IPv6 TCP handshake on a stream with an HTTP request or TLS handshake that TShark can dissect (NIR reports TCP per request, not per bare connection)
- [public] 9x, e.g. `zeek-dns_long-connection.pcap: DNS answers over IPv6 measured`: capture has no such answers
- [public] 1x, e.g. `zeek-dns53.pcap: dns = dns.time`: no DNS answer with dns.time in NIR's output for this capture
- [public] 2x, e.g. `wireshark-tls12-dsb.pcapng: tcp = SYN to SYN-ACK frames`: no observed tcp phase in this capture
- [public] 2x, e.g. `zeek-ipv6-http-atomic-frag.pcap: app + transfer = http.time`: no request with both app and transfer observed and an http.time on its last frame (0 without http.time)

## FAIL with root-cause guesses

None.

## Very large capture

File: 427 MiB (meets the 300 MB requirement), built in 4.1 s from 65536 time-shifted copies of `fixtures/lab-capture/capture.pcap` (editcap -t + mergecap, 16 doublings). Limits: 600 s per stage, 4 GiB peak RSS (ru_maxrss of the process tree), child capped at 8 GiB address space.

| stage | exit | wall seconds | peak RSS | note |
|---|---:|---:|---:|---|
| convert | 0 | 261.7 | 3.73 GiB |  |
| import | 0 | 94.1 | 0.02 GiB |  |
| summary | 0 | 78.6 | 2.66 GiB |  |

Scaling of `convert pcap` (same traffic, doubled copies): 1.7 MiB / 16128 packets: 2.0 s, 0.15 GiB; 3.3 MiB / 32256 packets: 2.5 s, 0.15 GiB; 6.7 MiB / 64512 packets: 4.0 s, 0.16 GiB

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
