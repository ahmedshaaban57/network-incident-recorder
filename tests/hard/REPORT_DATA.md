# Hard tests, part data: results

Run: 2026-12-21T04:33:11Z (full heavy run), 619.6 s wall. Machine: Linux-6.18.44-fc-v3140-x86_64-with-glibc2.39, 4 CPUs.

Tools: python 3.13.18; tshark TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).; editcap Usage: editcap [options] ... <infile> <outfile> [ <packet#>[-<packet#>] ... ]; mergecap mergecap: an output filename must be set with -w; reordercap /usr/bin/reordercap: unrecognized option: V; tcpdump tcpdump version 4.99.4

Raw results with every case: `tests/hard/results/data.json` (git-ignored; the numbers below are copied from it). Re-run: `python3 -m tests.hard.data_main` (add `--quick` for 20 fuzz iterations and a scaled-down big file).

## Results

| group | cases | pass | fail | not run |
|---|---:|---:|---:|---:|
| big-file | 3 | 0 | 1 | 2 |
| **total** | 3 | 0 | 1 | 2 |

PASS/FAIL rules, FAIL = a NIR crash/traceback, a wrong number, a guess where `unknown` was required, or a number that differs from TShark's own field for the same frames. Nothing was tuned after seeing results; where a test itself was wrong, the fix is described under *Test bugs found and fixed while building*.

## NOT RUN (with reasons)

- [big-file] 1x, e.g. `summary over the imported capture`: an earlier stage did not complete
- [big-file] 1x, e.g. `import of the converted capture`: conversion did not finish, so there is no JSONL to import

## FAIL with root-cause guesses

### Non-fuzz

- **[big-file] convert of 427 MB capture**: did not finish within 600 s; peak memory 7.0 GiB > 4 GiB (427 MB capture, 600 s, peak RSS 6.99 GiB, exit None)
  - root cause guess: not yet analysed

## Very large capture

File: 427 MiB (meets the 300 MB requirement), built in 2.8 s from 65536 time-shifted copies of `fixtures/lab-capture/capture.pcap` (editcap -t + mergecap, 16 doublings). Limits: 600 s per stage, 4 GiB peak RSS (ru_maxrss of the process tree), child capped at 8 GiB address space.

| stage | exit | wall seconds | peak RSS | note |
|---|---:|---:|---:|---|
| convert | None | 600.4 | 6.99 GiB | killed at the time limit |

Scaling of `convert pcap` (same traffic, doubled copies): 1.7 MiB / 16128 packets: 2.0 s, 0.15 GiB; 3.3 MiB / 32256 packets: 4.0 s, 0.16 GiB; 6.7 MiB / 64512 packets: 10.0 s, 0.19 GiB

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
