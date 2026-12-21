# Hard tests, part data: results

Run: 2026-12-20T23:25:55Z (--quick, reduced), 67.7 s wall. Machine: Linux-6.18.44-fc-v3140-x86_64-with-glibc2.39, 4 CPUs.

Tools: python 3.13.18; tshark TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).; editcap Usage: editcap [options] ... <infile> <outfile> [ <packet#>[-<packet#>] ... ]; mergecap mergecap: an output filename must be set with -w; reordercap /usr/bin/reordercap: unrecognized option: V; tcpdump tcpdump version 4.99.4

Raw results with every case: `tests/hard/results/data.json` (git-ignored; the numbers below are copied from it). Re-run: `python3 -m tests.hard.data_main` (add `--quick` for 20 fuzz iterations and a scaled-down big file).

## Results

| group | cases | pass | fail | not run |
|---|---:|---:|---:|---:|
| fuzz | 220 | 160 | 60 | 0 |
| **total** | 220 | 160 | 60 | 0 |

PASS/FAIL rules, FAIL = a NIR crash/traceback, a wrong number, a guess where `unknown` was required, or a number that differs from TShark's own field for the same frames. Nothing was tuned after seeing results; where a test itself was wrong, the fix is described under *Test bugs found and fixed while building*.

## NOT RUN (with reasons)

None.

## FAIL with root-cause guesses

### Fuzzing (clustered by importer, failing line and message; one cluster can hold many iterations)

| importer | failing site | message | iterations | first examples (mutation) |
|---|---|---|---:|---|
| add-autodetect | `nir/ingest.py:121 in _json_document` | add: Python traceback: RecursionError: maximum recursion depth exceeded while decoding a JSON object from a un | 1 | #4 deep-nesting |
| claims-jsonl | `nir/importer.py:60 in import_file` | import: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte NxN in position N: invalid start | 2 | #7 random, #16 random |
| claims-jsonl | `nir/importer.py:60 in import_file` | import: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte NxeN in position N: invalid cont | 1 | #11 bitflip |
| claims-jsonl | `nir/importer.py:60 in import_file` | import: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte NxfN in position N: invalid cont | 1 | #17 bitflip |
| curl | `nir/adapters/curl.py:44 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Unterminated string starting at: line N column N (cha | 3 | #6 header-only, #11 header-only, #15 header-only |
| curl | `nir/adapters/curl.py:44 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Expecting value: line N column N (char N) | 2 | #2 long-line, #4 zeros |
| curl | `nir/adapters/curl.py:44 in convert` | convert: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte Nxfe in position N: invalid sta | 1 | #12 bom |
| events-jsonl | `nir/importer.py:64 in import_file` | import: Python traceback: RecursionError: maximum recursion depth exceeded while decoding a JSON object from a | 1 | #0 deep-nesting |
| events-jsonl | `nir/importer.py:90 in import_file` | import: Python traceback: sqliteN.ProgrammingError: Error binding parameter N: type 'list' is not supported | 1 | #12 json-deepen-50 |
| events-jsonl | `nir/importer.py:60 in import_file` | import: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte Nxfe in position N: invalid star | 1 | #15 bom |
| har | `nir/adapters/har.py:49 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Expecting property name enclosed in double quotes: li | 2 | #8 nul-bytes, #11 text-junk-field |
| har | `nir/adapters/har.py:60 in convert` | convert: Python traceback: AttributeError: 'decimal.Decimal' object has no attribute 'lower' | 1 | #1 json-wrong-type |
| har | `nir/adapters/har.py:49 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Extra data: line N column N (char N) | 1 | #2 long-line |
| har | `nir/adapters/har.py:60 in convert` | convert: Python traceback: AttributeError: 'str' object has no attribute 'get' | 1 | #4 json-wrong-type |
| har | `nir/adapters/har.py:49 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Expecting ',' delimiter: line N column N (char N) | 1 | #7 text-junk-field |
| har | `nir/adapters/har.py:49 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Expecting value: line N column N (char N) | 1 | #10 random |
| har | `nir/adapters/har.py:51 in convert` | convert: Python traceback: AttributeError: 'list' object has no attribute 'get' | 1 | #13 json-deepen-50 |
| har | `nir/adapters/har.py:49 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Unterminated string starting at: line N column N (cha | 1 | #18 truncate |
| har | `nir/adapters/har.py:49 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Illegal trailing comma before end of object: line N c | 1 | #19 text-del-line |
| k6 | `nir/adapters/k6.py:51 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Expecting value: line N column N (char N) | 3 | #7 truncate, #14 text-empty-field, #15 long-line |
| k6 | `nir/adapters/k6.py:51 in convert` | convert: Python traceback: RecursionError: maximum recursion depth exceeded while decoding a JSON array from a | 1 | #2 deep-nesting |
| k6 | `nir/adapters/k6.py:51 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Unexpected UTF-N BOM (decode using utf-N-sig): line N | 1 | #8 bom |
| k6 | `nir/adapters/k6.py:51 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Expecting property name enclosed in double quotes: li | 1 | #11 text-empty-field |
| k6 | `nir/adapters/k6.py:51 in convert` | convert: Python traceback: json.decoder.JSONDecodeError: Unterminated string starting at: line N column N (cha | 1 | #18 text-cut-line |
| otel | `nir/adapters/otel.py:89 in load_spans` | convert: Python traceback: nir.adapters.otel.OtelError: <path>:N: not JSON (Unterminated string starting at: l | 3 | #1 truncate, #17 text-cut-line, #19 truncate |
| otel | `nir/adapters/otel.py:79 in load_spans` | convert: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte NxN in position N: invalid star | 2 | #13 bad-utf8, #18 append-garbage |
| otel | `nir/adapters/otel.py:87 in load_spans` | convert: Python traceback: RecursionError: maximum recursion depth exceeded while decoding a JSON array from a | 1 | #0 json-deepen-100000 |
| otel | `nir/adapters/otel.py:79 in load_spans` | convert: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte NxcN in position N: invalid sta | 1 | #4 bad-utf8 |
| otel | `` | convert: hang: no exit after N s | 1 | #7 json-wrong-type |
| otel | `nir/adapters/otel.py:51 in _hex` | convert: Python traceback: TypeError: argument should be a bytes-like object or ASCII string, not 'list' | 1 | #8 json-deepen-50 |
| otel | `nir/adapters/otel.py:95 in load_spans` | convert: Python traceback: AttributeError: 'int' object has no attribute 'get' | 1 | #12 json-wrong-type |
| otel | `nir/adapters/otel.py:82 in load_spans` | convert: Python traceback: RecursionError: maximum recursion depth exceeded while decoding a JSON object from  | 1 | #14 deep-nesting |
| otel | `nir/adapters/otel.py:95 in load_spans` | convert: Python traceback: AttributeError: 'list' object has no attribute 'get' | 1 | #15 json-wrong-type |
| pcap | `nir/adapters/pcap.py:148 in run_tshark` | convert: Python traceback: (commview: NCFX data length N < N) | 3 | #5 zeros, #7 zeros, #18 zeros |
| pcap | `nir/adapters/pcap.py:148 in run_tshark` | convert: Python traceback: tshark: The file "<path> isn't a capture file in a format TShark understands. | 2 | #14 deep-nesting, #17 bom |
| sysmon | `nir/adapters/sysmon.py:219 in records_from_json` | convert: Python traceback: RecursionError: maximum recursion depth exceeded while decoding a JSON array from a | 1 | #10 deep-nesting |
| sysmon | `nir/adapters/sysmon.py:219 in records_from_json` | convert: Python traceback: RecursionError: maximum recursion depth exceeded while decoding a JSON object from  | 1 | #13 deep-nesting |
| zeek | `nir/adapters/zeek.py:81 in read_log` | convert: Python traceback: nir.adapters.zeek.ZeekError: <path>:N: N values for N fields | 3 | #2 text-junk-field, #4 long-line, #16 text-cut-line |
| zeek | `nir/adapters/zeek.py:78 in read_log` | convert: Python traceback: nir.adapters.zeek.ZeekError: <path>:N: data before #fields header | 3 | #7 zeros, #10 text-swap-lines, #14 text-junk-field |
| zeek | `nir/adapters/zeek.py:52 in read_log` | convert: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte Nxfe in position N: invalid sta | 1 | #1 bad-utf8 |
| zeek | `nir/adapters/zeek.py:52 in read_log` | convert: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte Nxff in position N: invalid sta | 1 | #3 bom |
| zeek | `nir/adapters/zeek.py:52 in read_log` | convert: Python traceback: UnicodeDecodeError: 'utf-N' codec can't decode byte NxfN in position N: invalid con | 1 | #11 append-garbage |
| zeek | `nir/adapters/zeek.py:99 in _d` | convert: Python traceback: decimal.InvalidOperation: [<class 'decimal.ConversionSyntax'>] | 1 | #18 text-junk-field |

Root-cause guesses for the clusters:

- add-autodetect `nir/ingest.py:121 in _json_document`: not yet analysed
- claims-jsonl `nir/importer.py:60 in import_file`: not yet analysed
- curl `nir/adapters/curl.py:44 in convert`: not yet analysed
- events-jsonl `nir/importer.py:64 in import_file`: not yet analysed
- events-jsonl `nir/importer.py:90 in import_file`: not yet analysed
- events-jsonl `nir/importer.py:60 in import_file`: not yet analysed
- har `nir/adapters/har.py:49 in convert`: not yet analysed
- har `nir/adapters/har.py:60 in convert`: not yet analysed
- har `nir/adapters/har.py:51 in convert`: not yet analysed
- k6 `nir/adapters/k6.py:51 in convert`: not yet analysed
- otel `nir/adapters/otel.py:89 in load_spans`: not yet analysed
- otel `nir/adapters/otel.py:79 in load_spans`: not yet analysed
- otel `nir/adapters/otel.py:87 in load_spans`: not yet analysed
- otel ``: not yet analysed
- otel `nir/adapters/otel.py:51 in _hex`: not yet analysed
- otel `nir/adapters/otel.py:95 in load_spans`: not yet analysed
- otel `nir/adapters/otel.py:82 in load_spans`: not yet analysed
- pcap `nir/adapters/pcap.py:148 in run_tshark`: not yet analysed
- sysmon `nir/adapters/sysmon.py:219 in records_from_json`: not yet analysed
- zeek `nir/adapters/zeek.py:81 in read_log`: not yet analysed
- zeek `nir/adapters/zeek.py:78 in read_log`: not yet analysed
- zeek `nir/adapters/zeek.py:52 in read_log`: not yet analysed
- zeek `nir/adapters/zeek.py:99 in _d`: not yet analysed

Failing inputs were saved in `/tmp/q1/fuzz-failures` (git-ignored) for reproduction; each case is reproducible from seed + importer + iteration number (see `data.json`).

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
