# Phase 4 plan: fix what the hard tests found

One stacked PR per real NIR bug from `docs/HARD_TESTS_REPORT.md`, in this order:

| PR | bug | fix |
|---|---|---|
| p4-errors | E1, F1-F5 | `nir/cli.py`: `main()` wraps every command; any failure prints one line `nir: <what is wrong>` and exits 2 (`NIR_DEBUG=1` shows the traceback). `nir/adapters/otel.py`: visited set in `descendants()` (span cycles hung). |
| p4-composite-hint | H1 | hints for composite spans (`dns+tcp`, `dns+wait`) when unknown/ambiguous, in text/markdown/JSON/viewer. |
| p4-order | O1 | detect packets out of time order in TShark rows; if found, sort the capture with `reordercap` (ships with TShark) into a temp file and convert that; if `reordercap` is missing, keep going and add a caveat. |
| p4-memory | B1 | stream TShark output (`-T ek`, one JSON object per line) instead of loading one big JSON array; keep only the fields NIR uses. Target: the 427 MB capture under 4 GiB. |
| p4-retrans | L1 (+L3 note) | retransmission notes also for the TLS range and for retransmissions of the response after the last response frame. |
| p4-dns-join | L2 | join a wire DNS answer to the first connection to that host that carries a request (not the first connection at all), still marked `~`. |

Not fixed (documented limits): T1 (request frame cut away), L3 (Chrome backup connection).
After the fixes: re-run the whole hard suite and update the report.
