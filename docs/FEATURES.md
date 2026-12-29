# Features and where each one came from

REA is an analysis tool. It wrote none of this code. Its role was to show how real upstream
tools behave. Each row says which evidence shaped a feature and which test checks it. "Own
design" means no upstream product showed the behaviour, so it was designed here and is tested
on its own terms.

| Feature | Origin | Evidence | Test(s) |
|---|---|---|---|
| Event schema with raw source line + `file:line` for every event | Own design (original brief) | - | `test_recorder.py::test_every_event_traces_to_source_line` |
| Timeline ordered by timestamp; out-of-order arrivals counted | Own design | - | `test_timeline_sorted_and_out_of_order_flagged`, `OrderingTests` |
| Duplicates set aside (event_id, else content); never inflate | Own design | - | `test_duplicate_ignored_and_does_not_inflate`, `test_content_duplicate_without_event_id`, `test_same_timestamp_different_format_is_duplicate` |
| Missing evidence = `unknown`, never estimated | Own design (brief) | - | `test_missing_dns_start_is_unknown_not_estimated` |
| Joins only on request_id or a uniquely bound conn_id; everything else listed as ambiguous | Own design (brief) | - | `test_shared_connection_is_ambiguous`, `test_identifierless_resolver_event_reported_not_joined` |
| Observed delay vs claimed cause; claims checked for consistency only | Own design (brief) | - | `test_claims_kept_separate_from_observations` |
| DNS phase starts at the **first** query; retransmissions are duplicates | **REA T1** (TShark 4.2.2) | `docs/evidence/rea-7.1.0/05-*` | `test_pcap.py::test_dns_retransmission_measured_from_first_query_agrees_with_rea` |
| `skipped` edge + "not performed" status for reused connections | **REA C1** (curl 8.5.0) | `06-*`, curl `num_connects=0` | `test_reused_connection_has_no_tcp_phase_agrees_with_rea`, `test_curl.py::test_reused_connection_tcp_not_performed` |
| Several X-Request-ID values => no ID picked; request named by stream position + ambiguity note | **REA C2** (curl 8.5.0 `-H` behaviour) | `06-*` | `test_conflicting_request_id_headers_reported` |
| `app` = time to first byte, separate `transfer` phase | **REA T2 vs C3** (TShark `http.time` vs curl `time_starttransfer`) | `06-*`, `07-*` | `test_app_is_time_to_first_byte_and_transfer_is_separate` |
| Wait for the server divided into network travel and the server's own work: measured, estimate or unknown | Own design | `lab/network_lab.py split`, `evidence/lab-h2-h3/`, `evidence/lab-browser-h2-h3/` | `test_waiting.py` |
| pcap importer (TShark as a separate process) | Built on T1/C1/C2/T2 | - | `test_pcap.py` (7 tests) |
| curl `--write-out '%{json}'` importer | Built on C1/C3 | - | `test_curl.py` |
| HAR importer: mitmproxy `connect` => composite `dns+tcp`; app = wait - connect; `-1` => skipped | **REA M1** (mitmproxy 12.3.1) | `08-*` | `test_har.py` (5 tests) |
| HAR importer: generic HAR 1.2 sequential layout | HAR 1.2 spec (non-REA, not verified against a browser) | - | `test_har.py::GenericHar` |
| DNS joined to a request by name + ordering, marked `~` inferred | Own design. Needed because REA showed DNS has no request identifier on the wire (T1 capture) | - | `test_slow_dns_and_slow_app_located` (inferred flag) |
| Per-source measurement; pcap preferred; disagreement flag; observed vs skipped => ambiguous | Own design, motivated by T2/C3 (two upstreams disagree) | - | `test_curl.py::MultiSource` (5 tests), `test_curl_and_pcap_agree_on_every_measured_phase` |
| Clock offset between sources (median over shared edges) | Own design | - | shown in `examples/lab-report.md` |
| Per-phase summary (counts, median, p95, slowest request) | Own design | - | `SummaryTests` |
| k6 `--out json` importer; `blocked` => composite `dns+wait`; `connecting=0` + no blocking => skipped | **Upstream comparison** (k6 v2.4.0 under REA call 09) | `09-*`, `evidence/compare/k6-out.json` | `test_compare.py::K6Shortcoming` (4 tests) |
| DNS lookup chained across unanswered query + new-ID retry (Go resolvers) | **Upstream comparison** (TShark 4.2.2 `dns.time` vs k6/blackbox, REA call 10) | `10-*` | `test_compare.py::GoDnsRetry` (3 tests) |
| blackbox_exporter probe importer (`tls=0` on http => skipped) | **Upstream comparison** (blackbox_exporter 0.30.0, call 09) | `evidence/compare/bbe-*.prom` | `test_nir_measures_from_first_attempt_and_agrees_with_tools` |
| Zeek importer (conn/dns/http, TSV or JSON); tcp start = conn ts, app start = http ts; trans_depth>1 => skipped | **REA Z4** (Zeek 9.0.2 under REA call 13 vs TShark calls 15, 18) | `13-*`, `15-*`, `evidence/zeek/` | `test_zeek.py::Z4WireTimesAndReuse` (6 tests), `AgreementWithPcap` |
| Zeek: same-uid/trans_id unanswered row = retransmission (duplicate start), not a failed lookup | **REA Z1** | `13-*`, `14-*`, `05-*` | `test_zeek.py::Z1SameIdRetransmission` (4 tests) |
| Zeek: unanswered query + new-id retry chained (Go resolvers) | **REA Z2** | `13-*`, `14-*` | `test_zeek.py::Z2NewIdRetry` (4 tests) |
| Zeek: empty NOERROR answer (rtt unset, rejected=T) timed from conn.log; unknown without it | **REA Z3** | `13-*`, `14-*` | `test_zeek.py::Z3EmptyAnswer` (3 tests) |
| Zeek: conn.log duration never used as request time | **REA Z5** | `13-*`, `15-*` | `test_zeek.py::Z5ConnDurationIsNotRequestTime` |
| Optional Zeek site policy (X-Request-ID, reply times) | Own design, checked against REA call 18 | `lab/zeek/nir-request-id.zeek`, `18-*` | `test_site_policy_reply_times_are_first_and_last_response_frames` |
| Browser HAR (Playwright/Chrome): http:// => tls skipped and ssl/time ignored; ssl > connect => tcp/tls unknown | **REA B1** (calls 19, 20, 22) | `evidence/lab-browser/` | `test_browser.py::B1CleartextSsl` (3 tests) |
| Browser HAR: dns/connect = -1 => unknown, not skipped | **REA B2** (calls 20-22) | same | `B2MinusOneIsNotReuse` (3 tests) |
| pcap: repeated X-Request-ID (favicon) => `<id>~n`, not merged | **REA B3** (call 23) | same | `B3RepeatedRequestId` (2 tests) |
| Chrome DNS retry with new id covered by T3 chaining | **REA B4** (call 21) | same | `B4ChromeDnsRetry` |
| Browser capture lab (`lab/run_browser_capture.sh`, pinned `tools/browser`) | Own tooling to produce upstream evidence | - | REA call 19 |
| Zeek comparison report generator | Own tooling | - | `tools/compare_zeek.py` -> `examples/zeek-comparison.md` |
| Side-by-side comparison report generator | Own tooling | - | `tools/compare_upstream.py` -> `examples/upstream-comparison.md` |
| Local web viewer with waterfalls (stdlib, 127.0.0.1, CSP, escaped) | Own design | - | `test_web.py` (4 tests) |
| Isolated capture lab (namespace, lab DNS/HTTP, tcpdump, mitmproxy) | Own tooling to produce upstream evidence | - | used by `./demo.sh --record` |
| pcap TLS phase: ClientHello -> later of client/server Finished flight (TLS 1.3 and 1.2); reuse => skipped | Own rule, checked against **REA call 25** | `evidence/lab-tls/` | `test_tls.py::TlsWithKeys` (7 tests) |
| HTTPS without keys: TCP/TLS/DNS(SNI) only, app unknown; with `--tls-keylog` only decrypted app-data counts as response | **REA L1** (call 25 + non-REA decryption) | same | `test_session_ticket_is_not_the_first_response_byte`, `TlsWithoutKeys` (3) |
| curl TLS vs wire TLS kept as separate sources (curl includes pre-ClientHello setup) | **REA L2** (calls 24, 25) | same | `test_agrees_with_curl_within_tolerance` |
| OpenTelemetry OTLP/JSON importer (trace id = request id; otelhttptrace phases; SERVER span observer) | **REA O1-O3** (calls 28-31) | `evidence/lab-otel/` | `test_otel.py` (7 tests) |
| pcap request id from W3C `traceparent` when there is no X-Request-ID | REA call 31 (header on the wire) | same | `OtelAgainstWire` |
| pcap QUIC/HTTP3: tls = first client Initial -> client Finished (decrypted with a key log, else last client Handshake packet before its first 1-RTT packet); tcp skipped; app/transfer unknown | **REA Q1-Q4** (calls 33-36 + non-REA decryption) | `evidence/lab-quic/` | `test_quic.py` (14 tests) |
| `nir add` + viewer "Add evidence" upload (auto-detect, zip, key logs, sidecars) | Own design (roadmap Stage 2) | - | `test_ingest.py` (15 tests) |
| pcap cut short (TShark exit 2 + "cut short"/"damaged"): packets read up to the cut are converted, every event carries a `caveat` (schema 1.2) shown in the report; any other failure still raises | **Competitor study M1** (TShark 4.2.2 run on a cut capture, `docs/COMPETITOR_STUDY.md` 2.6) | - | `test_truncated.py` (9 tests) |
| pcap retransmission notes: a repeated SYN / SYN-ACK is named in the tcp detail ("measured from the first SYN"), retransmitted segments are counted in the app/transfer detail; durations unchanged | **Competitor study M2** (Wireshark `tcp.analysis.*retransmission` flags) | - | `test_retrans.py` (6 tests; real TShark on pcaps built at run time by `tests/pcapgen.py`, plus synthetic rows) |
| pcap capture gaps: TShark `lost_segment` / `ack_lost_segment` inside a phase's frame range => optional event attribute `gap` (schema 1.3) => phase `ambiguous` ("capture incomplete: segment(s) missing before frame N"); without a flag nothing changes | **Competitor study M3** (Zeek `missed_bytes` / `g` history letter) | - | `test_gaps.py` (8 tests) |
| DNS failure is not success: pcap `dns.flags.rcode` / Zeek `rcode_name` other than NOERROR => `failure` on the dns end edge (schema 1.4); duration kept, shown `<n> ms FAIL`, finding and summary say "lookup failed: SERVFAIL after N ms" (joined and unjoined lookups) | **Competitor study M4** (Zeek `rejected`, Arkime rcode table) | - | `test_dnsfail.py` (9 tests) |
| TCP packets captured out of order (common on Wi-Fi): a connection with such packets is read again with TShark's `tcp.reassemble_out_of_order`, and the reading that shows more messages is kept, per connection | Found on a real Windows recording, 2026-12-24 (not REA) | lab captures with packets swapped or removed | `test_disorder.py` |
| A decrypted HTTP/3 connection on which the client sent no request is named a spare connection, only when no client packet number is missing | Found on a real Windows recording, 2026-12-24 (not REA) | Chromium and Firefox lab captures cut before their first request | `test_disorder.py` |
| "How to get this number next time" hint for every unknown / ambiguous / not recorded reason and every unjoined event (`nir/hints.py`; text, Markdown, JSON, viewer); HTTPS without keys names SSLKEYLOGFILE / `--tls-keylog`, QUIC names the key log too | **Competitor study M5** (Wireshark Expert Info is the only competitor that explains) | - | `test_hints.py` (11 tests; registry check fails when a reason has no hint) |
| Requests inside HTTP/2 and HTTP/3 with a TLS key log: app and transfer per stream | Own lab findings **H1-H4** (not REA) | `evidence/lab-h2-h3/`, `evidence/lab-browser-h2-h3/` | `test_streams.py` |
| Firefox HAR read by Firefox's own rules | Own lab findings **F1-F3** (not REA) | `evidence/lab-browser-h2-h3/` | `test_streams.py` |
| Big captures divided by connection | Own design | - | `test_split.py` |
| Is the connection weak? Per-server round trip and loss from a capture (schema 1.5) | Own design | `evidence/lab-network/` | `test_network.py` |
| Connections that never opened: refused, or no reply (schema 1.6) | Competitor study N3 | - | `test_unopened.py` |
| Repeated connection failures share one line per server, port and kind (`nir/failures.py`, schema 1.7); every connection stays listed inside it | Competitor study section 7 | - | `test_unopened.py` |
| Which program made each request, or why it is unknown (schema 1.8) | Competitor study (Wireshark 5), own finding **P1** (not REA) | `evidence/lab-programs/` | `test_programs.py` (needs TShark 5 for 3 of its tests) |
| Version in the page footer; a second start opens the page that is already running | Own design | - | `test_version.py`, `test_dashboard_port.py` |
| Compressed captures (`.pcapng.gz`, `.pcapng.zst`) | TShark opens them; only the recognition is ours | - | `test_ingest.py` |
| Live check: router or beyond it | Own design | - | `test_livecheck.py` |
| Windows installer (INSTALL.bat), NIR.bat, CI on Windows + Ubuntu | Own tooling; run on a real Windows runner | `.github/workflows/tests.yml` | CI job `windows` |
| Sysmon importer: Event 3 => `tcp` end edge, Event 22 => `dns` end edge (single edges, so durations stay unknown); DNS joined to the same process's next connection by name or answer IP, marked inferred; XML / JSON / EVTX (via Windows wevtutil) | Own design, on Microsoft Q&A 753777 (established connections only) and 265713 (UtcTime caveat). Not REA-checked, not checked against a pcap yet | `fixtures/sysmon/attack_data/` (3 files from splunk/attack_data) | `test_sysmon.py` (14 tests; the EVTX test runs only on Windows) |
| Requests that did not work (schema 1.10): failed or unanswered lookups, connections cut, reset or still waiting, ICMP answers, TLS alerts, HTTP errors, unused connections, protocols that are not HTTP | Competitor study section 8, own probes | captures built packet by packet | `test_trouble.py` |
| Requests through a company proxy (HTTP CONNECT): the proxy's answer and the TLS inside are separate entries | Own design | same | `test_trouble.py::Proxy` |
| Saved data: sizes, deleting one incident for good (`nir data`, `nir delete`, the "Saved data" page) | Own design | - | `test_saved.py` |
| The viewer refuses requests addressed to another name (DNS rebinding) | Security review | - | `test_saved.py::SavedPage` |
| Mutation tests: small bugs put in on purpose, to test the tests | Own tooling | - | `tests/hard/mutate.py` |
