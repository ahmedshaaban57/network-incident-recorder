## How to read this

* **Run = one repetition** of one scenario with one client (curl x5, Chrome x3). Every run builds two fresh network
  namespaces, the userspace relay (`lab/tun_netem.py`), the servers, and captures on both TUN devices.
* **PASS** needs all checks of the run (blame, injected durations vs truth, NIR vs TShark within 1 ms, scenario-specific
  checks, see `tests/hard/lab_judge.py`). Tolerances were fixed in the code before the first full run and not changed.
* **Truth** = injected value + the TShark median of the same phase in `base`.
* NIR vs curl/HAR differences are not pass/fail checks; they are listed per phase ("NIR vs curl/HAR differences").
  Every one of them in this run is explained below.
* Ground-truth logs of the relay (every delay/drop with time and packet) are in `results/lab/<run>/relay.jsonl` (local, not committed).

## Deviations from the plan, decided before the full run

1. **Per-flow ordering.** The relay keeps the order of packets *per flow and direction*, not per whole direction. With
   per-direction ordering a delayed packet of one connection held back the SYN-ACK of Chrome's spare connection (found in
   a quick run of Chrome with `tls400`). This is closer to netem with a filter band than a single FIFO.
2. **Servers use `LAB_NODELAY=1`** (TCP_NODELAY and headers+body in one write). Without it the HTTP response waited one RTT
   behind the TLS session ticket (Nagle) and `rtt250` had app = 544 ms instead of 250 ms. NIR and TShark agreed on the 544 ms, i.e. the
   first quick run exposed a lab flaw, not a NIR bug.
3. **`combo`**: the plan says "app (largest) and both slow phases listed". NIR's rule is that the delay *starts* in the
   earliest slow phase, so the expected blame is `dns`; the checks also demand slow phases == {dns, app} and app longest.
4. **Thresholds**: `ttfb800` and `combo` run with `--threshold app=500`, the loss scenarios `dataloss`/`dataloss-rto` with app/transfer 150/50 ms
   (the injected value is below the default 1000 ms app threshold, so with defaults NIR would correctly report "no slow phase").
5. **Extra scenario `dataloss-rto`** (not in the plan): dropping the first segment of a 1 MB response gives fast retransmit, not an RTO
   (see failures). `dataloss-rto` drops the only segment of a 100-byte response, which forces a real timeout.
6. **Loss scenarios are also analysed on the server-side capture**, because a packet dropped by the relay never reaches
   the client capture: the original is invisible there and only the retransmission is seen.
7. **DNS is not delayed in `rtt250`** (rule `not_port 53`); the DNS server runs in the server namespace and is reached through the relay in all scenarios.
8. Chrome is not run for `dataloss`, `dataloss-rto`, `loss5` (large/irrelevant bodies) and `https-nokeys` (same traffic as `tls400`): listed under NOT RUN.

## Findings

**Relay overhead.** Undisturbed (`base`), the relay adds a median of about 50 us per packet (p95 <= 0.16 ms); the lab's own
phases are dns 0.75 ms, tcp 0.17 ms, app 0.95 ms (TShark medians), far below the 15 ms tolerance floor. Under bulk
load (`loss5`, 2 MB) per-packet relay latency rises to a median of about 0.7 ms (p95 1.2 ms), which is still below 15 ms.
In the `tls400`/`https-nokeys` runs the undelayed-packet p95 shows ~200 ms: those are the server's spurious retransmissions queued behind the delayed ones (see below), not relay cost.

**NIR vs TShark (same packets): no difference above 1 ms in any run where both gave a number.** The only differences are
the Chrome DNS cases below and phases where NIR is deliberately `ambiguous`/`unknown` (loss) while TShark gives a number.

**Where NIR differs from curl/HAR** (all explained):
* `dataloss`, `loss5`: NIR app is `ambiguous` and transfer `unknown` because the client capture is missing segments ("capture incomplete", schema 1.3); curl gives a number. Conservative, as designed.
* `https-nokeys`: app/transfer unknown without a key log, with the SSLKEYLOGFILE hint; curl has numbers.
* Chrome `rtt250`, `tls400`: HAR gives the used connection a DNS time of ~0 ms; NIR gives that connection dns `unknown` (see CHROME_DNS cause).
* HAR `ssl` is bogus for plain-HTTP URLs in Playwright's HAR (it showed the DNS time or the 250 ms backup delay); the lab ignores `ssl` for `http:` URLs. HAR `connect` includes `ssl` and is corrected for it.

**Lab limitations to keep in mind**
* A delay applied after the server's TCP stack (relay) is not "server think time": a 400 ms TLS delay exceeds Linux's 200 ms RTO, so
  the server retransmits its flight (TShark: `Spurious Retransmission`, Zeek `T`, Suricata `stream.pkt_spurious_retransmission`) and the
  HTTP response queues behind the delayed retransmission, which is why `tls400` curl runs show app ~200 ms. NIR does not flag these
  spurious retransmissions in the tls phase; the tls number (ClientHello to client Finished) is unaffected and correct.
* Zeek and Suricata are run offline over the same pcap (`-C`/`-k none` because TUN captures carry offload checksums) and serve as yes/no
  oracles for loss. Zeek's `t`/`T` history letters mark the retransmissions (server-side capture of `dataloss`/`dataloss-rto`, client side of
  `loss5`, and the spurious ones of `tls400`). Suricata 7.0.3 reported `stream.reassembly_seq_gap` for `dataloss` but never a retransmission
  event for `dataloss`/`dataloss-rto`, even on the server-side capture; it flagged `stream.pkt_spurious_retransmission` for `tls400`. So Suricata is a weak loss oracle here.
* Only the `tun` engine was run. The `netem` engine (`tc` on a veth pair) is untested: this kernel has no `sch_netem` (see README).

## Suspected NIR issues (not fixed here; for phase 4)

1. **Retransmission after the last edge is never noted** (`dataloss-rto`, server-side capture): the retransmitted segment arrives after
   frame `first byte == response complete`, so `_retrans_note` (`nir/adapters/pcap.py`) which only counts frames inside (request, first byte] and (first byte, response] stays silent.
2. **DNS joined to the first connection to a host** (Chrome spare connection): the request that carries the data gets dns `unknown`.
3. **Retransmitted/spurious server flights inside the TLS phase are not mentioned** (`tls400`): `_tls_events` details do not count retransmissions.
4. Chrome's ~250 ms wait for a backup connection after a lost SYN is invisible: no phase is slow, no finding.
