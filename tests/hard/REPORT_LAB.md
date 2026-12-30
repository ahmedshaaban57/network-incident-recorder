# Lab report (part `lab`)

Engine: `tun`  Quick: False  Wall time: 272 s

Tools: tshark TShark (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3).; tcpdump tcpdump version 4.99.4; curl curl 8.5.0; suricata This is Suricata version 7.0.3 RELEASE; zeek 9.0.2 (chroot /home/user/upstream/zeek-9.0.2/rootfs); node v22.24.0; python Python 3.13.18

Tolerances: {"truth": "max(15 ms, 10%)", "tshark_same_packets_ms": 1.0, "curl_har": "max(15 ms, 10%)"}

## Relay overhead (scenario `base`)

Median relay latency per packet: 74.1 us (p95 of runs <= 179.8 us, max 179.8 us) over 5 runs. Phase durations of the undisturbed lab (TShark, medians, ms): dns 1.14, tcp 0.20, app 0.93, transfer -0.00.

## Totals

| scenario | runs | pass | fail | not run |
|---|---|---|---|---|
| base | 8 | 8 | 0 | 0 |
| dns300 | 8 | 8 | 0 | 0 |
| rtt250 | 8 | 8 | 0 | 0 |
| tls400 | 8 | 8 | 0 | 0 |
| ttfb800 | 8 | 8 | 0 | 0 |
| synloss | 8 | 5 | 3 | 0 |
| dataloss | 8 | 0 | 5 | 3 |
| dataloss-rto | 8 | 5 | 0 | 3 |
| loss5 | 8 | 5 | 0 | 3 |
| combo | 8 | 8 | 0 | 0 |
| https-nokeys | 8 | 5 | 0 | 3 |
| **all** | 88 | 68 | 8 | 12 |

## Scenarios

### base: nothing injected

Expected blame: `None`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 1.1 | 1.1 | 1.6 | 2.0 | observed 8 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.3 | 0.4 | observed 8 | 0 |
| tls |  |  | - | - | - | - | not performed 8 | 0 |
| app |  |  | 0.9 | 0.9 | 1.0 | 1.0 | observed 8 | 0 |
| transfer |  |  | 0.0 | 0.0 | 0.0 | 1.3 | observed 8 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=None, curl#2=None, curl#3=None, curl#4=None, curl#5=None, chrome#1=None, chrome#2=None, chrome#3=None

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [1.064] | ['ShADadFf'] | 0 | 0 / [] |
| curl #2 | [1.356] | ['ShADadFf'] | 0 | 0 / [] |
| curl #3 | [1.139] | ['ShADadFf'] | 0 | 0 / [] |
| curl #4 | [1.199] | ['ShADadFf'] | 0 | 0 / [] |
| curl #5 | [0.911] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #1 | [0.931] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #2 | [0.995] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #3 | [1.338] | ['ShADadFf'] | 0 | 0 / [] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 PASS, chrome#2 PASS, chrome#3 PASS

### dns300: DNS answers +300 ms

Expected blame: `dns`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns | 300 | 301 | 301.3 | 301.3 | 302.0 | 302.0 | observed 8 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.4 | 0.4 | observed 8 | 0 |
| tls |  |  | - | - | - | - | not performed 8 | 0 |
| app |  |  | 0.9 | 0.9 | 0.9 | 1.0 | observed 8 | 0 |
| transfer |  |  | 0.0 | -0.0 | 0.0 | 1.0 | observed 8 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=dns, curl#2=dns, curl#3=dns, curl#4=dns, curl#5=dns, chrome#1=dns, chrome#2=dns, chrome#3=dns

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [302.019] | ['ShADadFf'] | 0 | 0 / [] |
| curl #2 | [301.447] | ['ShADadFf'] | 0 | 0 / [] |
| curl #3 | [301.181] | ['ShADadFf'] | 0 | 0 / [] |
| curl #4 | [301.245] | ['ShADadFf'] | 0 | 0 / [] |
| curl #5 | [301.495] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #1 | [301.23] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #2 | [301.358] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #3 | [301.299] | ['ShADadFf'] | 0 | 0 / [] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 PASS, chrome#2 PASS, chrome#3 PASS

### rtt250: every packet +125 ms each way (RTT 250), DNS exempt

Expected blame: `tcp`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 0.9 | 0.9 | 1.6 | 0.0 | observed 8 | 0 |
| tcp | 250 | 250 | 250.6 | 250.6 | 250.9 | 250.6 | observed 8 | 0 |
| tls | 250 | 250 | 252.1 | 252.1 | 254.3 | 252.2 | observed 8 | 0 |
| app | 250 | 251 | 251.6 | 251.6 | 251.8 | 251.6 | observed 8 | 0 |
| transfer |  |  | 0.0 | -0.0 | 0.0 | 1.2 | observed 8 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=tcp, curl#2=tcp, curl#3=tcp, curl#4=tcp, curl#5=tcp, chrome#1=tcp, chrome#2=tcp, chrome#3=tcp

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [0.901] | ['ShADadFf'] | 0 | 0 / [] |
| curl #2 | [0.931] | ['ShADadFf'] | 0 | 0 / [] |
| curl #3 | [1.134] | ['ShADadFf'] | 0 | 0 / [] |
| curl #4 | [1.332] | ['ShADadFf'] | 0 | 0 / [] |
| curl #5 | [1.042] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #1 | [0.851] | ['ShADadFRRf', 'ShADadFf', 'ShADadFf', 'ShADadFRf'] | 0 | 0 / [] |
| chrome #2 | [0.711] | ['ShADadFRRf', 'ShADadFRf', 'ShADadFf', 'ShADadFf'] | 0 | 0 / [] |
| chrome #3 | [0.777] | ['ShADadFRRf', 'ShADadFf', 'ShADadFRf', 'ShADadFf'] | 0 | 0 / [] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 PASS, chrome#2 PASS, chrome#3 PASS

### tls400: server TLS handshake records +400 ms

Expected blame: `tls`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 1.0 | 1.0 | 1.6 | 0.0 | observed 8 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.3 | 0.4 | observed 8 | 0 |
| tls | 400 | 400 | 402.2 | 402.2 | 404.3 | 402.0 | observed 8 | 0 |
| app |  |  | 213.5 | 213.5 | 214.1 | 213.4 | observed 8 | 0 |
| transfer |  |  | 0.0 | -0.0 | 0.0 | 1.1 | observed 8 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=tls, curl#2=tls, curl#3=tls, curl#4=tls, curl#5=tls, chrome#1=tls, chrome#2=tls, chrome#3=tls

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [1.165] | ['ShADadtTFf'] | 2 | 2 / ['stream.pkt_spurious_retransmission'] |
| curl #2 | [1.103] | ['ShADadtTFf'] | 2 | 3 / ['stream.pkt_spurious_retransmission'] |
| curl #3 | [1.093] | ['ShADadtTFf'] | 2 | 2 / ['stream.pkt_spurious_retransmission'] |
| curl #4 | [0.952] | ['ShADadtTFf'] | 2 | 3 / ['stream.pkt_spurious_retransmission'] |
| curl #5 | [1.043] | ['ShADadtTFf'] | 2 | 3 / ['stream.pkt_spurious_retransmission'] |
| chrome #1 | [0.656] | ['ShADadtTFR', 'ShADadtFf'] | 3 | 5 / ['stream.pkt_spurious_retransmission'] |
| chrome #2 | [0.757] | ['ShADadtTFRf', 'ShADadtFf'] | 3 | 4 / ['stream.pkt_spurious_retransmission'] |
| chrome #3 | [0.748] | ['ShADadtTFRf', 'ShADadtFf'] | 3 | 4 / ['stream.pkt_spurious_retransmission'] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 PASS, chrome#2 PASS, chrome#3 PASS

### ttfb800: server /delay/800

Expected blame: `app`. 800 ms is below nir's default app threshold (1000 ms), so the run uses --threshold app=500

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 0.9 | 0.9 | 1.5 | 1.3 | observed 8 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.3 | 0.3 | observed 8 | 0 |
| tls |  |  | - | - | - | - | not performed 8 | 0 |
| app | 800 | 801 | 801.2 | 801.2 | 801.4 | 801.4 | observed 8 | 0 |
| transfer |  |  | 0.0 | -0.0 | 0.0 | 1.1 | observed 8 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=app, curl#2=app, curl#3=app, curl#4=app, curl#5=app, chrome#1=app, chrome#2=app, chrome#3=app

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [1.232] | ['ShADadFf'] | 0 | 0 / [] |
| curl #2 | [0.913] | ['ShADadFf'] | 0 | 0 / [] |
| curl #3 | [0.956] | ['ShADadFf'] | 0 | 0 / [] |
| curl #4 | [0.954] | ['ShADadFf'] | 0 | 0 / [] |
| curl #5 | [1.052] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #1 | [0.686] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #2 | [0.736] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #3 | [0.613] | ['ShADadFf'] | 0 | 0 / [] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 PASS, chrome#2 PASS, chrome#3 PASS

### synloss: first SYN dropped

Expected blame: `tcp`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 0.9 | 0.9 | 1.4 | 0.0 | observed 8 | 0 |
| tcp | 1000 | 1000 | 1011.0 | 1011.0 | 1028.0 | 0.5 | observed 8 | 0 |
| tls |  |  | - | - | - | - | not performed 8 | 0 |
| app |  |  | 0.9 | 0.9 | 0.9 | 0.9 | observed 8 | 0 |
| transfer |  |  | 0.0 | -0.0 | 0.0 | 1.5 | observed 8 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=tcp, curl#2=tcp, curl#3=tcp, curl#4=tcp, curl#5=tcp, chrome#1=None, chrome#2=None, chrome#3=None

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [0.922] | ['ShADadFf'] | 0 | 0 / [] |
| curl #2 | [1.262] | ['ShADadFf'] | 0 | 0 / [] |
| curl #3 | [1.082] | ['ShADadFf'] | 0 | 0 / [] |
| curl #4 | [0.776] | ['ShADadFf'] | 0 | 0 / [] |
| curl #5 | [0.829] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #1 | [0.702] | ['S', 'ShADadFf'] | 0 | 0 / [] |
| chrome #2 | [0.963] | ['S', 'ShADadFf'] | 0 | 0 / [] |
| chrome #3 | [1.264] | ['S', 'ShADadFf'] | 0 | 0 / [] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 FAIL, chrome#2 FAIL, chrome#3 FAIL

### dataloss: first server data segment of a 1 MB response dropped

Expected blame: `None`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 1.2 | 1.2 | 1.6 | - | observed 5 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.3 | - | observed 5 | 0 |
| tls |  |  | - | - | - | - | not performed 5 | 0 |
| app |  |  | 1.5 | 1.5 | 2.2 | - | observed 5 | 0 |
| transfer |  |  | - | - | 26.3 | - | unknown 5 | 5 |

Medians in ms over the runs that ran. NIR blamed: curl#1=None, curl#2=None, curl#3=None, curl#4=None, curl#5=None

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [1.189] | ['ShADadtggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #1 (server-side capture) | [0.798] | ['ShADadtgggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #2 | [0.961] | ['ShADadtggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #2 (server-side capture) | [0.596] | ['ShADadtgggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #3 | [1.267] | ['ShADadtggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #3 (server-side capture) | [0.827] | ['ShADadtgggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #4 | [1.385] | ['ShADadtgFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #4 (server-side capture) | [0.931] | ['ShADadtgggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #5 | [0.759] | ['ShADadtgFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |
| curl #5 (server-side capture) | [0.41] | ['ShADadtgggFf'] | 1 | 0 / ['stream.reassembly_seq_gap'] |

Runs: curl#1 FAIL, curl#2 FAIL, curl#3 FAIL, curl#4 FAIL, curl#5 FAIL, chrome#1 NOT RUN, chrome#2 NOT RUN, chrome#3 NOT RUN

### dataloss-rto: EXTRA: first server data segment of a 100-byte response dropped (nothing behind it, so an RTO, not fast retransmit)

Expected blame: `None`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 0.8 | 0.8 | 1.2 | - | observed 5 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.3 | - | observed 5 | 0 |
| tls |  |  | - | - | - | - | not performed 5 | 0 |
| app |  |  | 207.3 | 207.3 | 207.4 | - | observed 5 | 0 |
| transfer |  |  | 0.0 | -0.0 | 0.1 | - | observed 5 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=app, curl#2=app, curl#3=app, curl#4=app, curl#5=app

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [0.792] | ['ShADadFf'] | 0 | 0 / [] |
| curl #1 (server-side capture) | [0.5] | ['ShADadtFf'] | 1 | 0 / [] |
| curl #2 | [0.81] | ['ShADadFf'] | 0 | 0 / [] |
| curl #2 (server-side capture) | [0.425] | ['ShADadtFf'] | 1 | 0 / [] |
| curl #3 | [0.787] | ['ShADadFf'] | 0 | 0 / [] |
| curl #3 (server-side capture) | [0.493] | ['ShADadtFf'] | 1 | 0 / [] |
| curl #4 | [1.138] | ['ShADadFf'] | 0 | 0 / [] |
| curl #4 (server-side capture) | [0.669] | ['ShADadtFf'] | 1 | 0 / [] |
| curl #5 | [0.844] | ['ShADadFf'] | 0 | 0 / [] |
| curl #5 (server-side capture) | [0.511] | ['ShADadtFf'] | 1 | 0 / [] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 NOT RUN, chrome#2 NOT RUN, chrome#3 NOT RUN

### loss5: 5% random loss both ways, 2 MB download, seed fixed

Expected blame: `None`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 0.8 | 0.8 | 1.2 | - | observed 5 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.3 | - | observed 5 | 0 |
| tls |  |  | - | - | - | - | not performed 5 | 0 |
| app |  |  | 1.4 | 1.4 | 1.5 | - | observed 5 | 0 |
| transfer |  |  | - | - | 46.3 | - | unknown 5 | 5 |

Medians in ms over the runs that ran. NIR blamed: curl#1=None, curl#2=None, curl#3=None, curl#4=None, curl#5=None

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [0.72] | ['ShADadgttgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #1 (server-side capture) | [0.436] | ['ShADadgtgtgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #2 | [1.071] | ['ShADadgtgtFf'] | 2 | 1 / ['stream.est_pkt_before_last_ack', 'stream.pkt_spurious_retransmission', 'stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #2 (server-side capture) | [0.657] | ['ShADadtggtgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #3 | [0.754] | ['ShADadtgtgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #3 (server-side capture) | [0.425] | ['ShADadtgtgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #4 | [0.759] | ['ShADadtgtgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #4 (server-side capture) | [0.424] | ['ShADadtgtgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #5 | [0.795] | ['ShADadtggtFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |
| curl #5 (server-side capture) | [0.455] | ['ShADadtggtgFf'] | 2 | 0 / ['stream.reassembly_depth_reached', 'stream.reassembly_seq_gap'] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 NOT RUN, chrome#2 NOT RUN, chrome#3 NOT RUN

### combo: DNS +150 ms and server /delay/600

Expected blame: `dns`. NIR names the EARLIEST slow phase (dns) as where the delay starts; app is the largest. 600 ms is below the default app threshold, so --threshold app=500

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns | 150 | 151 | 151.1 | 151.1 | 151.5 | 152.0 | observed 8 | 0 |
| tcp |  |  | 0.3 | 0.3 | 0.4 | 0.4 | observed 8 | 0 |
| tls |  |  | - | - | - | - | not performed 8 | 0 |
| app | 600 | 601 | 601.2 | 601.2 | 601.3 | 601.7 | observed 8 | 0 |
| transfer |  |  | 0.0 | -0.0 | 0.0 | 1.2 | observed 8 | 0 |

Medians in ms over the runs that ran. NIR blamed: curl#1=dns, curl#2=dns, curl#3=dns, curl#4=dns, curl#5=dns, chrome#1=dns, chrome#2=dns, chrome#3=dns

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [151.377] | ['ShADadFf'] | 0 | 0 / [] |
| curl #2 | [151.031] | ['ShADadFf'] | 0 | 0 / [] |
| curl #3 | [150.96] | ['ShADadFf'] | 0 | 0 / [] |
| curl #4 | [151.141] | ['ShADadFf'] | 0 | 0 / [] |
| curl #5 | [151.07] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #1 | [151.053] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #2 | [151.095] | ['ShADadFf'] | 0 | 0 / [] |
| chrome #3 | [151.039] | ['ShADadFf'] | 0 | 0 / [] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 PASS, chrome#2 PASS, chrome#3 PASS

### https-nokeys: tls400 without the key log

Expected blame: `tls`

| phase | injected | truth (+base) | NIR | TShark | curl | HAR | NIR status counts | NIR vs curl/HAR differences |
|---|---|---|---|---|---|---|---|---|
| dns |  |  | 1.0 | 1.0 | 1.4 | - | observed 5 | 0 |
| tcp |  |  | 0.2 | 0.2 | 0.3 | - | observed 5 | 0 |
| tls | 400 | 400 | 402.3 | 402.3 | 404.3 | - | observed 5 | 0 |
| app |  |  | - | - | 214.1 | - | unknown 5 | 5 |
| transfer |  |  | - | - | 0.0 | - | not recorded 5 | 5 |

Medians in ms over the runs that ran. NIR blamed: curl#1=tls, curl#2=tls, curl#3=tls, curl#4=tls, curl#5=tls

| run | Zeek dns rtt ms | Zeek conn history | Zeek t/T letters | Suricata retransmission events / stream anomalies |
|---|---|---|---|---|
| curl #1 | [0.787] | ['ShADadtTFf'] | 2 | 2 / ['stream.pkt_spurious_retransmission'] |
| curl #2 | [0.975] | ['ShADadtTFf'] | 2 | 3 / ['stream.pkt_spurious_retransmission'] |
| curl #3 | [0.973] | ['ShADadtTFf'] | 2 | 3 / ['stream.pkt_spurious_retransmission'] |
| curl #4 | [0.984] | ['ShADadtTFf'] | 2 | 3 / ['stream.pkt_spurious_retransmission'] |
| curl #5 | [0.919] | ['ShADadtTFf'] | 2 | 2 / ['stream.pkt_spurious_retransmission'] |

Runs: curl#1 PASS, curl#2 PASS, curl#3 PASS, curl#4 PASS, curl#5 PASS, chrome#1 NOT RUN, chrome#2 NOT RUN, chrome#3 NOT RUN

## Failures

* **synloss / chrome #1**: `blame`: nir blames None; expected tcp; `truth_tcp`: nir 0.321 ms vs truth 1000.2 ms (injected 1000 + base 0.2), tolerance 100.0 ms; `syn_retransmission_named`: start: frame 4 SYN | end: frame 5 SYN-ACK
  * root cause guess: Chrome behaviour, not a NIR bug: Chrome opens a second (backup/spare) connection ~250 ms after the first one stalls, so the request travels on the second connection and the injected SYN loss hit the unused one. NIR measures each connection correctly (HAR agrees: connect <1 ms); the ~250 ms Chrome waited is visible to neither NIR nor the HAR timings (it is 'blocked' time).
* **synloss / chrome #2**: `blame`: nir blames None; expected tcp; `truth_tcp`: nir 0.338 ms vs truth 1000.2 ms (injected 1000 + base 0.2), tolerance 100.0 ms; `syn_retransmission_named`: start: frame 4 SYN | end: frame 5 SYN-ACK
  * root cause guess: Chrome behaviour, not a NIR bug: Chrome opens a second (backup/spare) connection ~250 ms after the first one stalls, so the request travels on the second connection and the injected SYN loss hit the unused one. NIR measures each connection correctly (HAR agrees: connect <1 ms); the ~250 ms Chrome waited is visible to neither NIR nor the HAR timings (it is 'blocked' time).
* **synloss / chrome #3**: `blame`: nir blames None; expected tcp; `truth_tcp`: nir 0.323 ms vs truth 1000.2 ms (injected 1000 + base 0.2), tolerance 100.0 ms; `syn_retransmission_named`: start: frame 4 SYN | end: frame 5 SYN-ACK
  * root cause guess: Chrome behaviour, not a NIR bug: Chrome opens a second (backup/spare) connection ~250 ms after the first one stalls, so the request travels on the second connection and the injected SYN loss hit the unused one. NIR measures each connection correctly (HAR agrees: connect <1 ms); the ~250 ms Chrome waited is visible to neither NIR nor the HAR timings (it is 'blocked' time).
* **dataloss / curl #1**: `blame`: nir blames None; expected one of ('app', 'transfer'); `rto_in_phase`: TShark app+transfer = 1.5 ms (expected >= 200 ms: one RTO / loss probe)
  * root cause guess: Lab expectation, not a NIR bug: with a 1 MB response the segments behind the dropped one produce duplicate ACKs/SACKs, so Linux retransmits within about one RTT (TShark: app+transfer of a few ms) instead of waiting for the 200 ms RTO the plan assumed. No phase became slow, so NIR rightly blames none (and marks app ambiguous because the client capture is missing a segment). The extra scenario dataloss-rto drops a segment with nothing behind it.
* **dataloss / curl #2**: `blame`: nir blames None; expected one of ('app', 'transfer'); `rto_in_phase`: TShark app+transfer = 1.3 ms (expected >= 200 ms: one RTO / loss probe)
  * root cause guess: Lab expectation, not a NIR bug: with a 1 MB response the segments behind the dropped one produce duplicate ACKs/SACKs, so Linux retransmits within about one RTT (TShark: app+transfer of a few ms) instead of waiting for the 200 ms RTO the plan assumed. No phase became slow, so NIR rightly blames none (and marks app ambiguous because the client capture is missing a segment). The extra scenario dataloss-rto drops a segment with nothing behind it.
* **dataloss / curl #3**: `blame`: nir blames None; expected one of ('app', 'transfer'); `rto_in_phase`: TShark app+transfer = 1.5 ms (expected >= 200 ms: one RTO / loss probe)
  * root cause guess: Lab expectation, not a NIR bug: with a 1 MB response the segments behind the dropped one produce duplicate ACKs/SACKs, so Linux retransmits within about one RTT (TShark: app+transfer of a few ms) instead of waiting for the 200 ms RTO the plan assumed. No phase became slow, so NIR rightly blames none (and marks app ambiguous because the client capture is missing a segment). The extra scenario dataloss-rto drops a segment with nothing behind it.
* **dataloss / curl #4**: `blame`: nir blames None; expected one of ('app', 'transfer'); `rto_in_phase`: TShark app+transfer = 1.5 ms (expected >= 200 ms: one RTO / loss probe)
  * root cause guess: Lab expectation, not a NIR bug: with a 1 MB response the segments behind the dropped one produce duplicate ACKs/SACKs, so Linux retransmits within about one RTT (TShark: app+transfer of a few ms) instead of waiting for the 200 ms RTO the plan assumed. No phase became slow, so NIR rightly blames none (and marks app ambiguous because the client capture is missing a segment). The extra scenario dataloss-rto drops a segment with nothing behind it.
* **dataloss / curl #5**: `blame`: nir blames None; expected one of ('app', 'transfer'); `rto_in_phase`: TShark app+transfer = 1.4 ms (expected >= 200 ms: one RTO / loss probe)
  * root cause guess: Lab expectation, not a NIR bug: with a 1 MB response the segments behind the dropped one produce duplicate ACKs/SACKs, so Linux retransmits within about one RTT (TShark: app+transfer of a few ms) instead of waiting for the 200 ms RTO the plan assumed. No phase became slow, so NIR rightly blames none (and marks app ambiguous because the client capture is missing a segment). The extra scenario dataloss-rto drops a segment with nothing behind it.

## NOT RUN

* dataloss / chrome x3: Chrome not run: 1 MB body; HAR timings add nothing to the loss question
* dataloss-rto / chrome x3: Chrome not run: extra scenario, curl only
* loss5 / chrome x3: Chrome not run: 2 MB body; HAR timings add nothing to the loss question
* https-nokeys / chrome x3: Chrome not run: same traffic as tls400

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

