# 1. The concepts you need first

Read them in order. Each builds on the one before.

## The basis of the project

**Incident:** any time a service does not work as it should. For example, the payment page takes 5 seconds instead of half a second.

**Incident recorder:** like the black box of a plane. It keeps the evidence of what happened, so the reason can be studied later without guessing.

**Important in a discussion:** Stallmark does **not** record the network by itself all day. You record with a tool such as Wireshark, and Stallmark takes the file, stores it and analyses it. "Recorder" here means it keeps the evidence in order and tied to its source.

**Evidence and claim:** evidence was measured, such as "the answer arrived at 9:00:03". A claim is what someone said, such as "it is the DNS". Stallmark stores them apart and says whether the claim fits the numbers.

**Latency:** the time you wait, measured in ms. One second is 1000 ms.

**Observation is not cause:** we say **where** the time went, not **why**. "The server took 1.5 seconds" is an observation. "Because the database is slow" is a cause, and nothing in the recording proves it.

## The network

**Client and server:** the client asks (the browser), the server answers.

**IP address:** the number of a machine on the network, like a phone number. Example: `93.184.216.34`.

**Port:** the number of a door inside the machine. Many programs share one machine, each behind its own door. The web normally uses 80 and 443, DNS uses 53, and Stallmark uses 8765.

**Packet:** data on a network is cut into small pieces called packets. In Wireshark each has a **frame number**. When we say "the proof is frame 25", you can open Wireshark and go to it yourself.

**Packet capture (a pcap or pcapng file):** a recording of the packets and the time of each, like a street camera that notes when every car passed.

**UDP and TCP:** two ways to carry data. UDP sends without checking that it arrived. TCP checks, keeps order, and resends what was lost.

**Round trip (RTT):** the trip to the server and back. A server in America has a longer trip from Cairo than a server in Cairo.

## The five steps

**1. DNS:** people remember names and machines use numbers. DNS is the phone book that turns a name into a number. We measure from the question to the answer.
- **Retransmission:** if the question is lost, the computer waits a little (one second in our lab) and asks again. We count from the **first** question, because the user has been waiting since then.
- **NXDOMAIN and SERVFAIL:** error answers. The first means "no such name", the second "the DNS server has a problem". An answer arrived but it failed, so we show FAIL.

**2. TCP handshake:** before talking, both sides open a line:
1. The client sends **SYN**: "Hello?"
2. The server replies **SYN-ACK**: "Yes, I hear you."
3. The client sends **ACK**: "Good."

We measure SYN to SYN-ACK, which is one round trip.

**3. TLS handshake:** the S in HTTPS. Both sides agree on a secret key so nobody in between can read.
- It starts with **ClientHello** and ends with **Finished**. That is what we measure.
- **SNI:** the site name, written unencrypted in ClientHello. It tells us where the connection goes even when the rest is encrypted.
- **TLS key log / SSLKEYLOGFILE:** a file where the browser writes the session keys. Without it we cannot read inside HTTPS.

**4. App, or TTFB:** Time To First Byte. From sending the request to the first byte of the answer. If it is long, the server or something behind it, such as a database, is taking the time.

**5. Transfer:** from the first byte to the last. If it is long, the answer is big or the network is weak.

## Things that confuse people

**Connection reuse:** a browser can use one connection for several requests. The second has no DNS and no TCP. That is why we show `skipped`, not `0` and not `unknown`.

**HTTP, HTTP/2 and HTTP/3:** HTTP is the language of requests between browser and server. HTTP/1.1 is a road with one lane: a request goes, its answer comes, then the next. HTTP/2 sends several requests at once on one connection. HTTP/3 does the same but runs on **QUIC** instead of TCP.

**Stream:** how HTTP/2 and HTTP/3 keep many requests apart on one connection. Every request gets a number, and every piece of data carries the number of its request, like parcels from many orders in one truck, each with its order number.

**Frame (in HTTP/2):** one of those pieces. `HEADERS` starts a request or an answer, `DATA` carries the content, and a mark called `END_STREAM` says "this was the last piece". Do not mix it up with the *frame number* in Wireshark, which counts packets.

**QUIC:** runs over UDP and does connecting and encryption in one step. In Stallmark, TCP is then skipped and the handshake counts as TLS. The rest is encrypted, so it is unknown unless you also saved the keys.

**Capture gap:** packets missing from the recording itself. We then show ambiguous, because a number could be wrong.

**Clock offset:** two machines never have exactly the same time. So each duration comes from **one clock** only, and the difference between clocks is reported separately.

## The way to the internet

**Router (default gateway):** the box your Wi-Fi connects to. Everything you send to the internet passes through it first.

**ISP (internet service provider):** the company you pay for the internet. Its line starts where your router ends.

**Ping:** a tiny message that says "are you there?". The time until the answer is one round trip. Some devices are set not to answer, so silence alone proves nothing.

**Packet loss:** packets that never arrive. TCP sends them again, so a web page does not break, it gets slow.

**Weak internet has three signs:** long round trips to every server, lost packets, and round trips that keep jumping. One slow site is not one of them.

**VPN:** a tunnel that carries your traffic through another server first. It changes the way, so it can be the slow part itself.

## Words from programming

**Request ID:** a unique number per request, sent in a header called `X-Request-ID`. It lets us match two sources about the same request with confidence. A **trace ID** is the same idea in OpenTelemetry, sent in the `traceparent` header.

**Join, or correlation:** deciding that events from different places belong to the same request.

**JSON and JSONL:** a way to write data. In JSONL every line is one event.

**Schema:** the list of allowed fields and what each means. Ours is version 1.10: [SCHEMA.md](../docs/SCHEMA.md).

**SQLite:** a full database inside one file, with no server.

**Adapter, or importer:** a translator. Every tool writes its own format, and the adapter turns it into ours.

**SHA-256 (hash):** a fingerprint of a file. Change one character and the fingerprint changes. We use it to show that evidence was not altered.

**Median and p95:** the median is the middle value. p95 means 95% of the requests were faster than this number.

**Test:** code that tries the code. **CI:** a server that runs the tests on every change (GitHub Actions). **Fuzzing:** throwing broken files at the program to see if it crashes. **Oracle:** an independent tool whose answer we compare with ours.

**Git, commit and pull request:** Git keeps the history of the code. A commit is one saved picture. A PR asks to add changes after review.

**Reverse engineering:** understanding how something works by watching its behaviour or inspecting the file itself. It matters because **REA** means Reverse Engineer Anything and has [its own page](03-rea.en.md).

**MCP:** Model Context Protocol, a standard way for an AI program to talk to tools.

---

[Index](README.md) · [Next](02-technologies.en.md) · [العربي](01-concepts.ar.md)
