# 5. How the code works inside

## The whole trip in one picture

```text
your file  ->  ingest  ->  adapter  ->  importer  ->  SQLite  ->  timeline  ->  viewer / report
(pcap...)      (what is    (translate   (check and    (keep it)   (measure)     (show it)
               this?)      to events)   reject bad)
```

## 1. What kind of file is it? `nir/ingest.py`

When you drop a file, the program looks **inside** it, not at its name. A pcap, for example, starts with 4 known bytes (called magic bytes). It then keeps a copy in a folder beside the database, `incidents.db.evidence`, so the evidence is not lost.

## 2. Translation: `nir/adapters/`

Each tool has an **adapter**, a translator from that tool's format to one common format. Two example events:

```json
{"ts":"2026-12-10T09:00:00.000Z","branch":"cairo","service":"payments","request_id":"r1","phase":"dns","edge":"start"}
{"ts":"2026-12-10T09:00:00.800Z","branch":"cairo","service":"payments","request_id":"r1","phase":"dns","edge":"end"}
```

| Field | Meaning |
|---|---|
| `ts` | The time; it must include a timezone |
| `branch` | The site, such as the Cairo office |
| `service` | The service |
| `request_id` | The request's number |
| `phase` | The step: dns, tcp, tls, app or transfer |
| `edge` | `start`, `end`, or `skipped` (it did not happen) |

**Why one format?** To support a new tool we write only a translator. The rest of the program does not change.

The pcap adapter runs TShark as a separate program and reads its output one packet at a time.

### How we read inside HTTP/2 and HTTP/3: `pcap_streams.py`

1. **The browser saves its keys.** While you record, it writes the secret of every connection to a file (`SSLKEYLOGFILE`). We break nothing: the browser itself gives us the key to its own conversation.
2. **TShark decrypts.** We give it the recording and the key file. Now it shows the frames inside each packet, and the stream number of each frame.
3. **We follow each stream alone.** For every request we look for three moments:
   - **the request was sent:** the last piece of the request;
   - **the first byte of the answer:** the first `HEADERS` frame the server sent on that stream. A short "wait, more is coming" message (a 1xx code) does not count;
   - **the answer is complete:** in HTTP/2, the frame marked `END_STREAM`.
4. **We subtract.** The first two give "Waiting for the server", the last two give "Downloading the answer".

**HTTP/3 is harder**, because it runs over UDP, where packets may arrive in any order or twice. So the last packet to *arrive* is not always the last piece. Every piece says which bytes it carries, like page numbers. We collect the pages, and the answer is complete at the packet that fills the last hole.

**No keys?** Then TShark sees no frames, we find no requests, and those steps stay `unknown`.

**How did we check it?** We wrote servers that wait on purpose, and recorded curl, Firefox and Chromium against them:

| We added | HTTP/2 measured | HTTP/3 measured (its line had 50 ms added) |
|---|---|---|
| 800 ms before the answer | 804 ms | 854 ms |
| 700 ms in the middle of the download | 703 ms | 709 ms |
| 600 ms, with two other requests on the same connection | 601 ms | 656 ms |

### How we read very big captures: `pcap_split.py`

TShark remembers a little about every packet it reads, so a big enough file fills the memory. Cutting the file by size would cut conversations in half: the request in one part and its answer in the next.

So we cut by **conversation**. The two addresses and two ports of a packet decide its part, and they are the same in both directions. That way:

- a connection is always whole, in one part;
- every packet is in exactly one part, so nothing is lost or counted twice;
- several TSharks read the parts side by side, and we put the original packet and connection numbers back.

**How did we check it?** We read each test capture whole and then in parts, and compared the full results: they were identical, also for captures cut short, out of order, starting in the middle of a connection, or with packets broken into fragments.

**We also divide to be faster.** TShark uses one processor core. So for a capture of more than 20,000 packets we start up to four TSharks at once, each on its own part. A file of 164,000 packets went from 23 seconds to 15, with exactly the same result. Here all UDP stays in one part, because an HTTP/3 connection may change its address on the way.

**And we read TShark while it is still talking.** It used to write its output to a temporary file, six times bigger than the capture, before we read it. Now there is no such file.

### And when the request did not work? `pcap_broken.py`

This file looks for what did **not** finish:

- **A name without an address:** it takes the error code from the DNS answer. Without an answer, the question must have been asked more than once.
- **No way there:** a router's ICMP message quotes the start of the packet that could not be delivered, so we know which connection it is about.
- **Cut off:** an RST or FIN packet before the answer, and we note who sent it.
- **Still waiting:** no answer and no cut up to the last packet. We write "at least" that long.

`trouble.py` turns each into three sentences: what the recording shows, what it means, and what to check first.

**An important rule:** if packets of the connection are missing, we never say "it did not answer". Maybe it did, and the recording missed it.

### And a proxy?

The browser sends the proxy a request called `CONNECT`, meaning "open the way to this site for me". Then it talks to the site inside the same connection. We show two entries: the `CONNECT` (its time belongs to the proxy) and what is inside. We do not divide the proxy's time into network and server, because that division would not be true.

## 3. Checking: `nir/schema.py` and `nir/importer.py`

- A time without a timezone? **Rejected.** We do not guess.
- A broken line? Stored in the rejects table with the reason.
- A repeated event? Set aside so it cannot spoil the calculation.

## 4. Storage: `nir/store.py`

Six SQLite tables: `sources` (files), `events`, `duplicates`, `rejects`, `claims` (what people said during the incident), and `networks` (how the connection to each server behaved). Each event keeps its original line and line number, and each file its SHA-256.

## 5. Measuring: `nir/timeline.py`

This is the heart of the program.

**a. Joining events to a request, in this order:**
1. It has a `request_id`? Joined.
2. It has a connection number (`conn_id`) that belongs to only one request? Joined.
3. The connection carried several requests? **Not joined**; reported as unclear.
4. No number at all? **Not joined**, but we list what was close in time so that you can judge.

A DNS question in a packet has no request number. It is joined by name and order only when there is a single possibility, and it is marked `~`.

**b. The sum:** end minus start. In the example above: 0.800 − 0.000 = **800 ms**.

**c. The status:**

| Status | Meaning |
|---|---|
| `observed` | We saw both the start and the end |
| `unknown` | One is missing, so no number |
| `ambiguous` | The evidence conflicts or has missing packets |
| `not performed` (shown as `skipped`) | The step did not happen |
| `not recorded` (shown as `-`) | No source records this step |

**d. Slow or not?** Default limits: DNS 100, TCP 100, TLS 200, server 1000, download 1000 ms. These are our choices, and `--threshold` changes them.

**e. Two sources, two numbers?** The pcap leads, because it saw the network itself. If they differ by more than both 5 ms and 10%, the number is marked `!`.

**f. Is the internet itself weak?** `nir/adapters/pcap_network.py` counts, for each server, the shortest round trip and how much data was sent again. `nir/network.py` decides. Every packet shares the first part of the way, so one server that answers quickly proves that part was fine. We say "weak" only with at least 3 outside servers, when all of them are over 100 ms away, or when at least half of them lose data (2% or more in total), or when their round trips keep jumping.

**g. The network or the server?** `nir/waiting.py` divides the wait for the server. Travel is the first round trip of the same connection (SYN to SYN-ACK), and the rest is the server's work. The server also sends a small "received" packet (an ACK) for the request. Travel cannot have taken longer than that, so if it came late we show a range. If a packet was sent again, we show no numbers. In our lab the server waited 400 ms behind a 120 ms line: we said about 120 and 401 ms. We also tested where it goes wrong: when the answer itself is lost or slowed on its way back, the server gets the blame, and the page says this can happen.

## The live check: `nir/livecheck.py`

1. Ask the system for the router's address.
2. For about 12 seconds, send a ping to the router and to three public servers in the same rounds, 30 times.
3. Everything outside passes through the router, so subtract the router's time and losses from theirs. What is left happened **beyond** the router.
4. Decide: router slow or losing pings, beyond it slow, both, or neither. If something ignores pings, open a TCP connection to it instead. If that fails too, say "cannot tell".

We tested the decision on 13 made-up networks where we knew the answer: a slow router, a slow provider, both, blocked pings, a dead line and more. All 13 were right. These ran on Linux.

## 6. Plain words: `nir/gui.py` and `nir/hints.py`

`gui.py` turns numbers into a sentence. `hints.py` says, for each missing number, how to record it next time.

## 7. The page: `nir/web.py`, `nir/ui.py` and `nir/static/`

- `web.py` is a small server from Python's own library. It listens on `127.0.0.1`, which means your computer only.
- `ui.py` draws the page, `app.css` holds the colours, `app.js` the interaction.
- `brand.py` holds the name, so it changes in one place.
- `version.py` reads the latest commit from the folder; the page shows it at the bottom.
- `compare.py` compares two days. For each step it takes the **median** of each day. A step counts as slower only when its median grew by at least 20 ms **and** 20%, because small differences are normal.
- `i18n.py` and `arabic.py` are the Arabic page. **i18n** is short for *internationalization* (18 letters between i and n): making one program speak several languages. The code keeps the English sentence, `arabic.py` is a dictionary from it to Arabic, and `tr("...")` picks one. A test fails if any sentence has no translation.
- `examples.py` is the page of ready examples. Their files are in `fixtures/examples/`.
- `saved.py` works out what is saved and deletes it; `savedui.py` draws its page. It deletes only folders that the program made itself, and then runs `VACUUM`: without that, the deleted text stays inside the database file.
- The chosen language is kept in a **cookie**: a small note the browser stores and sends back with each page.
- **RTL** (right to left): Arabic pages are mirrored, but time charts and numbers still run left to right.

**Safety:** text from your files is escaped, so it cannot run as code. A **CSP** rule lets the browser run only the program's own scripts. Uploads need a secret token, so another website cannot upload something behind your back. Every request must be addressed to this computer (the `Host` header), so a hostile site cannot read the page with the DNS rebinding trick.

## 8. Tests: `tests/`

- **469** normal tests.
- `tests/hard/` holds the 3009 hard cases, and `mutate.py`, which puts bugs in on purpose.
- The main idea is the **known answer**: we delay the server by 1500 ms ourselves, then see what the program says.

---

[Previous](04-story.en.md) · [Index](README.md) · [Next](06-questions.en.md) · [العربي](05-how-the-code-works.ar.md)
