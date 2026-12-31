# 6. Questions you may get in a discussion

Try to answer aloud first, then read the answer.

## About the idea

**What does the project do, in one sentence?**
It takes network recordings of a slow request and tells you which step was late, by how much, and with what evidence.

**What is an incident recorder?**
An incident is a problem that happened, such as "the site was slow at 9". A recorder keeps and organises the evidence. It is like an aircraft's black box: it does not prevent the problem, it helps you understand it afterwards.

**Does it record by itself?**
No. You bring a file recorded with a program such as Wireshark. A part that records all the time is not built yet.

**Why not just use Wireshark?**
Wireshark shows every packet and you do the searching. Stallmark uses Wireshark's engine (TShark) and adds a one-sentence answer, joins different sources, and says "unknown" when evidence is missing. To study one particular packet, Wireshark is better.

**What is special about it?**
Honesty. When it does not know, it says `unknown` and tells you what to record next time. Every number leads back to its line or packet.

## About networks

**What are the steps of a request?**
DNS (find the address), TCP (open a connection), TLS (encrypt), wait for the server, download the answer.

**If TCP is slow, is the server slow?**
Usually not. TCP needs one round trip, so slowness normally means a long path, congestion or a lost packet.

**How do you split network travel from the server's work?**
The first round trip on the connection tells how long the way is. We take that from the wait, and the rest is the server's. It is an estimate, because the way can change, so the page calls it one and gives a range or no number when the evidence is weak.

**The server took 1500 ms. Is the database the cause?**
The program does not say. It tells you **where** the time went, not **why**. You need server logs or OpenTelemetry for the cause.

**How do you read HTTPS if it is encrypted?**
The handshake's timing is visible without decryption. The content needs a key file that you record on your own computer (SSLKEYLOGFILE). We break no encryption.

**How do you read requests inside HTTP/2 and HTTP/3?**
Both send many requests on one connection, and each has a stream number. With the browser's key file, TShark decrypts the packets, and we follow each stream alone: request sent, first byte, last byte. [In detail](05-how-the-code-works.en.md).

**Why does HTTP/3 have `unknown` steps?**
Because there was no key file. HTTP/3 runs on QUIC, where almost everything is encrypted, so without keys we time only the handshake.

**Can someone use this to spy on others?**
Not on HTTPS content. The keys exist only in the browser that made the connection, and it writes them only when its own user asks. That is also why the key file must stay private.

**How does the program know whether it is the router or the internet provider?**
It pings the router and three outside servers in the same seconds. Everything outside passes through the router. If the router is quick and all the others are slow, the extra time is beyond the router. We say "usually the provider", not "certainly", because we cannot see inside its network.

**Why three outside servers?**
One could have its own trouble. If even one answers well, the line works.

## About the design

**Why Python? Isn't it slow?**
It is easy to read and runs everywhere. TShark does the heavy packet work. The cost shows on recordings with a huge number of requests: a 1 GB recording of large downloads needed about 0.5 GB of memory, but 427 MB of very small packets (4 million packets, more than 300,000 requests) needed about 4 GB.

**Why no external libraries?**
Easier installation, fewer problems, and no unknown code arriving with the program.

**Why SQLite?**
One user, one file. With many users at once we would need something like PostgreSQL.

**Why not estimate a missing number?**
A wrong number is worse than none. A team could lose a day looking in the wrong place.

**What if two machines' clocks differ?**
Each source is measured on its own clock. We subtract a start and an end from the same source, and report the offset between sources.

**Where is my data sent?**
Nowhere. The server is on `127.0.0.1` and everything stays in files on your computer. The live internet check sends pings to the router and three public servers, only when you press its button, and nothing from your files is in them.

**What is the licence, and why?**
MIT. Anyone may use and change the code, even commercially, if they keep the copyright line and licence text. There is no warranty. TShark is GPL, but we run it as a separate program and do not ship it. [Full explanation](07-license.en.md).

## About testing

**How do you know the numbers are right?**
Three ways: a lab where we delay a step ourselves, so we know the answer; comparison with other tools such as TShark and Zeek; and deleting part of the evidence to check that it says `unknown`.

**Did every test pass?**
None of the 469 normal tests failed; one was skipped because it needs Windows. On a Windows laptop (version 0.4.0, then 459 tests): 457 passed, 2 were skipped. On a clean Windows 11: 468 passed, 1 was skipped. Of the 3009 hard cases, 2965 passed, 8 failed and 36 were not run. The 8 have known reasons: 3 are the browser's own behaviour and 5 are a wrong expectation in our lab. None of them gave a wrong number.

**What is fuzzing?**
Giving the program random broken files to see whether it crashes. We used 2,200.

**Why don't the GitHub tests run automatically?**
They are set to manual. Tests run on the development machine, and anyone can start them from the Actions page.

## About AI and REA

**Did you write the code?**
Tell the truth: "I set the problem, the requirements and the decisions, and I tested it. Claude wrote the code and tests." The commits say so, and anyone can see them.

**Then what do you understand?**
Explain the trip: file, translation to events, storage, joining, subtracting, answer. Open `nir/timeline.py` and show the four joining rules at the top.

**What did REA do?**
[The answer is here](03-rea.en.md).

## Hard questions

**What is the weakest part?**
Three things: someone must have been recording before the problem; the inside of HTTPS, HTTP/2 and HTTP/3 needs a key file saved at that time; and a recording with hundreds of thousands of requests needs a lot of memory.

**How do you know a day was really slower, and not just one unlucky request?**
The compare page uses the median, the middle value, so one odd request does not move it. It calls a step slower only when the median grew by at least 20 ms and 20%. When there are only a few requests, the page says the difference may be chance.

**Is it ready for a big company?**
Not now. It is for one person analysing a problem. A company needs constant recording, users and permissions.

**With another month, what would you do?**
Build a small part that sits in each branch and always keeps the last few minutes. It fixes the biggest weakness: evidence being missing when the problem happens.

---

[Previous](05-how-the-code-works.en.md) · [Index](README.md) · [Next](07-license.en.md) · [العربي](06-questions.ar.md)
