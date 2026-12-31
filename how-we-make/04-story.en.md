# 4. The whole story, step by step

Everything here comes from the Git history and saved files. Dates are December 2026, UTC.

The GitHub steps (repository, pull requests, releases) have [their own page](08-github.en.md).

**Who did what?** Ahmed set the problem and requirements, made the decisions (the name, what "branch" means, what gets merged) and tried the program on a laptop. Claude wrote the code, tests and documents. The commits show this.

## Stage 1: the smallest working version (12 December)

**First** we fixed the question: "a request was slow; where did the delay start?"

**Then** we split a request into steps: DNS, TCP, TLS, waiting for the server, downloading.

**Then** we defined one common event format (the schema). Each line says when, where, which step, and whether it is a start or an end.

**Then** we wrote:
1. An **importer** that reads the lines, rejects bad ones and records why.
2. An **SQLite** database that keeps every event with its original line.
3. A **timeline** that groups each request's events and subtracts start from end.
4. A **report** that writes the result.
5. A hand-written example incident and **20 tests**.

**Why start small?** To have something complete and working on day one, then grow it.

## Stage 2: a real lab and REA (12 December)

**Then** we needed real data. We made an isolated network inside Linux with DNS and HTTP servers that are slow on purpose, and recorded packets with tcpdump.

**Then** we used REA to learn how TShark and curl measure. [Details](03-rea.en.md).

**Then** we wrote the pcap and curl converters. **36 tests**.

## Stage 3: a viewer and more tools (12 December)

**Then** came the first web page, and the clock offset between sources.

**Then** we added mitmproxy HAR (46 tests), k6 and blackbox_exporter (54), Zeek (77) and browser HAR (88).

**A problem:** the program crashed on Arabic text. **The fix:** all reading and writing is UTF-8.

## Stage 4: first run on Windows (13 December)

The tests ran on Ahmed's laptop. **4 errors** appeared.

- **Cause:** Windows does not let you delete a file that is still open, and the database was left open.
- **Fix:** the file is closed explicitly after each use.
- The sync script also failed on old PowerShell 5.1, and was fixed.

The project was then pushed to a private GitHub repository.

## Stage 5: HTTPS and ease of use (14 and 15 December)

1. **TLS** timing, and reading HTTPS when you have the key file.
2. **`nir add`**: give it any file and it works out the type. The web page does the same.
3. **OpenTelemetry**.
4. One-click install on Windows.
5. **CI**: GitHub runs the tests by itself. It found two Windows problems that Linux hid: PowerShell drops quotation marks, and Git changes line endings, which changes a file's hash.

**120 tests**, and the first pull request was merged.

**Then** a strange problem: another program on the laptop was using the same port, 8765. **The fix:** Stallmark looks for a free port.

## Stage 6: Sysmon and QUIC (16 December)

- **Sysmon** says which program opened a connection. It gives no durations, so those stay `unknown`.
- **QUIC / HTTP3:** we time the handshake. The request itself is encrypted. **137 tests**.

## Stage 7: cleanup and competitors (20 December)

**First** we tidied the folders.

**Then** we studied 10 similar tools from their public documentation. [The study](../docs/COMPETITOR_STUDY.md).

**Then** we added five must-haves:
1. Read a cut-off capture instead of refusing it.
2. Note packets that were sent again.
3. If packets are missing from the recording, the step becomes `ambiguous`.
4. A DNS error answer is a **FAIL**, not "fine".
5. Every missing number comes with advice on how to record it next time.

## Stage 8: hard tests (20 and 21 December)

We tried to break the program with **3009 cases**: known delays, missing data, broken files and a 427 MB capture.

| | Pass | Fail | Not run |
|---|---:|---:|---:|
| Before the fixes | 2288 | 676 | 45 |
| After the fixes | 2947 | 17 | 45 |

**None of the 17 left is a wrong number**, and each has its cause in [the report](../docs/HARD_TESTS_REPORT.md).

**The main fixes:**
- Broken files used to print a long, scary error. Now it is one clear line.
- Packets out of order: they are sorted in a copy.
- Large files: packets are read one at a time instead of all being held in memory.
- Chrome opens spare connections, and they used to take the real request's DNS lookup.

In this stage only, two parts were built in parallel by extra Claude agents.

## Stage 9: a simpler viewer (21 December)

One answer in one sentence, with a More details button. `START_NIR.bat` starts everything with a double-click. **234 tests**.

**Then** all the pull requests were merged with Ahmed's approval.

**Then** Ahmed tried it on the laptop with the real lab capture. The answer was right: the server took **1,501 ms**, and there were slow DNS lookups of **801** and **1,002 ms**.

## Stage 10: Stallmark (21 December)

1. Ahmed picked the name **Stallmark**, from *stall* and *mark*: a mark on the place where the request stalled.
2. A new viewer: colour, dark and light modes, an interactive chart, a step-by-step request journey and a Learn page.
3. The colours were checked for colour blindness, and each one has its name beside it.
4. We looked at it in a real browser at computer and phone sizes. The page was too wide on a phone, and that was fixed.
5. **237 tests**. The GitHub tests became manual only, at Ahmed's request.
6. We checked the files and history for private data.
7. We wrote these two folders.
8. Ahmed chose the **MIT** licence: anyone may use and change the code if they keep the copyright line and licence text.

## Stage 11: fixing the sync and explaining GitHub (22 December)

1. `SYNC_NOW.bat` on the laptop kept saying that another sync was running. **Most likely cause:** a sync was closed halfway and left its lock file behind.
2. **The fix:** the script checks whether the lock's owner is still running. If not, it removes the lock and continues. If a sync really is running, it says what to do.
3. We wrote 6 tests for the script, making **243 tests**. They ran on PowerShell 7 on Linux, not yet on Windows.
4. We wrote [the GitHub page](08-github.en.md).

## Stage 12: Arabic, comparing days, and big files (22 December)

1. **The page in Arabic.** One press switches every page to Egyptian Arabic and mirrors it. A test checks that no sentence is left without a translation, and another that both languages show the same numbers.
2. **Comparing two days.** A new page puts a good day beside a slow one and names the step that grew most.
3. **Less memory for big files.** We measured first, then changed four things:
   - Files are read in small pieces instead of all at once.
   - The names of a packet's fields are kept once, not once for every packet.
   - Text that repeats on many rows is kept once.
   - Each piece of evidence is stored in a smaller form.
4. **We checked that no number changed:** the results before and after were compared and were identical.
5. **The result on the 427 MB capture:** reading it went from 4.35 GiB to 3.79 GiB, and TShark itself uses most of that. Storing it went from 4.2 GiB to 0.02 GiB. Building the answer went from 7.4 GiB to 3.97 GiB, which is just under our 4 GiB limit.
6. **256 tests**, all run in the cloud on Linux.
7. We ran the hard data tests again, because the measuring code changed. Outside the big file, the results were the same as before. The known-answer lab also ran again in its short form (one try per case): 16 passed, 2 failed and 4 were not run. The 2 failures are the ones already explained.

## Stage 13: inside HTTP/2 and HTTP/3, Firefox, and "is it my internet?" (22 December)

Ahmed ran version 12 on his Windows laptop: the sync fix worked, and the page opened in English and Arabic. Then he asked questions, and each one became work:

1. **"Why does it say securing the connection is not needed?"** The sample used `http://`, which has no encryption. But "not needed" sounded like "not important". Now a step that did not happen gives its reason in place, and every step says who does it.
2. **"How do I know if the internet itself is weak?"** None of the five steps said that. We added an answer drawn from the recording: every server, or only one?
3. **"The application should tell the router from the provider, not me."** So we added the **Check my internet now** button. The first idea, typing `ipconfig` and `ping` by hand, was dropped.
4. **"Read HTTP/2 and HTTP/3 from the inside."** Done, with the browser's key file. [How it works](05-how-the-code-works.en.md). `RECORD_WITH_KEYS.bat` opens a browser that saves its keys.
5. **Firefox.** We recorded the real Firefox and compared its HAR file with the packets. **We found a mistake of ours:** Firefox counts connecting and securing separately, other browsers count one inside the other. We had been reading Firefox files the other way, so those two steps could be wrong or missing. Fixed. Also, a 0 in a Firefox file can mean "not measured", so we no longer show it as instant.
6. **Bigger captures.** They are now divided by connection and read in parts. We also measured what really uses memory: the number of requests, not the megabytes. A 1 GB recording of large downloads needed about 0.5 GB of memory, but 427 MB of very small packets (4 million packets, more than 300,000 requests) needed about 4 GB.
7. **A new logo.** The old one was a fingerprint, left from another name. Ahmed chose an S drawn as a road, with a pin at the place where the request stalled.
8. **299 tests**, all in the cloud on Linux. The Windows part of the live check and `RECORD_WITH_KEYS.bat` have not run on Windows yet.

## Stage 14: an icon, one version, and a critical look (23 December)

1. **A desktop icon.** `DESKTOP_ICON.bat` makes a **shortcut**, a small file that points at `START_NIR.bat`. We cannot ship it ready-made on GitHub, because it holds the exact place of the folder, which differs on every computer. We ask Windows where the desktop is, because OneDrive sometimes moves it.
2. **The same version on the laptop and GitHub.** The program now syncs by itself before it opens, and the version is written at the bottom of every page. For someone who downloaded it without the sync, nothing changes.
3. **We used it as if for the first time,** and compared it with the competitors again. We found faults and fixed them:
   - A site that refused the connection, or never answered, did not appear on the page at all. Now it is the answer.
   - Starting the program twice opened two copies. Now it opens the page that is already running.
   - The page was wider than a phone screen.
   - Compressed Wireshark recordings (`.gz` and `.zst`) were refused.
4. **The logo.** Ahmed rejected the first two colour sets, so it was redrawn in 3 different directions for him to choose from.
5. **312 tests**, all in the cloud on Linux.
6. **Ahmed tried it on his Windows laptop.** The sync, the icon, starting from the icon and the internet check all worked, at the same version as GitHub. The check found his router (4 ms) and three outside servers (50 to 54 ms), with nothing lost.
7. **The final logo is Ahmed's idea.** "Packets travel in a network, not on a road." So the S became network nodes, read in one direction from the white dot at the top right: green where the packet moves, orange where it slows, one red node with the place marker where it stalls, then green again because the request was late but finished. Our first drawing had two red nodes, and Ahmed saw that it made no sense: a packet stalls in one place. The marker is white, so the stalled place is also clear to someone who cannot tell red from green.
8. **The first real recording with keys on Windows found a bug.** The script worked and the keys were right, but "Waiting for the server" said Unknown. Two packets had been captured in the wrong order, which happens on Wi-Fi. Decryption needs every packet in its turn, so TShark gave up on that connection. TShark has a setting that puts packets back in order, but if a packet is really missing, it waits for it and hides everything after it. So we read only the affected connections a second time with the setting on, and keep whichever reading shows more. We tested it by swapping and removing packets in recordings whose answer we know.
9. **A wrong message was fixed too.** The page said "no session keys" although the file was there. Now it tells three cases apart: no key file, a key file without this connection, and keys that are there while packets are missing.
10. **The test was repeated on the laptop and passed.** "Waiting for the server" for example.com showed 80 ms. That recording happened to be in good order, so two packets were swapped in a copy of it: the fixed version still read both requests.
11. **Spare connections get their own message.** In that recording the browser had opened an extra HTTP/3 connection and sent nothing on it, and the page wrongly said that packets were probably missing. Every packet carries a number, so if none is missing and none holds a request, we can say for certain that no request was sent.
12. **321 tests**, all in the cloud on Linux.

**"Refused" and "never answered" are different:** when your computer knocks on the server's door (SYN), three things can happen. It opens: the connection works. It says "no" at once (a message called **RST**): the server is there, but no program is waiting at that door, or something is rejecting you. Silence: the machine is off, the address is wrong, or a firewall throws the messages away without replying.

## Stage 15: three ideas, and an answer that pointed to the wrong place (24 to 28 December)

After the first pre-release, Ahmed picked three ideas, and each became its own pull request:

1. **Repeated failures became one line** (PR 32). If a program knocks on the same closed door 16 times, the page says "refused 16 times" and not 16 separate lines. "Refused" and "never answered" are never mixed.
2. **The program behind each request** (PR 33). Wireshark 5 can write down which program sent each packet, so the page can say that a request came from the browser, for example. We read only the name and the process number. An older recording has no names, so it says "unknown".
3. **Is the wait the network or the server?** (PR 34). Part of "Waiting for the server" is only travel: the request goes there and the answer comes back. We take the first round trip of the same connection as the travel time, and the rest is the server's work. It is an **estimate**, and the page always says so.

**Then Ahmed's laptop tested all three.** They worked, but the test found a fault in the main answer. It said "Most of the delay was TLS handshake to example.com: 584 ms". That time was measured correctly, but on a **spare connection**: the browser had opened it and never sent a request on it. The page itself came over another connection and was not slow. The number was right and the conclusion was wrong.

**The easy fix would have been wrong too.** "Never choose a connection without a request" hides a real problem: if a site does not open at all, the connection that hangs before any request **is** the problem. So we asked: when can we prove that nobody waited for it? Only when all of this is true:

- Every packet was read and none held a request. Without a key file we cannot know, so nothing changes.
- During the same visit, a request to **the same server** was sent over another connection before the slow step was over.
- That request got its answer.

Then the page says "Not the cause" and gives the reason. If we cannot prove it, the connection can still be the answer, but the page says that no request was sent on it, and that you should start there if a page did not open. A slow request always comes first. The spare connection stays in the list, with its explanation.

**374 tests**, all in the cloud on Linux.

## Stage 16: really finishing it (28 and 29 December)

Ahmed said: "take it to the point where it is really finished". So we looked at it as if for the first time, in this order: current state, competitors, missing features, updates, tests, the page, the books.

1. **The biggest hole was in the simple questions.** We built small recordings of ordinary trouble: a misspelled name, a server that hangs up, a recording that stopped before the answer, a database. For all of them the program said "no requests found", because it listed only requests that **finished**. Now each one has an answer, its meaning, and the first thing to check. This is schema version 1.10.
2. **Proxies.** In many companies the browser talks to a proxy, and the proxy talks to the site. We were blaming the site for the proxy's time. Now they are kept apart.
3. **No failure without proof.** One DNS question without an answer proves nothing, so we say "failed" only when the computer asked again.
4. **Saved data.** The program kept a copy of every file, with no way to delete it from the page, and a recording can hold passwords. There is now a page that lists what is saved and deletes it for good.
5. **A security hole.** A hostile website could have read your page with a trick called DNS rebinding: it makes its own name point to `127.0.0.1`. Every request says which name it is for (the `Host` header), so the page now refuses any name but this computer's.
6. **14 ready examples.** Somebody without a recording presses the card that sounds like their problem. A script builds the example files (`tools/make_examples.py`), so the right answers are known, and a test checks them.
7. **The very large file caught us.** With the new features, the 427 MB capture went over our own limit of 4 GB of memory. We did not raise the limit, we changed the program: each connection is kept in a smaller form, and the original lines are loaded only when somebody asks for them. Conversion went from 4.21 to 3.65 GB, and the summary from 4.44 to 2.66.
8. **Bugs on purpose** (mutation testing), to see whether the tests themselves are any good. The ones that got through led to new tests.
9. **All the tests on Windows.** On Ahmed's laptop the program gave the right answers, but 18 tests stopped with an error: Windows does not delete a file that is still open. 17 were the tests' own fault. The last one was a small fault in the program: a damaged database stayed open, so you could not delete or replace it. Both are fixed.
10. **A stranger's computer** (30 December). Stallmark had only run on a computer that was already set up. So GitHub lent us clean Windows machines for free, and a script (`tests/first_start`) did what a stranger does: download the zip, start without Python, install it, start with a double-click, press every example, install Wireshark, add a capture. The program opened about half a minute after the first double-click. Two things were unclear, and are now explained: Windows shows a security warning first, and the newest Python installer no longer has the "Add to PATH" box our guide asked people to tick.

11. **A last look at speed and size** (30 December). We measured first and changed second. Almost all the time went into TShark, which uses one processor core, so now up to four of them work side by side: a file of 164,000 packets went from 23 seconds to 15. A big converted file is kept compressed (91 MB became 3). Code and files that nobody used are gone, and the pictures are a third of their size. **The most important step:** we compared the results before and after, byte by byte. Speed that changes the answer is worth nothing.
12. **"Could I build it alone?"** Ahmed asked, so there is now [a small version to build from zero](12-build-from-zero.ar.md) (in Arabic, with a test that runs the code on that very page) and [a page about every file](13-every-file.ar.md).
13. **An update that stopped halfway** (31 December). The sync on the laptop brought the new files, but Git could not write its own records, so it believed Ahmed had changed the files. We do not know the original cause. The script now finishes such an update by itself, but only if every file is exactly the old or the new version. If you typed even one letter of your own, it touches nothing. The program also finds Wireshark in its normal Windows folder from the command line now.

**474 tests**.

**Why this order?** Features before tests, so that we do not test something that will change. The books last, so that the pictures and numbers come from the final version.

---

[Previous](03-rea.en.md) · [Index](README.md) · [Next](05-how-the-code-works.en.md) · [العربي](04-story.ar.md)
