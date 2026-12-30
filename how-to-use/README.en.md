# How to use Stallmark

[العربي المصري](README.ar.md) · [How we made it](../how-we-make/README.md)

## What it does

When a site or an app is slow, people say "the network is slow" or "the server is down", and usually nobody knows. Stallmark takes a **recording** of what really happened on the network, tells you **which step the time went into**, and shows the proof.

A real answer, from the sample capture in this project:

> Most of the delay was application response to app.lab.test: 1,501 ms.

So the time went into waiting for the program on the server. Not the network, and not DNS.

## How it works

Opening a page looks like one action, but it is five steps in a row:

| On the page | Technical name | Meaning | Who does it | Slow when over |
|---|---|---|---|---|
| Finding the server | DNS | Which address belongs to this name? | your computer asks, a DNS server answers (often your internet provider's) | 100 ms |
| Connecting | TCP | Open a line to the server | your computer and the server, over your Wi-Fi, router and provider | 100 ms |
| Securing the connection | TLS | Agree on encryption | your computer and the server, over the same way | 200 ms |
| Waiting for the server | App | Request sent, waiting for the first byte of the answer | the server and its programs | 1000 ms |
| Downloading the answer | Transfer | Receive the rest | the server sends, your line receives | 1000 ms |

**A step can be missing for a good reason**, and the page says which: the connection was already open, the site used `http://` without encryption, or HTTP/3 did two steps in one. It does not mean the step is unimportant.

`ms` is a millisecond. 1000 ms is one second.

Stallmark does four things:

1. Reads the file and pulls out **moments**: the question left at this time, the answer came at that time.
2. Groups the moments that belong to the same request.
3. Subtracts: end time minus start time is how long the step took.
4. Compares each step with its limit and writes one sentence.

If the recording lacks one of the two moments, the step is **unknown**. Stallmark never guesses. One number is an estimate, and the page says so: how much of the wait was [the network or the server](#was-it-the-network-or-the-server).

## What you need

- **Python** 3.10 or newer, from [python.org](https://www.python.org/downloads/). Press its main download button and install. If the installer shows the box **Add python.exe to PATH**, tick it; the newer one has no such box and needs nothing.
- **Wireshark**, only for pcap and pcapng files, from [wireshark.org](https://www.wireshark.org/download.html). Stallmark uses the TShark program inside it.
- A web browser.

## Start it on Windows

1. Open the project folder. New here? Open the [project on GitHub](https://github.com/ahmedshaaban57/network-incident-recorder), press the green **Code** button, then **Download ZIP**. Right-click the zip and choose **Extract All**, then open the extracted folder. It does not work from inside the zip.
2. Double-click **`START_NIR.bat`**. If Windows shows **Open File - Security Warning**, press **Run**. Windows asks this about every program file that came from the internet, and the file is open text: you can read it in Notepad first.
3. The first time, it installs itself inside the folder. This takes about a minute and needs the internet.
4. Your browser opens on `http://127.0.0.1:8765/` with the Stallmark name at the top.
5. Keep the black window open while you work. Close it when you finish.

**An icon on your desktop:** double-click **`DESKTOP_ICON.bat`** once. An icon called **Stallmark** appears on the desktop; start the program from it from then on. If you move the folder, run the file again.

**The newest version:** if your folder syncs with GitHub (you ran `SYNC_NOW.bat` before), the program takes the newest version by itself each time it starts. Without internet it starts with the version you have.

**To check your version:** look at the last line of any page. It shows the version and a code such as `2bc0da6`: the first 7 characters of your latest commit. Open the repository on GitHub; if the same code is shown above the file list, the two are the same.

`127.0.0.1` means "this computer". Your files never leave it. The program contacts the internet in one case only: when you press [Check my internet now](#is-it-my-router-or-my-internet-provider).

**Linux or macOS**, from the project folder:

```sh
python3 -m nir --db incidents.db dashboard
```

## First try, without a file

![The ready examples](../docs/images/examples.png)

The first page shows **14 ready examples**. Each card says what you would notice, and what is behind it.

1. Press the one that sounds like your problem, for example **The page opens after 3 seconds**.
2. You should see `Most of the delay was application response to shop.example.com: 3,204 ms.`
3. Go back with your browser's back button and try another.

The recordings are made up, so the right answer is known. When you already have data, the examples are under **Add another file**, then **Or open a ready example**. The same page also has **Try the example incident**: three requests of one incident, where the answer is `3,200 ms`.

## Try a real recording

1. Drag `fixtures\lab-capture\capture.pcap` from the project folder onto the blue box. (If you already have data, press **Add another file** first.)
2. In **Where was it recorded?** type a place, for example `lab`.
3. In **Which service was slow?** type a name, for example `web`.
4. Press **Find where the delay started**.
5. You should see **1,501 ms** and 5 requests, 3 of them with a slow step.

## Read the page

![The simple view](../docs/images/gui-simple.png)

1. **Answer:** the result in one sentence. The big number is the slowest step.
2. **The four boxes:** requests, requests with a slow step, failed steps, and steps the evidence cannot show.
3. **Slowest connections:** one line per request, one colour per step. Hover a colour for its number. Search, or press **Slow: ...** to see one kind.
   A server that refused you, or never answered, more than once gets **one line** marked with how many times, such as **×47**. Click it to see when each one happened, and press **Show every one of them** for the full list.
4. **The journey:** click a request to see its steps, and click a step for its meaning and where the number came from.
5. **More details:** everything, for every request, with the file line or packet number.
   **Print or save as PDF** opens your browser's print window; choose "Save as PDF" there. **Report** is a text page you can send to someone. **JSON** is the same for other programs.
6. The moon button switches light and dark. **Learn** explains the words.
7. **العربية** at the top switches the whole page to Egyptian Arabic, and **English** switches it back. The choice is remembered. Reports and evidence text stay in English.

### Every button

| Button | What it does |
|---|---|
| **Incidents** | The answer page. Pick another incident in the box at its top |
| **Only a time window** | Looks only at requests between two times. Times are UTC unless you write a zone |
| **Add another file** | Opens the box for a new file, and the ready examples |
| **Simple**, **More details** | One answer, or every step of every request |
| **Print or save as PDF**, **Report**, **JSON** | Three ways to take the answer with you |
| **All**, **Slow: ...** | Shows only requests that are slow in that step |
| **Order** | Slowest first, or by time |
| **Compare** | [A good day beside a slow one](#compare-a-good-day-with-a-slow-one) |
| **Check internet** | [Router or provider?](#is-it-my-router-or-my-internet-provider) |
| **Saved data** | [What is kept on this computer, and deleting it](#where-your-data-is) |
| **Learn** | Every word on the page, explained |

### When the request did not work at all

![A name that does not exist](../docs/images/broken.png)

Then there is nothing to time, so the page says **where it stopped**:

| Answer | What it means | Check first |
|---|---|---|
| The DNS server found no address | The name does not exist (`NXDOMAIN`), or the DNS server has a problem of its own (`SERVFAIL`) | The spelling of the name; then another DNS server |
| The DNS server never answered | The question was sent more than once and nothing came back | The DNS address in your network settings, and the router |
| ... refused the connection | The computer is there and said no | Is the service running? Is the port right? |
| ... never answered | Silence: it is off, the address is wrong, or a firewall drops the messages | **Check my internet now** |
| ... could not be reached | A device on the way, such as a router or firewall, answered instead | The address, the VPN, the firewall's rules |
| The connection ended while it was being secured | It opened, then was cut before any request. A firewall that blocks a site looks like this | The same site from another network |
| The encrypted connection was stopped | One side gave a reason, for example a certificate that has expired | The certificate, and this computer's date |
| ... cut the connection without answering | The server took the request and hung up. Its program may have crashed | The server's log at that time |
| ... had not answered yet: at least ... | The recording stopped first. The real wait is longer than the number | Record until the page opens or fails |
| The server answered with the error 503 | Nothing was slow, but the answer is an error. 5xx is the server's fault, 4xx means it did not accept the request | The server's log |

**Behind a company proxy:** the proxy finds the site and connects to it, so the page says "This was the proxy's answer, not the server's" and does not blame the site.

**Databases, SSH and mail:** Stallmark times how long the connection took to open. It also shows the longest silence, as **a clue and not a measurement**, because it cannot tell questions from answers in those languages.

### Compare a good day with a slow one

![Two days side by side](../docs/images/compare.png)

1. Record the same action on a day when it is fast, and add the file.
2. Record it again on a slow day, and add that file with the **same place and service**.
3. Press **Compare** at the top, choose the good day and the slow day, and press the **Compare** button.

You get the step that grew most, and two bars for every step. The numbers are **medians** (the middle value), so one odd request does not decide the answer. A step measured on one day only is never compared. It shows what changed, not why. Days are counted in UTC.

### Is it my router or my internet provider?

![The answer of the live check](../docs/images/check.png)

There are two separate answers, because they are about two different times.

**Right now:** press **Check internet** at the top, then **Check my internet now**, while the internet feels slow. About 15 seconds later you get one of these:

| Answer | What it means |
|---|---|
| Fine | The router and at least one outside server answered quickly. |
| Between this computer and the router | Wi-Fi, the cable, or the router itself. |
| Beyond the router | The router is quick and everything after it is slow. Usually the internet provider. This is strong evidence, not proof. |
| Both | Fix the Wi-Fi or router first, then check again. |
| Cannot tell | The router does not answer, so the two parts cannot be told apart. |

It sends small ping messages to your router and to three well-known public servers (1.1.1.1, 8.8.8.8 and 9.9.9.9), and compares. You type no commands and need no administrator rights. If you use a VPN, the page says so.

**On the day of the recording:** if the recording is a capture, the answer page has a part called **Is the internet itself weak?** If every server was far away or lost data, the shared line was weak. If only one was, that server is the problem. It cannot separate the Wi-Fi from the provider, because a recording made on your computer sees both as one line.

### Was it the network or the server?

Click a request, then click **Waiting for the server**. Under its time you see the wait divided in two:

- **Network travel:** the way to the server and back.
- **The server's own work:** what is left.

One sentence says which side it points to. **How we know, and what could be wrong** shows the proof.

**It is an estimate.** Nobody timed the trip of this exact request. We use the first trip on the same connection, and, in a recording with packets, the moment the server confirmed it received the request. If the network became slower on the way back, the server's part looks bigger than it was.

**A range**, such as `about 60 to 260 ms`, means the evidence allows anything in between. **No numbers?** The page says why, for example that a packet was lost, or that the recording started after the connection opened.

**Added the file before this feature existed?** Add the same file again.

### Marks

| Mark | Meaning |
|---|---|
| `unknown` | One of the two moments is missing, so there is no number. |
| `ambiguous` | The evidence contradicts itself or packets are missing, so there is no number. |
| `skipped` | The step did not happen, for example the connection was already open. |
| `-` | No source in these files records this step. |
| `*` | Slower than the limit. |
| `~` | The number is real, but it was matched to the request by name and order, not by an ID. |
| `!` | Two sources measured the step and disagree. |
| `FAIL` | The step ended with an error. The time is real. |

## Record your own problem

### With Wireshark (best)

1. Open Wireshark.
2. Double-click the network you use, usually `Wi-Fi`. Lines start running.
3. Do the slow thing, for example open the site.
4. Press the red square to stop.
5. Choose **File**, **Save As**, and save the file.
6. Drop the file on Stallmark.

Start recording **before** you open the site. If you start later, DNS and TCP will be `unknown`.

**Which program was it?** Wireshark 5 or newer writes down which program sent each packet, for example `chrome.exe`. Stallmark shows it under each request, and you can type it in the search box. If it says **Program: unknown**, click it to see why. In Wireshark the setting is **Capture**, **Options**, **Output**, **Record process IDs and names**. With a VPN or antivirus you may see its name instead of the browser's.

**Why is "Waiting for the server" unknown?** Most sites use HTTPS, so the content is encrypted. From outside we see only the first three steps. To see the rest, your browser has to save its encryption keys while you record.

### With Wireshark and the keys (HTTPS, HTTP/2 and HTTP/3)

1. Start recording in Wireshark, as above.
2. In the project folder, double-click **`RECORD_WITH_KEYS.bat`**. A new, empty browser window opens. (For Firefox, open PowerShell in the folder and run `.\RECORD_WITH_KEYS.bat firefox`.)
3. Open the slow page **in that window**.
4. Stop Wireshark and save the recording. Close the new window.
5. In Stallmark choose **two files together**: the recording, and `captures\keys.txt` from the project folder.
6. You should now see a time under "Waiting for the server" for each request.

**Still unknown?** Press the request: the page says why. If the key file has no keys for the connection, another program or window opened it. If the keys are there but packets are missing, record again and start before you open the page.

**Warning:** whoever has both files can read everything you did in that window, passwords included. Do not sign in to anything important there, never send the files to anyone, and delete them when you finish. Git is set to ignore the `captures` folder.

On Linux or macOS: `SSLKEYLOGFILE=~/keys.txt firefox`, after closing every Firefox window.

### Other files it understands

Browser HAR (Chrome, Edge, Brave, Firefox), curl, k6, blackbox_exporter, Zeek, OpenTelemetry, Sysmon, or a zip with any of them. The type is detected from the content. Sysmon details: [docs/SYSMON.md](../docs/SYSMON.md).

### Privacy

A capture can contain the sites you visited, unencrypted text and cookies. Record only your own network or one you have permission for. Do not send the file to anyone or upload it to GitHub. Stallmark reads only the name and number of a program, but reports show them too.

## Command line

```powershell
.\NIR.bat add C:\captures\slow.pcapng --branch cairo-office --service web
.\NIR.bat timeline --branch cairo-office --service web
.\NIR.bat report --branch cairo-office --service web --out report.md
.\NIR.bat summary --branch cairo-office --service web
.\NIR.bat data
.\NIR.bat delete --branch cairo-office --service web
```

Here `branch` is a **place** (an office or site), not a git branch. The command is `nir`, short for Network Incident Recorder. To change a limit, add for example `--threshold app=500`. `data` lists what is saved. `delete` shows what it would remove and asks for `--yes`. On Linux and macOS write `python3 -m nir --db incidents.db` in place of `.\NIR.bat`.

## Where your data is

- `incidents.db`: the database.
- `incidents.db.evidence`: a copy of every file you added, so each number keeps its proof.

Both are in the project folder and Git is set to ignore them.

**To delete:** a recording can hold private things, so remove what you no longer need. Press **Saved data** at the top. You see every incident and its size. Press **Delete**, then confirm. It removes the incident, its lines in the database, and its copies. Your own original file is never touched. If the page also lists **copies that no incident uses**, those can go too.

![The saved data page](../docs/images/data.png)

## If something goes wrong

| You see | Why | Do this |
|---|---|---|
| `Python missing`, or the window closes | Python is absent or not on PATH | Install it from python.org (tick Add python.exe to PATH if you see it), then double-click START_NIR.bat again |
| `TShark was not found` | Wireshark is missing | Install Wireshark, close Stallmark and start it again |
| Address 8766 instead of 8765 | Another program uses 8765 | Fine, use the address in the window |
| `not a recognised evidence format` | Unsupported file | See the types above |
| `the folder ... does not exist` | The path after `--db` is wrong | Create the folder, or correct the path |
| `The file ... is damaged, locked by another program, or not a Stallmark database` | The file was cut or changed by another program | Close Stallmark, move `incidents.db` away, start again, and add your files again |
| `could not delete ...` | Another program has the file open, for example Wireshark | Close it and delete again |
| "already open when the recording began" | The connection started before you pressed record | Start recording first, then open the page |
| `refused the connection` | The server is there but said no | Check the address and port, and that the service is running |
| `never answered` | Nothing came back at all | The server may be off, or a firewall blocks it. Press **Check my internet now** |
| Everything is unknown | Recording started late, or the site uses HTTPS/HTTP3 | Record from before you open the site |
| A big file takes minutes | It is read in parts, one after another | Wait. The page accepts files up to 2 GB; for a bigger one use `.\NIR.bat add` |
| Memory runs out | Memory grows with the number of requests, not the size: a 1 GB recording of large downloads needed about 0.5 GB of memory, but 427 MB of very small packets (4 million packets, more than 300,000 requests) needed about 3.7 GB. | Record for a shorter time |
