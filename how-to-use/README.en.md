# How to use Stallmark

[العربي المصري](README.ar.md) · [How we made it](../how-we-make/README.md)

## What it does

When a site or an app is slow, people say "the network is slow" or "the server is down", and usually nobody knows. Stallmark takes a **recording** of what really happened on the network, tells you **which step the time went into**, and shows the proof.

A real answer, from the sample capture in this project:

> Most of the delay was application response to app.lab.test: 1,501 ms.

So the time went into waiting for the program on the server. Not the network, and not DNS.

## How it works

Opening a page looks like one action, but it is five steps in a row:

| On the page | Technical name | Meaning | Slow when over |
|---|---|---|---|
| Finding the server | DNS | Which address belongs to this name? | 100 ms |
| Connecting | TCP | Open a line to the server | 100 ms |
| Securing the connection | TLS | Agree on encryption | 200 ms |
| Waiting for the server | App | Request sent, waiting for the first byte of the answer | 1000 ms |
| Downloading the answer | Transfer | Receive the rest | 1000 ms |

`ms` is a millisecond. 1000 ms is one second.

Stallmark does four things:

1. Reads the file and pulls out **moments**: the question left at this time, the answer came at that time.
2. Groups the moments that belong to the same request.
3. Subtracts: end time minus start time is how long the step took.
4. Compares each step with its limit and writes one sentence.

If the recording lacks one of the two moments, the step is **unknown**. Stallmark never guesses.

## What you need

- **Python** 3.10 or newer, from [python.org](https://www.python.org/downloads/). In the installer, tick **Add python.exe to PATH**.
- **Wireshark**, only for pcap and pcapng files, from [wireshark.org](https://www.wireshark.org/download.html). Stallmark uses the TShark program inside it.
- A web browser.

## Start it on Windows

1. Open the project folder.
2. Double-click **`START_NIR.bat`**.
3. The first time, it installs itself inside the folder. This takes about a minute and needs the internet.
4. Your browser opens on `http://127.0.0.1:8765/` with the Stallmark name at the top.
5. Keep the black window open while you work. Close it when you finish.

`127.0.0.1` means "this computer". Nothing is sent to the internet.

**Linux or macOS**, from the project folder:

```sh
python3 -m nir --db incidents.db dashboard
```

## First try, without a file

1. On the empty page press **Try the example incident**.
2. You should see `Most of the delay was application response to payments.branch-north.internal: 3,200 ms.`
3. This is made-up data, not a real network.

The button shows only while your database is empty. Otherwise open PowerShell in the folder and run `.\START_NIR.bat demo`.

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
4. **The journey:** click a request to see its steps, and click a step for its meaning and where the number came from.
5. **More details:** everything, for every request, with the file line or packet number.
6. The moon button switches light and dark. **Learn** explains the words.
7. **العربية** at the top switches the whole page to Egyptian Arabic, and **English** switches it back. The choice is remembered. Reports and evidence text stay in English.

### Compare a good day with a slow one

![Two days side by side](../docs/images/compare.png)

1. Record the same action on a day when it is fast, and add the file.
2. Record it again on a slow day, and add that file with the **same place and service**.
3. Press **Compare** at the top, choose the good day and the slow day, and press the **Compare** button.

You get the step that grew most, and two bars for every step. The numbers are **medians** (the middle value), so one odd request does not decide the answer. A step measured on one day only is never compared. It shows what changed, not why. Days are counted in UTC.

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

**Why is App unknown?** Most sites use HTTPS, so the content is encrypted. From outside we see only DNS, TCP and TLS. To see the rest, the browser or curl must write its encryption keys to a file (the setting is called `SSLKEYLOGFILE`), and you drop that file together with the capture. This works for HTTP/1.1, not for HTTP/2 or HTTP/3.

### Other files it understands

Browser HAR, curl, k6, blackbox_exporter, Zeek, OpenTelemetry, Sysmon, or a zip with any of them. The type is detected from the content. Sysmon details: [docs/SYSMON.md](../docs/SYSMON.md).

### Privacy

A capture can contain the sites you visited, unencrypted text and cookies. Record only your own network or one you have permission for. Do not send the file to anyone or upload it to GitHub.

## Command line

```powershell
.\NIR.bat add C:\captures\slow.pcapng --branch cairo-office --service web
.\NIR.bat timeline --branch cairo-office --service web
.\NIR.bat report --branch cairo-office --service web --out report.md
.\NIR.bat summary --branch cairo-office --service web
```

Here `branch` is a **place** (an office or site), not a git branch. The command is `nir`, short for Network Incident Recorder. To change a limit, add for example `--threshold app=500`.

## Where your data is

- `incidents.db`: the database.
- `incidents.db.evidence`: a copy of every file you added, so each number keeps its proof.

Both are in the project folder and Git is set to ignore them. To start fresh, close the program and move both somewhere else.

## If something goes wrong

| You see | Why | Do this |
|---|---|---|
| `Python missing`, or the window closes | Python is absent or not on PATH | Install it and tick Add python.exe to PATH |
| `tshark not found` | Wireshark is missing | Install Wireshark and start again |
| Address 8766 instead of 8765 | Another program uses 8765 | Fine, use the address in the window |
| `not a recognised evidence format` | Unsupported file | See the types above |
| Everything is unknown | Recording started late, or the site uses HTTPS/HTTP3 | Record from before you open the site |
| A big file is slow or uses much memory | A 427 MB file needs about 3.97 GiB of memory | Split it: `editcap -c 500000 big.pcapng part.pcapng` |
