# Beginner guide (English): run nir on Windows

Arabic version: [BEGINNER_GUIDE_AR.md](BEGINNER_GUIDE_AR.md). Full audit: [PROJECT_AUDIT.md](archive/PROJECT_AUDIT.md).

**Honesty note.** Every command below was run during the audit on 2026-12-12 (commit `c164f92`) on Linux (with `python3` in place of `py`), and the "You should see" blocks are the real output from those runs. They have **not** been run on Windows yet. Python and `nir` behave the same way on both systems, so they should work, but if something differs, see Troubleshooting at the end.

## 0. What you are about to run

`nir` has **no desktop app, no `.exe`, and no one-click launcher**. You use it in two ways:
1. **Commands typed in PowerShell** (the main interface).
2. **A web page on your own computer** (`http://127.0.0.1:8765/`) that shows the results. Nobody else can open it.

You need **PowerShell** (built into Windows) and a **browser**. You do not need CMD, and you do not need an internet connection after the download.

## 1. What is already on your PC

During the audit I could see folder names on your laptop (I could not open them or run anything):

| Found | Means | Needed for |
|---|---|---|
| `C:\Users\<you>\AppData\Local\Programs\Python` | Python is probably installed (version unknown) | everything (needs 3.10 or newer) |
| `C:\Program Files\Wireshark` | Wireshark, which normally includes `tshark.exe` | only the packet-capture (pcap) demo |
| `C:\Program Files\Git`, `nodejs`, `WSL` | other developer tools | not needed for nir |
| no `network-incident-recorder` folder | the project is not on your PC yet | step 2 |

## 2. Get the project onto your PC (one time)

1. In this Claude project, open the project files (Library) and download **`downloads/network-incident-recorder-audit.zip`**. It goes to your `Downloads` folder.
2. Open **PowerShell**: press the Windows key, type `PowerShell`, press Enter.
3. Copy and paste this, then press Enter:

```powershell
Expand-Archive -Path "$HOME\Downloads\network-incident-recorder-audit.zip" -DestinationPath "$HOME\Documents" -Force
```
*What it does:* unzips the project into your Documents folder.
*You should see:* nothing (no message means success).

The project's full path is now **`C:\Users\<your user name>\Documents\network-incident-recorder`** (in PowerShell you can write it as `$HOME\Documents\network-incident-recorder`).

**Option B (being set up in parallel, not verified by this audit):** another thread is preparing a private GitHub copy of the project with Windows sync scripts and a double-click launcher, `START_PROJECT.bat` (it imports the demo data and opens the viewer). At audit time those files were not yet committed and are marked "not tested on Windows" by their author. When that thread tells you it is ready, follow its `docs/archive/SYNC_README.md` instead of the zip. Everything from step 3 onward works the same in either folder; just `cd` into the folder you used.

## 3. Check Python

```powershell
py --version
```
*You should see:* `Python 3.12.x` or similar. Anything **3.10 or higher** is fine.

If you see "not recognized", try `python --version`. If that opens the Microsoft Store or fails, install Python from https://www.python.org/downloads/windows/ and **tick "Add python.exe to PATH"** in the first installer screen. Then close and reopen PowerShell. If only `python` works for you, write `python` everywhere this guide says `py`.

## 4. Start it (the shortest method)

Copy these lines one at a time:

```powershell
cd "$HOME\Documents\network-incident-recorder"
```
*What it does:* goes into the project folder. *You should see:* the prompt changes to end in `network-incident-recorder>`.

```powershell
$env:PYTHONUTF8 = "1"
```
*What it does:* tells Python to use UTF-8 for text. This avoids a known crash when text contains Arabic or other non-English letters (bug found in the audit). It lasts until you close this PowerShell window. *You should see:* nothing.

```powershell
py -m nir --db demo.db import fixtures\incident-2026-12-10\claims.jsonl fixtures\incident-2026-12-10\client_trace.jsonl fixtures\incident-2026-12-10\proxy.jsonl fixtures\incident-2026-12-10\resolver.jsonl
```
*What it does:* creates a database file `demo.db` and imports the sample incident into it.
*You should see:*
```
fixtures/incident-2026-12-10/claims.jsonl: 0 events, 2 claims, 0 duplicates ignored, 0 out of order, 0 rejected
fixtures/incident-2026-12-10/client_trace.jsonl: 5 events, 0 claims, 1 duplicates ignored, 1 out of order, 0 rejected
fixtures/incident-2026-12-10/proxy.jsonl: 13 events, 0 claims, 0 duplicates ignored, 4 out of order, 0 rejected
fixtures/incident-2026-12-10/resolver.jsonl: 1 events, 0 claims, 0 duplicates ignored, 0 out of order, 0 rejected
```
(On Windows the paths may show `\` instead of `/`.)

```powershell
py -m nir --db demo.db serve
```
*What it does:* starts the local web viewer.
*You should see:* `nir dashboard on http://127.0.0.1:8765/  (database ...demo.db; Ctrl-C to stop)`. **This means it started successfully.** The window now stays busy; that is normal.

**Open the interface:** open your browser and go to **http://127.0.0.1:8765/**. Choose `branch-north / payments-api` and press the button. You will see three requests with waterfall bars.

**Stop it:** click the PowerShell window and press **Ctrl+C**.

## 4. The easiest way (new): double-click START_NIR.bat

Double-click **`START_NIR.bat`** in the project folder. The first time it installs everything it needs into that folder (about a minute, internet needed once). Then your browser opens on **http://127.0.0.1:8765/**: drop a capture or log file on the page, type the branch and service, and press **Find where the delay started**. Keep the black window open while you use NIR; close it to stop. `START_NIR.bat demo` shows a small example incident. If Python or Wireshark is missing, the window says so and gives the download link.

## 4a. The older way (v0.3): INSTALL.bat, then add your own evidence

Your laptop copy is in `C:\Users\Asus\Desktop\Projects\Network Incident Recorder\network-incident-recorder` and updates itself from GitHub (`SYNC_NOW.bat`).

1. **Install once.** Double-click `INSTALL.bat` in that folder.
   *What it does:* finds Python, makes a private `.venv` folder for nir, installs nir there, and finds Wireshark's TShark in `C:\Program Files\Wireshark` (it saves `NIR_TSHARK` for you, so you don't need to change PATH).
   *You should see* green lines ending with `nir is installed.` If you see red text, copy it to Claude.
2. **Start the viewer.** Double-click `START_PROJECT.bat`. Your browser opens **http://127.0.0.1:8765/**. The page is empty the first time: that is normal (`START_PROJECT.bat demo.db` shows the example incident instead).
3. **Add evidence without typing commands.** In the **Add evidence** box: type the **Branch** (the site, e.g. `cairo-office`) and the **Service** (e.g. `payments-api`), then drop your files on the dashed box and press **Upload and import**. It recognises pcap/pcapng (Wireshark), HAR (browser DevTools: Network tab, *Export HAR*; note that only Playwright-made HARs are verified so far), curl JSON, k6 JSON, blackbox output, Zeek logs, OpenTelemetry OTLP JSON traces, nir JSONL and `.zip` files of these.
   *You should see* a table: each file, what it was detected as, and how many events were imported. Click **Show the timeline**.
4. **The same from PowerShell** (in the project folder):
   ```powershell
   .\NIR.bat --db incidents.db add "C:\captures\slow.pcapng" --branch cairo-office --service payments-api
   .\NIR.bat --db incidents.db timeline --branch cairo-office --service payments-api
   ```
   *What it does:* the first line detects, converts and imports the capture; the second prints where the delay started.
5. **HTTPS captures.** Without keys nir still measures DNS, TCP and the **TLS handshake** (so a slow handshake is found), but the server response time stays `unknown`, because encrypted data can't be read. To get it too, record the browser's TLS keys: in PowerShell run `$env:SSLKEYLOGFILE = "$HOME\Desktop\tls-keys.txt"`, close every Chrome/Edge window first, then start the browser **from that same PowerShell window** (`start chrome`), reproduce the problem while Wireshark captures, then upload the capture **and** `tls-keys.txt` together. Keep that key file private and delete it afterwards: anyone with it can read that capture.
6. Your uploaded files and their converted copies are kept next to the database in `incidents.db.evidence\` so every number in a report still points at a real file. That folder is never uploaded to GitHub (`.gitignore`).

## 5. Tomorrow (restart)

Open PowerShell, then:
```powershell
cd "$HOME\Documents\network-incident-recorder"
$env:PYTHONUTF8 = "1"
py -m nir --db demo.db serve
```
Your imported data is still in `demo.db`; you don't need to import again.

## 6. Updating

There is no auto-update. When a new version is available in the project files, download the new zip and run the `Expand-Archive` command again with `-Force`. Your own `.db` files are not inside the zip, so they are kept. To start clean, delete `demo.db`.

## 7. Demonstrations

### Demo 1 (beginner): find where a slow request lost its time

*Goal:* see that req-001 was slow because of DNS and req-002 because of the server, and that one request has missing evidence.
*You need:* steps 2 to 4 done (data imported).

Type:
```powershell
py -m nir --db demo.db timeline --branch branch-north --service payments-api
```
*You should see (top part):*
```
request           dns        tcp        tls        app   transfer  observed delay starts in
req-001      2140 ms*      32 ms          -     230 ms          -  DNS resolution
req-002         18 ms      31 ms          -   3200 ms*          -  Application response (to first byte)
req-003       unknown      32 ms          -     245 ms          -  (none observed)
```
*How to read it:* `*` means "over the threshold" (DNS over 100 ms, app over 1000 ms). req-001 spent 2.14 s in DNS. req-002 spent 3.2 s waiting for the server. req-003's DNS is `unknown` because its DNS start event was lost; nir refuses to guess.

Scroll further down to **Claims (not evidence)**: the chat claim "DNS outage at branch-north is what made payments slow" is checked: `req-002: NOT supported, dns observed 18 ms`. So the claim was only partly true.

Make a report you can send to someone:
```powershell
py -m nir --db demo.db report --branch branch-north --service payments-api --out my-report.md
notepad my-report.md
```
*You should see:* `wrote my-report.md`, then Notepad opens the report with the heading "Where did the delay start?".

*How to confirm it worked:* the table shows `req-001 | **2140 ms*** (slow)` and `req-003 | unknown`.

### Demo 2 (intermediate): read a HAR file from a proxy

*Goal:* analyse a HAR file (the format browsers and proxies export) recorded by mitmproxy 12.3.1. No extra software needed.
*Files:* `evidence\lab-har\mitmproxy.har` (already in the project).

```powershell
py -m nir convert har evidence\lab-har\mitmproxy.har --branch lab-proxy --service lab-web --out har.jsonl
```
*You should see:* `wrote 28 events to har.jsonl`

```powershell
py -m nir --db demo.db import har.jsonl
py -m nir --db demo.db timeline --branch lab-proxy --service lab-web
```
*You should see:*
```
request           dns        tcp        tls        app   transfer  observed delay starts in
har-001      802 ms+*  (in dns+)    skipped     1.7 ms     0.6 ms  DNS resolution or TCP connect (source cannot separate them)
har-002       1.6 ms+  (in dns+)    skipped   1502 ms*     0.6 ms  Application response (to first byte)
har-003       1.4 ms+  (in dns+)    skipped     102 ms     0.5 ms  (none observed)
har-004       skipped    skipped    skipped     101 ms      43 ms  (none observed)
```
*How to read it:* `+` means a combined span. mitmproxy's HAR does not separate DNS from TCP (REA finding M1), so nir says "DNS or TCP" instead of blaming TCP. har-004 reused a connection, so DNS and TCP are `skipped`, not `0 ms`.

Now refresh the browser page; `lab-proxy / lab-web` appears in the list.

**To use your own HAR from Chrome:** open DevTools (F12) → Network tab → reproduce the slow page → right-click → "Save all as HAR". Then use the same two commands with your file. ⚠️ Browser HARs use the standard layout, which nir supports, but this path has **not** been checked on a real Chrome/Firefox file yet.

### Demo 2b (intermediate): read Zeek logs (no extra software needed)

*Goal:* analyse logs written by Zeek 9.0.2, a passive network monitor, for the same lab traffic. Zeek's logs are already in the project, so you don't need Zeek or TShark.

```powershell
py -m nir convert zeek evidence\zeek\compare-rid-json --branch zeek --service lab-web --out zeek.jsonl
py -m nir --db demo.db import zeek.jsonl
py -m nir --db demo.db timeline --branch zeek --service lab-web
```
*You should see:* `wrote 105 events to zeek.jsonl`, then rows such as:
```
k6-001                      ~801 ms*    unknown    skipped     2.3 ms     0.0 ms  DNS resolution
k6-002                       ~0.5 ms    unknown    skipped   1501 ms*     0.1 ms  Application response (to first byte)
k6-003                     ~1001 ms*    unknown    skipped     0.5 ms     0.0 ms  DNS resolution
```
*How to read it:* Zeek found the slow DNS and the slow server. `tcp` is `unknown` because Zeek's logs record when the connection started but not when the handshake finished (REA finding Z4); nir does not invent it. This folder was recorded with a small extra Zeek script of ours (`lab/zeek/nir-request-id.zeek`) that logs request ids and response times. With Zeek's default logs (`evidence\zeek\compare`) the `app` column is `unknown` too.

### Demo 3 (advanced): combine a load test with a packet capture

*Goal:* show that k6 hides DNS time, and that adding a packet capture reveals it.
*You need:* TShark. Check with:
```powershell
& "C:\Program Files\Wireshark\tshark.exe" --version
```
If it prints `TShark (Wireshark) 4.x`, continue. If not, re-run the Wireshark installer and make sure "TShark" is ticked. ⚠️ nir was verified with TShark 4.2.2 only; your version is probably newer.

Tell nir where TShark is (for this window):
```powershell
$env:NIR_TSHARK = "C:\Program Files\Wireshark\tshark.exe"
```

Step A, k6 alone:
```powershell
py -m nir convert k6 evidence\compare\k6-out.json --branch cmp --service lab-web --out k6.jsonl
py -m nir --db adv.db import k6.jsonl
py -m nir --db adv.db timeline --branch cmp --service lab-web
```
*You should see:*
```
request           dns        tcp        tls        app   transfer  observed delay starts in
k6-001       802 ms+*     0.2 ms    skipped     2.5 ms     0.1 ms  DNS resolution or waiting for a connection (k6 'blocked'; cannot separate them)
k6-002        0.9 ms+     0.1 ms    skipped   1501 ms*     0.1 ms  Application response (to first byte)
k6-003      1001 ms+*     0.2 ms    skipped     0.7 ms     0.1 ms  DNS resolution or waiting for a connection (k6 'blocked'; cannot separate them)
```
k6 alone cannot say whether 802 ms was DNS or waiting for a connection.

Step B, add the packet capture:
```powershell
py -m nir convert pcap evidence\compare\compare.pcap --branch cmp --service lab-web --out pcap.jsonl
py -m nir --db adv.db import pcap.jsonl
py -m nir --db adv.db timeline --branch cmp --service lab-web
```
*You should see:* `wrote 116 events to pcap.jsonl`, then
```
k6-001                ~801 ms*     0.0 ms    skipped     2.3 ms     0.0 ms  DNS resolution
k6-003               ~1001 ms*     0.0 ms    skipped     0.5 ms     0.0 ms  DNS resolution
```
*How to read it:* now the delay is attributed to DNS. `~` means the DNS lookup was joined by name and order (inferred), and the details explain exactly how. k6-003's 1001 ms includes a lost first DNS query that TShark's own `dns.time` would show as 0.4 ms (REA finding T3).

Step C, statistics, a custom threshold and JSON:
```powershell
py -m nir --db adv.db summary --branch cmp --service lab-web
py -m nir --db demo.db timeline --branch branch-north --service payments-api --threshold app=200
py -m nir --db demo.db timeline --branch branch-north --service payments-api --format json > result.json
```
*You should see:* in the summary, `dns  11 observed, 6 slow, median 800.6, p95 1001.6`. With `app=200`, req-003's app (245 ms) now gets a `*`. `result.json` contains the same data for other programs.

Step D, add your own claim (in Arabic, to test UTF-8). Create a file `my-claim.jsonl` in Notepad with **one line**:
```
{"kind":"claim","ts":"2026-12-10T09:07:00Z","branch":"branch-north","service":"payments-api","author":"ahmed","text":"المشكلة من الـ DNS","asserted_phase":"dns"}
```
Save it as UTF-8 in the project folder, then:
```powershell
py -m nir --db demo.db import my-claim.jsonl
py -m nir --db demo.db report --branch branch-north --service payments-api --out my-report.md
```
The report's claims section now checks your claim against the evidence. (Without `$env:PYTHONUTF8 = "1"` this step can crash; that is the known bug.)

### Optional: run the tests

```powershell
py -m unittest discover -s tests
```
*Expected on Linux:* `Ran 77 tests ... OK` with TShark, or `OK (skipped=12)` without. Not yet run on Windows.

## 8. Troubleshooting

| Problem | Cause | Fix |
|---|---|---|
| `py` is not recognized | Python launcher missing | use `python`, or reinstall Python with "Add to PATH" |
| `No module named nir` | you are not in the project folder | run the `cd` command from step 4 |
| `UnicodeEncodeError` | Arabic/non-English text without UTF-8 mode | run `$env:PYTHONUTF8 = "1"` and retry |
| `tshark not found` | TShark not installed or not on PATH | set `$env:NIR_TSHARK` as in Demo 3 |
| `already imported (same sha256), skipped` | you imported the same file twice | normal; nothing to fix |
| browser says "can't reach" | viewer not running | run `serve` again and keep the window open |
| The page shows only one line of text, e.g. "Open the dashboard with: dir3 dashboard" | ANOTHER program (not nir) is using port 8765 | use `START_PROJECT.bat` or `NIR.bat dashboard`: nir now sees the port is taken, moves to 8766 (or the next free one), prints the real address and opens it for you |
| `no free port in 8765-8784` | 20 ports in a row are taken | close the other programs, or `NIR.bat dashboard --port 9000` |
| dashboard is empty after `NIR.bat add ...` | data went to a different database | update: `NIR.bat` now always uses `incidents.db` in the project folder, the same file `START_PROJECT.bat` shows |
| import prints `rejected ...` and exit code 1 | a line is invalid (for example a time without timezone) | read the reason printed; fix that line |
| `sh demo.sh` doesn't work | it is a Linux script | use the commands in this guide instead |

## 9. What would be needed for a real GUI

Today: CLI + read-only web page. A real GUI would need (estimates): a `start.ps1` double-click launcher (about 1 hour), a file upload and import form in the web page (1 to 2 days), and packaging as a Windows `.exe` (2 to 4 days). See [DEVELOPMENT_ROADMAP.md](archive/DEVELOPMENT_ROADMAP.md).
