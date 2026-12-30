# Stallmark

**Find where the delay started.** An offline network incident recorder.

**When a web request was slow, Stallmark tells you where the time went.** You give it the evidence you
already have (a packet capture, a browser HAR file, curl output, a Sysmon export and more), and it
answers in one plain sentence, for example *"Most of the delay was TLS handshake to
collector.example.com: 447 ms."* Every number links back to the exact file line or packet it came
from, and what the evidence cannot show stays **unknown**: Stallmark never guesses. The one estimate it makes, how much of a wait
was network travel, is labelled as an estimate.

Your files stay on your own computer (Windows, Linux, macOS). It needs only Python, and uses
Wireshark's TShark for packet captures. The one feature that contacts the internet is the live
check below, and only when you press its button.

![Stallmark: one answer for a slow request, with the slowest connections](docs/images/gui-simple.png)

**New here?** [How to use it](how-to-use/README.md) · [How we made it, step by step](how-we-make/README.md)
(both in Egyptian Arabic and English).

> The command is called `nir` (network incident recorder), so you will see that name in commands.
> "Branch" means a network site (for example `cairo-office`), not a git branch.

## Quick start (3 steps)

**Windows**

1. Install [Python 3.10 or newer](https://www.python.org/downloads/) (if its installer
   shows the box "Add python.exe to PATH", tick it) and, for packet captures, [Wireshark](https://www.wireshark.org/download.html).
2. Download this repository (**Code** > **Download ZIP**, then right-click the zip and choose **Extract All**) and
   double-click **`START_NIR.bat`** in the extracted folder. If Windows shows a security warning, press **Run**: it asks
   this about every file from the internet. The first time it installs Stallmark
   into the folder (about a minute), then your browser opens on http://127.0.0.1:8765/.
3. Drop your file on the page, type the branch and service, and press
   **Find where the delay started**. (`START_NIR.bat demo` shows an example incident.)

Optional: double-click **`DESKTOP_ICON.bat`** once to get a Stallmark icon on your desktop.
The version you are running is written at the bottom of every page.

**Linux / macOS**

1. Install Python 3.10+ and TShark (`sudo apt install tshark`, or Wireshark on macOS).
2. In the repository folder: `python3 -m nir --db incidents.db dashboard`
3. Drop your file on the page, as above.

Step-by-step guides for beginners: [English](how-to-use/README.en.md) ·
[العربي المصري](how-to-use/README.ar.md).

## What you see

**First page**: drop a file, or press one of the 14 ready examples: the one that sounds like your problem.

![Welcome page with the upload box and the ready examples](docs/images/welcome.png)

**Simple view** (the picture at the top): one answer, what it means, and the slowest connections.
Click a connection to follow it step by step. There is a dark mode too.

![One request step by step, in dark mode](docs/images/journey-dark.png)

**When the request did not work at all**: where it stopped, what that means, and what to check first. A name that
does not exist, a refused or silent server, a firewall, a cut connection, an error page, a company proxy, or a
recording that stopped too early ("at least 8,977 ms").

![The DNS server found no address: the name is misspelled](docs/images/broken.png)

**More details**: every step of every request in plain words, and where each number came from
(file and line, or packet number). An unknown step says why and what to record next time.

![More details view: each step with its result, its meaning and its source line](docs/images/gui-details.png)

**Check my internet now**: is it the router (or Wi-Fi), or the line beyond it (usually the internet
provider)? One button, no commands. It pings the router and three public servers for about 12
seconds, and says "cannot tell" when the evidence is not clear (the picture shows made-up numbers).

![The live check: the router is quick, the line beyond it is slow](docs/images/check.png)

**Was it the network or the server?** Click "Waiting for the server" on any request: the wait is divided into
network travel and the server's own work, as a labelled estimate, or with the reason why it cannot be divided.

**Compare**: a good day beside a slow one, and the step that grew most (made-up data).

![Two days side by side, with the step that grew most](docs/images/compare.png)

**Saved data**: everything that is kept on your computer, its size, and a button that deletes it for good.
**Print or save as PDF** and **Report** let you pass an answer on.

**Arabic**: one press switches every page to Egyptian Arabic, right to left. Reports stay in English.

![The simple view in Egyptian Arabic](docs/images/gui-arabic.png)

Marks used everywhere: `unknown` = the evidence does not show this step; `ambiguous` = sources or
packets disagree or are missing, so no number is given; `*` = slower than the limit; `~` = joined
by name and order (inferred), not by an ID; `!` = two sources disagree by more than max(5 ms, 10 %);
`FAIL` = the step failed (for example DNS SERVFAIL). All screenshots show made-up
data, not real traffic.

## How well does it work? (hard tests)

Stallmark is checked against known answers and against independent tools, not only against itself.
Full report with every failure and its root cause: [`docs/HARD_TESTS_REPORT.md`](docs/HARD_TESTS_REPORT.md).

| what was tested | cases | pass | fail | not run |
|---|---:|---:|---:|---:|
| Known-answer lab: delays added on purpose (slow DNS, high RTT, slow TLS, slow server, lost packets), real curl and headless Chrome; Stallmark must blame the right step and match TShark within 1 ms | 88 | 68 | 8 | 12 |
| Honesty: evidence or packets deleted; Stallmark must say `unknown`, never guess | 538 | 534 | 0 | 4 |
| Public captures (Wireshark and Zeek test files) compared with TShark's own timings, plus IPv6, out-of-order and truncated copies | 151 | 131 | 0 | 20 |
| Bad input: 2,200 fuzzed files for 11 importers and 29 command-line mistakes; no crash, a clear message | 2229 | 2229 | 0 | 0 |
| Very large capture (427 MB, 4.1 million packets), under 4 GB of memory | 3 | 3 | 0 | 0 |
| **all** | **3009** | **2965** | **8** | **36** |

None of the 8 failures is a wrong number: 3 are Chrome's own behaviour and 5 are a wrong expectation of our lab. "Not run" means
that the capture holds nothing to check, or that a run would repeat another. Besides these there are 469 normal tests, and
mutation tests: bugs put in on purpose, to see whether the tests notice.

## Honest limitations

- **It measures, it does not explain.** Stallmark says which step was slow and by how much, not why the
  server or network was slow.
- **It sees only what your evidence saw.** Without a TLS key log saved during the recording, the time
  inside HTTPS, HTTP/2 and HTTP/3 (server wait and download) is unknown. `RECORD_WITH_KEYS.bat`
  opens a browser that saves one. Never share that file: with the capture, it opens your traffic.
- **Browser tricks are invisible.** Chrome opens spare and backup connections; time spent waiting
  for one of them (for example after a lost SYN) is visible neither to Stallmark nor in Chrome's own HAR.
- **Databases, SSH and mail are only half measured.** Stallmark times how long their connection took to open. For
  the rest it gives a clue (the longest silence), because it cannot tell their questions from their answers.
- **Memory follows the number of requests, not the file size.** A 1 GB recording of large downloads needed about
  0.5 GB of memory, but 427 MB of very small packets (4 million packets, more than 300,000 requests) needed about
  3.7 GB. Big captures are divided by connection and read in parts, so no connection is cut or counted twice.
- **Lab delays were added in user space.** The cloud machine has no kernel `netem`; the same lab
  with real `tc netem` (for example in WSL) has not been run yet.
- **"Beyond the router" is strong evidence, not proof.** The live check cannot see inside the
  provider's network, and a VPN changes what is measured.
- **Few Windows computers.** On one Windows laptop the viewer opened in English and Arabic, adding a
  file gave the right answer for the lab capture, and the Compare page, the desktop icon, the sync at
  start and the live check worked. A real recording with `RECORD_WITH_KEYS.bat` there gave the
  server's time, after a fault with packets captured out of order was fixed. The 459 normal tests of version 0.4.0 were also run there: 457 passed
  and 2 were skipped (of the 469 now, 468 and 1 on the clean Windows 11 below). The first start from the zip was also tried on clean Windows 11 and
  Windows Server 2025 machines of GitHub, without Python and Wireshark at first (`tests/first_start`). Those are virtual
  machines: no second real computer has been tried.

## Future work (not built yet)

The plan is to **first ship one strong version that anyone can use**, and only then grow it, so
that the hard tests find problems while the project is still small. These come later, as a new
stage:

- **A data collector running in each branch**: a small service that records captures and timings
  all the time, so the evidence is already there when an incident happens.
- **Multiple users and an API**: shared incidents, accounts, and an HTTP API for other tools.
- **An enterprise edition**: central dashboards across many branches, alerting and
  long-term storage.

Other ideas from the competitor study (`docs/COMPETITOR_STUDY.md`) are listed there as
nice-to-have.

## Reference

Supported evidence: Stallmark's own event files, packet captures (HTTP/1.1, HTTP/2 and
HTTP/3; with a TLS key log also inside HTTPS), curl, HAR (Chrome, Firefox and others), k6, blackbox_exporter, Zeek logs, OpenTelemetry traces and
Sysmon Event 3/22. It reports DNS resolution, TCP connect, TLS, application response (time to
first byte) and response transfer. Failed lookups, refused, silent and cut connections are listed too. Dependencies and tool licenses:
[`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md). Decisions taken while building:
[`docs/DECISIONS.md`](docs/DECISIONS.md).
Commands, guarantees, data sets, code layout: [`docs/REFERENCE.md`](docs/REFERENCE.md).
Developers: `sh demo.sh` builds the demo database and runs the tests; the captured output is in
[`examples/demo-output.txt`](examples/demo-output.txt).

## License

[MIT](LICENSE). Test data and tools from others keep their own licenses: [`docs/THIRD_PARTY.md`](docs/THIRD_PARTY.md).
