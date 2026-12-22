# 2. Technologies and tools

## Inside the program

| What | Used for | Why we chose it |
|---|---|---|
| **Python** (3.10 or newer) | all the program code in `nir/` | easy to read and available on every system |
| **Only Python's standard library** | the server, reading JSON and XML, hashing | no extra package to install, so fewer problems and less risk |
| **SQLite** | storing events | one file, no server, comes with Python |
| **TShark** | reading pcap files and understanding the protocols | the command-line version of Wireshark, mature and trusted |
| **HTML, CSS and JavaScript** | the interface | no framework and nothing loaded from the internet |
| **Batch and PowerShell** | `START_NIR.bat` and installing on Windows | present on every Windows |

**Understand TShark's role:** we did **not** write a packet reader. TShark tells us "frame 29 is a DNS question and its answer is frame 31". Our work is deciding the start and the end, joining steps to a request, handling what is missing, and giving an answer. We run it as a separate program and copy none of its code.

**Windows' own programming interface (`iphlpapi.dll`):** the live internet check asks Windows directly for the router's address and sends pings through it. We do not run `ping` or `ipconfig` and read their text, because Windows prints it in the language of the computer. Python calls the interface through its built-in `ctypes`.

## Tools whose files we understand

curl, HAR files (from mitmproxy, Playwright/Chrome and Firefox), k6, blackbox_exporter, Zeek, OpenTelemetry (OTLP/JSON) and Sysmon. Each has an adapter in `nir/adapters/`.

| Tool | What it is |
|---|---|
| **curl** | sends one request and can print its timings |
| **HAR** | a file with a browser's requests and their timings |
| **mitmproxy** | a proxy that requests pass through and that records them |
| **k6** | puts load on a server and measures |
| **blackbox_exporter** | tries a site regularly and times each step |
| **Zeek** | watches a network and writes logs |
| **OpenTelemetry** | a standard way for programs to record how long their parts take |
| **Sysmon** | a Microsoft tool that logs which program opened which connection. It has no durations, so they are unknown |

## Only in the lab and the tests

You do not need these to use the program:

- **tcpdump:** records packets on Linux.
- **Network namespace:** an isolated virtual network inside Linux. We tested there without touching a real one.
- **Lab servers we wrote:** DNS, HTTP, HTTPS and QUIC servers that delay on demand.
- **tun_netem.py:** a program we wrote to delay or drop packets, because the cloud machine lacks Linux's `netem`.
- **aioquic:** a QUIC client and server for the lab.
- **Node.js:** its built-in HTTP/2 server, which our lab server uses.
- **Firefox and geckodriver:** the real Firefox, driven by Mozilla's own tool, to check its captures and HAR files.
- **Go:** small programs that produce real OpenTelemetry data.
- **Playwright and Chrome:** a real browser driven automatically.
- **Suricata:** a network monitoring tool we compared with.
- **unittest:** the test system that comes with Python.
- **GitHub Actions:** used to run the tests on Linux and Windows. Now it runs only by hand.

## Tools for building

- **Claude (Claude Code by Anthropic):** an AI assistant that wrote the code, tests and documents at Ahmed's request and direction. Nearly every commit says so (`Co-Authored-By: Claude`).
- **REA:** to analyse how other tools behave, not to write code. [Its page](03-rea.en.md).
- **Git and GitHub:** keeping the code and its history.

All versions and licenses are in [THIRD_PARTY.md](../docs/THIRD_PARTY.md).

---

[Previous](01-concepts.en.md) · [Index](README.md) · [Next](03-rea.en.md) · [العربي](02-technologies.ar.md)
