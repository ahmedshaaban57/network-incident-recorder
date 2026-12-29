# 3. Did we use REA? For what, and how?

**Short answer:** yes, to learn exactly how other tools measure time. **REA wrote no code in this project**, and Stallmark does not need it to run.

## What is REA?

**Reverse Engineer Anything**: an open-source tool (package `rea-agents`, MIT licence, [on GitHub](https://github.com/morluto/rea)) with 285 small analysis tools inside. We started with version 7.0.0 and moved to 7.1.0.

**Reverse engineering** means studying a finished thing to learn how it works, like opening a watch to see the gears.

## Why did we need it?

Stallmark reads files from many tools. Each one says something like "connect took 50 ms". Does that 50 include DNS or not? If we misread it, we blame an innocent step. So instead of guessing, **we ran the tools and measured**.

## How we ran it, step by step

1. We installed it inside the project, in `tools/rea/`, with a fixed version.
2. Claude had no ready-made REA connector. So a small program was written, [`tools/rea_mcp.py`](../tools/rea_mcp.py), that starts REA locally and talks to it over **MCP** (a standard way for a program to ask a tool to do something and get the answer).
3. We asked it things like "inspect this capture" or "run this command and record what happened".
4. Every question and raw answer was saved in [`docs/evidence/`](../docs/evidence/), so anyone can check them.
5. [`tools/rea_evidence.sh`](../tools/rea_evidence.sh) repeats all the calls.

## Which REA tools did we use?

Counted from the saved 7.1.0 files (36 calls):

| Tool | Calls | What it did |
|---|---:|---|
| `inspect_packet_capture` | 16 | Read packet files (it uses TShark inside) |
| `capture_process_scenario` | 6 | Ran a program and recorded what happened |
| `search_guidance` | 6 | Searched REA's own guidance; 5 of the 6 found nothing |
| `inspect_go_binary` | 3 | Facts about programs written in Go |
| `inspect_web_network_capture` | 2 | Read HAR files |
| `inspect_pcap_client`, `inspect_pcap_capture`, `inspect_elf_dependencies` | 1 each | One machine in a capture, one capture, one program's libraries |

## What did we learn?

Every finding has an id; details are in [UPSTREAM_FINDINGS.md](../docs/UPSTREAM_FINDINGS.md). The main ones:

| Id | What we found | What we did about it |
|---|---|---|
| **T1** | When a DNS question is lost and sent again, TShark can measure from the **first** question (1.0019 s) | We measure from the first question, because the user was waiting since then |
| **T2 / C3** | TShark's `http.time` includes the download (143.97 ms), while the first byte came at 100.7 ms | We split "waiting for the server" from "downloading" |
| **C1** | curl writes `connect = 0` on a reused connection | We say `skipped`, not "took zero" |
| **M1** | mitmproxy does not separate DNS from connect, and its total counts time twice (1607 instead of 808 ms) | A combined step, `dns+tcp` |
| **K1** | k6 hides DNS inside a field called `blocked` | A combined step, `dns+wait` |
| **T3** | Go programs retry DNS with a new id, so a 1 second delay looks like 0.4 ms | We link the question to its retry |
| **L1** | In TLS 1.3 the server sends data after the handshake that looks like a response | We do not count it as the response |
| **Q1–Q4** | QUIC has no TCP, and the request is encrypted | We time only the handshake; the rest is `unknown` |

## Limits of REA (say this if asked)

- REA reads packets using **TShark** inside, so it is not independent of TShark. That is why the hard tests also compare with Zeek and Suricata.
- REA **could not** decrypt HTTPS. That part used TShark with a key log and is labelled as not REA.
- **No closed program was reverse engineered.** The tools we studied are open source, or were simply run to see their output. Closed products were studied only from public documentation, because their licences forbid more or are unclear. [rea-requests.md](../docs/archive/rea-requests.md) has no requests in it.

## If someone asks "what did you use REA for?"

> "To confirm what each tool means by its numbers. The tools ran in an isolated lab, REA analysed the output, and the measuring rules follow what we saw. Every question and answer is saved in the repository. REA wrote no code, and the program runs without it."

---

[Previous](02-technologies.en.md) · [Index](README.md) · [Next](04-story.en.md) · [العربي](03-rea.ar.md)
