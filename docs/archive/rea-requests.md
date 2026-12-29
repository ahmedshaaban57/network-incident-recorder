# REA requests (Phase 2a)

**No entries.** A request is written only for a closed tool whose terms allow analysis. None qualifies:

* **Fiddler Everywhere**: EULA §1.2.4(b) forbids it. Quote: "disassemble, decompile or 'unlock', decode or otherwise reverse translate or engineer" (partial quote, see `docs/COMPETITOR_STUDY.md` section 6), https://www.telerik.com/purchase/license-agreement/fiddler-everywhere
* **HttpWatch Basic** and **Charles Proxy**: no reverse-engineering clause was found, but I could only read their licences through a summarising fetch tool, not verbatim, and silence is not permission. Not treated as allowed.
* The task also says not to download or run any closed tool.

## What Ahmed could analyze instead (legal, no tool insides)
1. **Their exported output**, produced by him from his own traffic: a HAR export from Fiddler Everywhere and from Charles, a HttpWatch `.hwl`/HAR/CSV export of a request whose true timings we know from the lab (`fixtures/lab-capture/`). Questions: do `dns`/`connect`/`ssl` `-1` values mean "skipped" or "unknown" (as in finding B2)? Is `ssl` included in `connect` (as in HAR 1.2 and in mitmproxy, M1)? What do `wait` and `receive` correspond to against the pcap?
2. If Ahmed, after reading the full HttpWatch and Charles licences himself, decides analysis is allowed, a request can be added here with: official download URL, version, the file to analyze, and the questions above.
