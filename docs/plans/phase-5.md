# Phase 5 plan: simple GUI on the local viewer

Builds on `nir serve` / `nir dashboard` (127.0.0.1 only, no external assets, no new dependency).

- **Input**: one form: drop zone (drag and drop or click; any file `nir add` understands, including
  pcap/pcapng, HAR, curl output, Sysmon export, .zip), branch and service with suggestions from what
  is already imported. Upload goes through the existing token- and origin-checked `/upload`.
- **Simple view** (default, and shown right after an upload): one plain-English sentence, e.g.
  "Most of the delay was TLS handshake to collector.example.com: 447 ms." (the longest slow step;
  if nothing is slow, "No step was slower than its limit. The longest step was ..."), a plain
  explanation of that step, other slow steps, errors (DNS SERVFAIL...), how many steps are unknown,
  and the five slowest connections (request, server, total measured, biggest step). Per-request
  "where the delay started" findings are one click away.
- **More details** (`?view=details`): per request, every step in plain words ("Finding the server",
  "Connecting", ...), its result, what it means, and where the number came from (file:line and
  packet frame of both moments) or why it is unknown plus the hint; a legend of every mark
  (unknown, ambiguous, skipped, -, *, ~, !, FAIL); then the existing tables and waterfalls.
- Logic in `nir/gui.py` (pure functions, unit-tested); HTML in `nir/web.py`.
- No new dependency (anything nicer, e.g. a charting library, goes on the downloads list).
