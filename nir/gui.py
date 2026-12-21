"""Plain-English pieces of the simple GUI (phase 5): one answer, the slowest connections, and
words for every phase and mark. Pure functions over a timeline.Analysis, no I/O, no new
dependency; nir/web.py renders them."""
from __future__ import annotations

from .schema import PHASES
from .timeline import PHASE_LABEL

# What each phase means, for someone who has never read a packet capture.
PLAIN = {
    "dns": ("Finding the server", "The computer asked a DNS server which address the name (for example "
            "collector.example.com) has. Slow here: the DNS server or the path to it."),
    "tcp": ("Connecting", "The computer opened a connection to the server (TCP handshake). This takes one round "
            "trip, so slow here usually means a long or congested network path, or a lost packet."),
    "tls": ("Securing the connection", "Client and server agreed on encryption keys (TLS handshake). Slow here: "
            "network round trips, or a busy server doing the cryptography."),
    "app": ("Waiting for the server", "The request was sent and the computer waited for the first byte of the "
            "answer (time to first byte). Slow here: the server application or what it depends on (database, "
            "other services)."),
    "transfer": ("Downloading the answer", "From the first to the last byte of the answer. Slow here: a large "
                 "answer, little bandwidth, or packet loss."),
    "dns+tcp": ("Finding the server and connecting", "The tool that recorded this measured both steps together, "
                "so they cannot be separated."),
    "dns+wait": ("Finding the server or waiting for a free connection", "k6 measured both together ('blocked'), "
                 "so they cannot be separated."),
}

MARKS = [
    ("unknown", "The evidence does not contain both moments needed for this number. NIR never estimates it; the "
                "details say what to record next time."),
    ("ambiguous", "The evidence contradicts itself (for example packets missing from the capture), so no number "
                  "is given."),
    ("skipped", "The step did not happen, for example a reused connection needs no new DNS lookup or handshake."),
    ("-", "No source in this evidence records this step (for example TLS on plain HTTP)."),
    ("*", "Slower than the limit for this step (the limits are listed below the table)."),
    ("~", "The number is real, but it was joined to this request by name and order (for example a DNS answer "
          "matched by host name), not by an ID both sides share."),
    ("!", "Two sources measured this step and disagree; both numbers are in the details."),
    ("FAIL", "The step finished with an error (for example the DNS server answered SERVFAIL); the time is real."),
]


def _host(t, phase: str) -> str | None:
    for e in t.events:
        if e.phase == phase and e.host:
            return e.host
    return next((e.host for e in t.events if e.host), None)


def _ms(x: float) -> str:
    return f"{x:.1f} ms" if x < 10 else f"{x:,.0f} ms"


def _candidates(a):
    """(duration_ms, slow, request, phase) for every measured phase and usable composite."""
    out = []
    for t in a.requests:
        for p in PHASES:
            ph = t.phases[p]
            if ph.status == "observed" and ph.duration_ms is not None:
                out.append((ph.duration_ms, ph.slow, t, p))
        for name, c in t.composites.items():
            if c.status == "observed" and c.duration_ms is not None and not any(
                    t.phases[p].status == "observed" for p in name.split("+") if p in t.phases):
                out.append((c.duration_ms, c.slow, t, name))
    return out


def simple_answer(a) -> dict:
    """{"headline": one sentence, "lines": supporting sentences, "phase", "host", "ms", "request"}."""
    cands = _candidates(a)
    unknown = sum(1 for t in a.requests for p in PHASES if t.phases[p].status in ("unknown", "ambiguous"))
    failed = [(t, p) for t in a.requests for p, ph in t.phases.items() if ph.failure]
    lines = []
    if not a.requests:
        return {"headline": "No requests found for this branch and service yet. Add a file above.",
                "lines": [], "phase": None, "host": None, "ms": None, "request": None}
    if not cands:
        head = (f"NIR found {len(a.requests)} request(s) but none of their steps could be timed from this "
                "evidence. Open \"More details\" to see what is missing.")
        return {"headline": head, "lines": [], "phase": None, "host": None, "ms": None, "request": None}
    slow = [c for c in cands if c[1]]
    ms, is_slow, t, p = max(slow or cands, key=lambda c: c[0])
    host = _host(t, p)
    where = f" to {host}" if host else ""
    label = PLAIN.get(p, (PHASE_LABEL.get(p, p), ""))[0]
    if is_slow:
        name = PHASE_LABEL.get(p, p).split(' (')[0]
        if name[1:2].islower():
            name = name[0].lower() + name[1:]   # "application response", but "DNS resolution"
        head = f"Most of the delay was {name}{where}: {_ms(ms)}."
        lines.append(f"In plain words: {label.lower()} took {_ms(ms)} (request {t.request_id}). "
                     + PLAIN.get(p, ("", ""))[1])
        others = sorted({PHASE_LABEL[c[3]].split(" (")[0] for c in slow if c[3] != p and c[3] in PHASE_LABEL})
        if others:
            lines.append("Other slow steps: " + ", ".join(others) + ".")
    else:
        head = (f"No step was slower than its limit. The longest step was "
                f"{PHASE_LABEL.get(p, p).split(' (')[0]}{where}: {_ms(ms)}.")
    if failed:
        t2, p2 = failed[0]
        lines.append(f"Error: {PHASE_LABEL[p2]} of request {t2.request_id} {t2.phases[p2].failure}.")
    if unknown:
        lines.append(f"{unknown} step(s) could not be timed from this evidence and are shown as unknown; a delay "
                     "there cannot be ruled out. \"More details\" says what to record next time.")
    return {"headline": head, "lines": lines, "phase": p, "host": host, "ms": ms, "request": t.request_id}


def slowest_connections(a, n: int = 5) -> list[dict]:
    """The n requests with the longest total measured time, each with its biggest step."""
    rows = []
    for t in a.requests:
        steps = [(c[0], c[3]) for c in _candidates(a) if c[2] is t]
        if not steps:
            rows.append({"request": t.request_id, "host": _host(t, "app"), "total_ms": None,
                         "biggest": None, "biggest_ms": None, "finding": t.finding})
            continue
        big_ms, big = max(steps)
        rows.append({"request": t.request_id, "host": _host(t, big), "total_ms": sum(s[0] for s in steps),
                     "biggest": big, "biggest_ms": big_ms, "finding": t.finding})
    rows.sort(key=lambda r: -(r["total_ms"] or -1))
    return rows[:n]
