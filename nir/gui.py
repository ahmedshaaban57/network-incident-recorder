"""Plain-English pieces of the simple GUI (phase 5): one answer, the slowest connections, and
words for every phase and mark. Pure functions over a timeline.Analysis, no I/O, no new
dependency; nir/web.py renders them."""
from __future__ import annotations

from . import failures, i18n, programs, trouble, waiting
from .brand import NAME
from .i18n import tr
from .schema import COMPOSITES, PHASES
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

# Who does each step, and so who can fix it. The connection check (nir/network.py, nir/livecheck.py)
# answers the part these cannot: whether the way itself is slow to every server.
WHO = {
    "dns": "your computer asks, and a DNS server answers. It is usually run by your internet provider, or a public one such "
           "as 8.8.8.8.",
    "tcp": "your computer and the server. The time is one trip there and back, through your Wi-Fi, your router, your internet "
           "provider and the distance.",
    "tls": "your computer and the server, with one or two more trips over the same way.",
    "app": "the server and its programs. One trip over the network is included.",
    "transfer": "the server sends and your line receives. The slowest part on the way sets the speed: the server, your "
                "internet provider, or your Wi-Fi.",
}

MARKS = [
    ("unknown", "The evidence does not contain both moments needed for this number. " + NAME + " never estimates it; the "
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
    if x < 0.05:
        return tr("under 0.1 ms")
    return f"{x:.1f} ms" if x < 10 else f"{x:,.0f} ms"


def steps(t) -> list:
    """(name, PhaseResult) in the order a request happens. A composite that a tool measured as one
    (for example dns+tcp) stands in for its parts when none of them was measured alone."""
    usable = {n: c for n, c in t.composites.items()
              if c.status == "observed" and not any(t.phases[p].status == "observed" for p in COMPOSITES[n])}
    out, done = [], set()
    for p in PHASES:
        name = next((n for n in usable if p in COMPOSITES[n]), None)
        if name is None:
            out.append((p, t.phases[p]))
        elif name not in done:
            done.add(name)
            out.append((name, usable[name]))
    return out


def _candidates(a):
    """(duration_ms, slow, request, phase) for every measured phase and usable composite."""
    out = []
    for t in a.requests:
        out += [(ph.duration_ms, ph.slow, t, p) for p, ph in steps(t)
                if ph.status == "observed" and ph.duration_ms is not None]
    return out


def names(p: str) -> tuple:
    """(English name, name in the reader's language or ""). The Arabic pages keep the English names of the steps
    in view, because those are the ones the reader meets at work, in class and in other tools."""
    name = PLAIN.get(p, (PHASE_LABEL.get(p, p), ""))[0]
    return name, "" if i18n.current() == "en" else tr(name)


def plain(p: str) -> tuple:
    """(short name, meaning) of a phase in the reader's language; "English (translation)" if not English."""
    english, local = names(p)
    return f"\u2068{english}\u2069 ({local})" if local else english, tr(PLAIN.get(p, ("", ""))[1])


def _step_name(p: str) -> str:
    """The step inside a sentence: "application response", but "DNS resolution"."""
    if i18n.current() != "en":
        return plain(p)[0]
    name = PHASE_LABEL.get(p, p).split(" (")[0]
    return name[0].lower() + name[1:] if name[1:2].islower() else name


# A page sends its requests close together: a request sent this long before a connection began belongs to
# the same visit, an older one says nothing about it.
SAME_VISIT_US = 10_000_000


def _not_waited_for(a, cands: list) -> list:
    """Those of `cands` on a connection without a request that provably delayed nobody: before the step was
    over, a request to the same server had been sent over another connection, and it got its answer."""
    if not any(c[2].idle for c in cands):
        return []
    answered: dict = {}
    for t in a.requests:
        ph = t.phases["app"]
        if ph.status == "observed" and not t.idle:
            answered.setdefault(_host(t, "app"), []).append(ph.start.ts_us)
    return [c for c in cands if c[2].idle and any(
        c[2].first_us - SAME_VISIT_US <= sent < dict(steps(c[2]))[c[3]].end.ts_us for sent in answered.get(_host(c[2], "tls"), ()))]


def _set_aside(cands: list) -> list:
    """One sentence on the slow connections that are not the answer because nothing waited for them."""
    if not cands:
        return []
    ms, _, t, p = max(cands, key=lambda c: c[0])
    n = len({id(c[2]) for c in cands})
    return [tr("Not the cause: a connection to {host} was slow ({step}, {ms}), but no request was sent on it, and a request to "
               "the same server got its answer without waiting for it.", host=_host(t, p), step=_step_name(p), ms=_ms(ms))
            + (" " + tr("Connections like this one: {n}.", n=n) if n > 1 else "")]


def simple_answer(a) -> dict:
    """{"headline": one sentence, "lines": supporting sentences, "phase", "host", "ms", "request", "slow"}.

    A connection without a request can only be the answer when no request was slow and every connection
    opened, and never when nothing waited for it."""
    every = _candidates(a)
    aside = _not_waited_for(a, every)
    cands = [c for c in every if not c[2].idle]
    unused = [c for c in every if c[2].idle and c not in aside]
    aside_lines = _set_aside([c for c in aside if c[1]])
    unknown = sum(1 for t in a.requests if not t.idle for _, ph in steps(t) if ph.status in ("unknown", "ambiguous") and not ph.failure)
    failed = [(t, p) for t in a.requests for p, ph in t.phases.items() if ph.failure and p != "tcp"]
    unopened = [t for t in a.requests if t.phases["tcp"].failure]
    nameless = [t for t in a.requests if failures.alone(t)]
    lines = []
    if not a.requests:
        seen = sorted({u.evidence.host for u in a.unjoined if u.evidence.phase == "dns" and u.evidence.host})
        if seen:
            return {"headline": tr("The recording holds DNS lookups but no connection after them, so there is no request to time."),
                    "lines": [tr("Names that were looked up: {names}.", names=", ".join(seen[:5]) + (" ..." if len(seen) > 5 else "")),
                              tr("Start recording first, then open the page or program, and record all traffic, not only DNS.")],
                    "phase": None, "host": None, "ms": None, "request": None, "slow": False}
        return {"headline": tr("No requests found for this branch and service yet. Add a file above."),
                "lines": [], "phase": None, "host": None, "ms": None, "request": None, "slow": False}
    bad = _went_wrong(a)
    worst = max(bad, key=lambda b: b[0], default=None)
    slowest = max((c[0] for c in cands if c[1]), default=None)
    if worst and (worst[0] >= slowest if slowest is not None else not unopened):
        return _trouble_answer(a, *worst, bad, unopened, slowest, aside_lines)
    if unopened and not any(c[1] for c in cands):   # nothing was slow, so the closed door is the answer
        t = max(unopened, key=lambda t: (t.phases["tcp"].status != "observed", t.phases["tcp"].duration_ms or 0))
        return _unopened_answer(t, a, unopened, [c for c in every if c[1]], aside_lines)
    carried, code = bool(cands), ""
    if not any(c[1] for c in cands) and any(c[1] for c in unused) or not cands:
        cands = [c for c in unused if c[1]] or unused
    if nameless and not any(ph.status == "observed" and not ph.failure for t in a.requests for ph in t.phases.values()):
        return _trouble_answer(a, 0, _most_repeated(a, nameless), "dns", bad, unopened, None, aside_lines)
    quiet = max((t for t in a.requests if (trouble.opened(t) or {}).get("wait_ms")), key=lambda t: trouble.opened(t)["wait_ms"],
                default=None)
    if quiet and trouble.opened(quiet)["wait_ms"] > a.thresholds["app"] and not any(c[1] for c in every) \
            and not any(t.phases["app"].status == "observed" for t in a.requests):
        ms = trouble.opened(quiet)["wait_ms"]
        return {"headline": tr("{host} was silent for {ms} at one point, but this is not HTTP, so it may not be a delay.",
                               host=_host(quiet, "tcp"), ms=_ms(ms)),
                "lines": trouble.opened_lines(quiet) + _program(quiet) + _more_trouble(a, []),
                "phase": "app", "host": _host(quiet, "tcp"), "ms": ms, "request": quiet.request_id, "slow": False, "clue": True}
    if not cands:
        n = len(a.requests)
        head = tr("{name} found 1 request, but none of its steps could be timed from this evidence. Open \"More "
                  "details\" to see what is missing.", name=NAME) if n == 1 else \
            tr("{name} found {n} requests, but none of their steps could be timed from this evidence. Open \"More "
               "details\" to see what is missing.", name=NAME, n=n)
        return {"headline": head, "lines": [], "phase": None, "host": None, "ms": None, "request": None, "slow": False}
    slow = [c for c in cands if c[1]]
    ms, is_slow, t, p = max(slow or cands, key=lambda c: c[0])
    host = _host(t, p)
    label, meaning = plain(p)
    step = _step_name(p) if is_slow or i18n.current() != "en" else PHASE_LABEL.get(p, p).split(" (")[0]
    where = tr("{step} to {host}", step=step, host=host) if host else step
    if is_slow and t.idle:
        head = tr("The slowest step was {where}: {ms}, on a connection that carried no request.", where=where, ms=_ms(ms))
        lines.append(tr("The recording cannot show whether you waited for it. If a page did not open, start here. If every page "
                        "opened, the browser probably kept this connection in reserve."))
        if carried:
            lines.append(tr("In the requests themselves, no measured step was slower than its limit."))
    elif is_slow:
        head = tr("Most of the delay was {where}: {ms}.", where=where, ms=_ms(ms))
        lines.append(tr("In plain words: {step} took {ms} (request {request}).", step=label.lower() if i18n.current() == "en" else label, ms=_ms(ms),
                        request=t.request_id) + ("" if p == "app" and t.proxied else " " + meaning))
        if p == "app" and t.proxied:
            lines.append(trouble.proxy_text(t))
        elif p == "app" and t.phases["app"].split and t.phases["app"].split.status != "short":
            lines.append(waiting.headline(t.phases["app"].split))
        others = sorted({PHASE_LABEL[c[3]].split(" (")[0] if i18n.current() == "en" else plain(c[3])[0]
                         for c in slow if c[3] != p and c[3] in PHASE_LABEL})
        if others:
            lines.append(tr("Other slow steps: {steps}.", steps=tr(", ").join(others)))
    else:
        head = tr("No step was slower than its limit. The longest step was {where}: {ms}.", where=where, ms=_ms(ms))
        broken = next((x for x in a.requests if trouble.http_error(x).startswith("5")), None)
        if broken:   # nothing was slow, but the reader did not get the page
            lines.append(head)
            head, t, p, code = trouble.http_error_text(trouble.http_error(broken), broken.proxied), broken, "app", trouble.http_error(broken)
    # what the headline already says is not said again
    lines += trouble.opened_lines(t) + aside_lines + _program(t) + [x.removeprefix(head).strip() for x in _more_trouble(a, [t])]
    if unopened:
        lines.append(tr("Connections that never opened: {n}. For example {host}: {failure}.", n=len(unopened),
                        host=_host(unopened[0], "tcp"), failure=unopened[0].phases["tcp"].failure))
    failed = [(x, p2) for x, p2 in failed if not failures.alone(x) and x.phases[p2].status == "observed"]
    if failed:
        t2, p2 = failed[0]
        lines.append(tr("Error: {step} of request {request} {failure}.", step=tr(PHASE_LABEL[p2]), request=t2.request_id,
                        failure=t2.phases[p2].failure))
    if unknown:
        tail = tr("a delay there cannot be ruled out. \"More details\" says what to record next time.")
        lines.append((tr("1 step could not be timed from this evidence;") if unknown == 1 else
                      tr("{n} steps could not be timed from this evidence;", n=unknown)) + " " + tail)
    return {"headline": head, "lines": lines, "phase": p, "host": host, "ms": ms, "request": t.request_id, "slow": is_slow,
            **({"error": code} if code else {})}


def _went_wrong(a) -> list:
    """(ms, request, step) of every step that ended without its result after the reader had waited for it:
    a request cut off or still waiting past its limit, a stopped handshake, a DNS server that never answered."""
    out = []
    for t in a.requests:
        for p in ("dns", "tls", "app"):
            ph = t.phases[p]
            if ph.status == "unknown" and (ph.failure or (ph.pending_ms or 0) > ph.threshold_ms):
                out.append((trouble.lasted_ms(ph), t, p))
    return out


def _most_repeated(a, unfound: list):
    """The failed lookup to show first: the name asked for most often, and a full name before a bare word."""
    names: dict = {}
    for t in unfound:
        names.setdefault(_host(t, "dns"), []).append(t)
    return max(names.items(), key=lambda kv: ("." in (kv[0] or ""), len(kv[1])))[1][0]


def _more_trouble(a, told: list) -> list:
    """One line each for the other things that went wrong. `told` are the requests the headline already covers."""
    told = {id(t) for t in told}
    lines = []
    bad = [(t, p) for _, t, p in _went_wrong(a) if id(t) not in told]
    if bad:
        t, p = bad[0]
        ph = t.phases[p]
        lines.append(tr("Requests that never got an answer: {n}. For example {host}: {failure}.", n=len(bad), host=_host(t, p) or t.request_id,
                        failure=ph.failure or trouble.pending_text(ph.pending_ms)))
    unfound = [t for t in a.requests if id(t) not in told and failures.alone(t) and trouble.kind(t.phases["dns"]) == "lookup"]
    if unfound:
        t = _most_repeated(a, unfound)
        lines.append(tr("Names that DNS could not find: {n}. For example {host} ({rcode}). This is often harmless: programs try names "
                        "that do not exist.", n=len({_host(x, "dns") for x in unfound}), host=_host(t, "dns"), rcode=t.phases["dns"].end.failure))
    errors: dict = {}
    for t in a.requests:
        code = trouble.http_error(t)
        if code:
            errors.setdefault((code, t.proxied), []).append(t)
    for (code, proxied), ts in sorted(errors.items(), key=lambda kv: (kv[0][0] < "500", kv[0])):
        lines.append(trouble.http_error_text(code, proxied) + " " + tr("Requests: {n}, for example {request}.", n=len(ts), request=ts[0].request_id))
    return lines


def _trouble_answer(a, ms: float, t, p: str, bad: list, unopened: list, slowest, aside_lines: list) -> dict:
    """The answer when the worst thing in the recording is a step that never gave its result."""
    ph, host = t.phases[p], _host(t, p)
    what, at_least = trouble.kind(ph), _ms(ms)
    if p == "dns":
        head = tr("The DNS server found no address for {host}: {rcode}.", host=host, rcode=ph.end.failure) if what == "lookup" else \
            tr("The DNS server could not be reached, so there is no address for {host}.", host=host) if what == "unreachable" else \
            tr("The DNS server never answered the question for {host}.", host=host)
    elif ph.pending_ms is not None:
        head = tr("{host} had not answered yet when the recording ended: at least {ms}.", host=host, ms=at_least)
    elif what == "alert":
        head = tr("The encrypted connection to {host} was stopped before any request.", host=host)
    elif p == "tls":
        head = tr("The connection to {host} ended while it was being secured.", host=host)
    elif " by the client " in (ph.start.failure or ""):
        head = tr("{host} had not answered after {ms}, and the client stopped waiting.", host=host, ms=at_least)
    else:
        head = tr("{host} cut the connection after {ms} without answering.", host=host, ms=at_least)
    lines = [tr("What the recording shows: {failure}.", failure=ph.failure)] if ph.failure else []
    lines += trouble.meaning(p, ph)
    if slowest is not None:
        lines.append(tr("The slowest step that did finish took {ms}.", ms=_ms(slowest)))
    same = next((g for g in failures.groups(a) if any(x is t for x in g.requests)), None)
    if same:
        first, last = failures.times(same)
        lines.append(tr("It happened {n} times, from {first} to {last} UTC.", n=f"{same.count:,}", first=first, last=last))
    lines += _program(t) + aside_lines + _more_trouble(a, same.requests if same else [t])
    if unopened:
        lines.append(tr("Connections that never opened: {n}. For example {host}: {failure}.", n=len(unopened),
                        host=_host(unopened[0], "tcp"), failure=unopened[0].phases["tcp"].failure))
    return {"headline": head, "lines": lines, "phase": p, "host": host, "ms": ms or None, "request": t.request_id, "slow": False,
            "failed": True}


def _program(t) -> list:
    return [tr("The program that made this request: {program}.", program=programs.short(t.program))] if t.program else []


def _unopened_answer(t, a, unopened: list, slow: list, aside_lines: list) -> dict:
    """The answer when a connection never opened: what happened, what it proves, and what to check."""
    ph, host = t.phases["tcp"], _host(t, "tcp")
    if ph.status == "observed":
        head = tr("{host} refused the connection.", host=host)
        lines = [tr("In plain words: the computer at that address is on and it answered, but it said no. Usually the service "
                    "is not running, the port number is wrong, or a firewall rejects you."),
                 tr("Check first: is the service running on the server, and is the port right?")]
    elif trouble.kind(ph) == "unreachable":
        head = tr("{host} could not be reached.", host=host)
        lines = [tr("What the recording shows: {failure}.", failure=ph.failure)] + trouble.meaning("tcp", ph)
    else:
        head = tr("{host} never answered.", host=host)
        lines = [tr("In plain words: {failure}. Usually the server is off, the address is wrong, or a firewall drops the "
                    "packets without a word.", failure=ph.failure),
                 tr("Check first: do other sites open? If they do, the problem is on the way to this server or at the server.")]
    total, repeated = len(a.requests), failures.groups(a)
    same = next((g for g in repeated if any(x is t for x in g.requests)), None)
    if same:
        first, last = failures.times(same)
        lines.append(tr("It happened {n} times on port {port}, from {first} to {last} UTC.", n=f"{same.count:,}",
                        port=failures.port(same), first=first, last=last)
                     + (" " + failures.some_opened(same) if same.opened else ""))
    if len({programs.short(x.program or "") for x in (same.requests if same else [t])}) == 1:   # else the list shows them
        lines += _program(t)
    n = same.count if same else 1
    if len(unopened) > n:
        most = max((g for g in repeated if g is not same), key=lambda g: g.count, default=None)
        lines.append(tr("Other connections that never opened, to another server or port, or in another way: {n}.", n=len(unopened) - n)
                     + (" " + tr("The most repeated:") + " " + failures.sentence(most) if most else ""))
    if total > 1:
        lines.append(tr("Connections that never opened: {n} of {total}. No other step was slow.", n=len(unopened), total=total)
                     if not slow else tr("Connections that never opened: {n} of {total}.", n=len(unopened), total=total))
    if slow and not aside_lines:   # only connections without a request were slow
        ms, _, other, p = max(slow, key=lambda c: c[0])
        aside_lines = [tr("Also slow: {step} to {host}, {ms}, on a connection that carried no request.", step=_step_name(p),
                          host=_host(other, p), ms=_ms(ms))]
    lines += aside_lines + _more_trouble(a, unopened)
    return {"headline": head, "lines": lines, "phase": "tcp", "host": host, "ms": None, "request": t.request_id, "slow": False}


def slowest_connections(a, n: int = 5) -> list[dict]:
    """The n requests with the longest total measured time, each with its biggest step."""
    rows, by_request = [], {}
    for ms, _, t, phase in _candidates(a):
        by_request.setdefault(id(t), []).append((ms, phase))
    for t in a.requests:
        steps = by_request.get(id(t))
        if not steps:
            rows.append({"request": t.request_id, "host": _host(t, "app"), "total_ms": None,
                         "biggest": None, "biggest_ms": None, "finding": t.finding})
            continue
        big_ms, big = max(steps)
        rows.append({"request": t.request_id, "host": _host(t, big), "total_ms": sum(s[0] for s in steps),
                     "biggest": big, "biggest_ms": big_ms, "finding": t.finding})
    rows.sort(key=lambda r: -(r["total_ms"] or -1))
    return rows[:n]
