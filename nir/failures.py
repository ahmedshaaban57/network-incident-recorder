"""Repeated connection failures: the same server failing in the same way, shown as one line.

A program that cannot connect tries again and again, so one closed port can fill the whole list. This
module only arranges what timeline.analyse() measured. Every connection stays in Analysis.requests with
its own numbers and evidence, and "refused" and "never answered" are never put together, because they
mean different things.

Two failures belong together when the kind, the host name and the server (address and port, schema 1.7)
are all equal. Evidence that does not name the server is left ungrouped, never guessed.
"""
from __future__ import annotations

from dataclasses import dataclass

from .i18n import tr
from .schema import connection_refused, format_us
from .timeline import _NO_REPLY

REFUSED, SILENT = "refused", "no reply"


@dataclass
class Group:
    kind: str            # REFUSED | SILENT
    host: str
    server: str          # "address:port"
    requests: list       # timeline.RequestTimeline, two or more, in time order
    opened: int = 0      # connections to the same server that did open between the first and the last

    @property
    def count(self) -> int:
        return len(self.requests)

    @property
    def first_us(self) -> int:
        return started(self.requests[0])

    @property
    def last_us(self) -> int:
        return started(self.requests[-1])


def started(t) -> int:
    return t.phases["tcp"].start.ts_us


def key(t) -> tuple | None:
    """(kind, host, server) of a connection that never opened; None for everything else."""
    ph = t.phases["tcp"]
    if not ph.failure or ph.start is None or not ph.start.server:
        return None
    if ph.end is not None and ph.end.failure == connection_refused():
        kind = REFUSED
    elif ph.end is None and _NO_REPLY.fullmatch(ph.start.failure or ""):
        kind = SILENT
    else:
        return None
    return kind, ph.start.host or ph.start.server.rpartition(":")[0], ph.start.server


def groups(a) -> list:
    """Every failure that happened at least twice, in the order of its first connection."""
    found: dict = {}
    for t in a.requests:
        k = key(t)
        if k:
            found.setdefault(k, []).append(t)
    out = [Group(*k, sorted(ts, key=started)) for k, ts in found.items() if len(ts) > 1]
    if out:
        opened: dict = {}
        for t in a.requests:
            ph = t.phases["tcp"]
            if ph.status == "observed" and not ph.failure and ph.start.server:
                opened.setdefault(ph.start.server, []).append(ph.start.ts_us)
        for g in out:
            g.opened = sum(g.first_us <= us <= g.last_us for us in opened.get(g.server, ()))
    return sorted(out, key=lambda g: g.first_us)


def arrange(a) -> list:
    """The requests in their order, with each Group standing where its first connection was."""
    group_of = {id(t): g for g in groups(a) for t in g.requests}
    out, seen = [], set()
    for t in a.requests:
        g = group_of.get(id(t))
        if g is None:
            out.append(t)
        elif id(g) not in seen:
            seen.add(id(g))
            out.append(g)
    return out


def port(g: Group) -> str:
    return g.server.rpartition(":")[2]


def where(g: Group) -> str:
    """Never translated: a name and a number, which an Arabic page must isolate (<bdi> or a tr() value)."""
    return f"{g.host}, port {port(g)}"


def what(g: Group) -> str:
    n = f"{g.count:,}"
    return tr("Refused {n} times", n=n) if g.kind == REFUSED else tr("Never answered, {n} times", n=n)


def times(g: Group) -> tuple:
    """(first, last) in UTC as short as they can be: the date appears only when the two days differ."""
    first, last = (format_us(us).replace("T", " ").rstrip("Z") for us in (g.first_us, g.last_us))
    if first[:10] == last[:10]:
        first, last = first[11:], last[11:]
    return (first, last) if first[:-4] == last[:-4] else (first[:-4], last[:-4])


def sentence(g: Group) -> str:
    """One line for the details page and the reports."""
    first, last = times(g)
    text = tr("{where}: {what}, from {first} to {last} UTC.", where=where(g), what=what(g), first=first, last=last)
    return text + (" " + some_opened(g) if g.opened else "")


def some_opened(g: Group) -> str:
    return tr("Connections to this server that did open in between: {n}. So it failed only some of the time.",
              n=f"{g.opened:,}")
