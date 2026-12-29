"""Repeated connection failures: the same server failing in the same way, shown as one line.

A program that cannot connect tries again and again, so one closed port can fill the whole list. This
module only arranges what timeline.analyse() measured. Every connection stays in Analysis.requests with
its own numbers and evidence, and "refused" and "never answered" are never put together, because they
mean different things.

Two failures belong together when the kind, the host name and the server (address and port, schema 1.7)
are all equal. A name that DNS could not find is grouped the same way, by the name and the error code. Evidence that does not name the server is left ungrouped, never guessed.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import trouble
from .i18n import tr
from .schema import format_us

REFUSED, SILENT, UNREACHABLE = "refused", "no reply", "unreachable"
NOT_FOUND, NO_DNS = "name not found", "no DNS reply"
_KIND = {"refused": REFUSED, "silent": SILENT, "unreachable": UNREACHABLE}


@dataclass
class Group:
    kind: str            # one of the five above
    host: str
    server: str          # "address:port"; for a failed lookup, the error code
    requests: list       # timeline.RequestTimeline, two or more, in time order
    opened: int = 0      # connections to the same server that did open between the first and the last

    @property
    def phase(self) -> str:
        """The step that failed: "dns" for a name without an address, else "tcp"."""
        return "dns" if self.kind in (NOT_FOUND, NO_DNS) else "tcp"

    @property
    def count(self) -> int:
        return len(self.requests)

    @property
    def first_us(self) -> int:
        return started(self.requests[0])

    @property
    def last_us(self) -> int:
        return started(self.requests[-1])


def alone(t) -> bool:
    """True for a failed lookup that no connection followed."""
    return bool(t.phases["dns"].failure) and t.phases["tcp"].status == "not performed" and t.phases["app"].status == "not performed"


def started(t) -> int:
    return t.phases["dns" if alone(t) else "tcp"].start.ts_us


def key(t) -> tuple | None:
    """(kind, host, server) of a connection that never opened or a name without an address; None for all else."""
    if alone(t):
        ph = t.phases["dns"]
        what = trouble.kind(ph)
        if not ph.start.host or what not in ("lookup", "silent"):
            return None
        return (NOT_FOUND, ph.start.host, ph.end.failure) if what == "lookup" else (NO_DNS, ph.start.host, "")
    ph = t.phases["tcp"]
    if not ph.failure or ph.start is None or not ph.start.server or trouble.kind(ph) not in _KIND:
        return None
    return _KIND[trouble.kind(ph)], ph.start.host or ph.start.server.rpartition(":")[0], ph.start.server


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
            g.opened = 0 if g.phase == "dns" else sum(g.first_us <= us <= g.last_us for us in opened.get(g.server, ()))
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
    return g.host if g.phase == "dns" else f"{g.host}, port {port(g)}"


def what(g: Group) -> str:
    n = f"{g.count:,}"
    if g.kind == NOT_FOUND:
        return tr("No address found ({rcode}), {n} times", rcode=g.server, n=n)
    return tr({REFUSED: "Refused {n} times", SILENT: "Never answered, {n} times", UNREACHABLE: "Could not be reached, {n} times",
               NO_DNS: "The DNS server never answered, {n} times"}[g.kind], n=n)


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
