"""Compare two recorded days: which step grew? Pure functions over the event store, no HTML.

Only times measured on both days are compared, by their median, so one odd request does not decide
the answer. A step counts as changed when its median moved by at least CHANGED_MS and CHANGED_REL.
"""
from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from datetime import date
from statistics import median

from .gui import steps
from .schema import COMPOSITES, PHASES
from .timeline import analyse

CHANGED_MS = 20.0
CHANGED_REL = 0.20
FEW = 5   # fewer measured requests than this on a side: the page says the sample is small


@dataclass
class Step:
    phase: str
    good: list = field(default_factory=list)   # durations in ms
    slow: list = field(default_factory=list)

    @property
    def good_ms(self) -> float | None:
        return median(self.good) if self.good else None

    @property
    def slow_ms(self) -> float | None:
        return median(self.slow) if self.slow else None

    @property
    def diff_ms(self) -> float | None:
        return self.slow_ms - self.good_ms if self.good and self.slow else None

    @property
    def change(self) -> str:
        """"slower", "faster", "same", or "one side" when it cannot be compared."""
        if self.diff_ms is None:
            return "one side"
        if abs(self.diff_ms) < max(CHANGED_MS, CHANGED_REL * self.good_ms):
            return "same"
        return "slower" if self.diff_ms > 0 else "faster"


@dataclass
class Comparison:
    good: tuple            # (branch, service, day)
    slow: tuple
    good_requests: int
    slow_requests: int
    steps: list            # Step, in the order a request happens
    grew: Step | None      # the step whose median grew most, if any clearly did


def days(conn: sqlite3.Connection) -> list:
    """(branch, service, UTC day, events) with evidence, newest day first."""
    return [tuple(r) for r in conn.execute(
        "SELECT branch, service, date(ts_us / 1000000, 'unixepoch') AS day, COUNT(*) FROM events "
        "GROUP BY branch, service, day ORDER BY day DESC, branch, service")]


def suggest(days: list, slow: tuple | None = None) -> tuple:
    """(good, slow) to show first: the newest day that has an earlier day of the same place and service."""
    sides = [tuple(d[:3]) for d in days]
    for s in [slow] if slow else sides:
        for g in sides:
            if g[:2] == s[:2] and g[2] < s[2]:
                return g, s
    slow = slow or sides[0]
    return next(s for s in sides if s != slow), slow


def compare(conn: sqlite3.Connection, good: tuple, slow: tuple) -> Comparison:
    found: dict[str, Step] = {}
    counts = {}
    for side, (branch, service, day) in (("good", good), ("slow", slow)):
        a = analyse(conn, branch, service, f"{day}T00:00:00Z", f"{day}T23:59:59.999999Z", keep_raw=False)
        # A request that runs over midnight belongs to the day it started on.
        requests = [t for t in a.requests if t.events[0].ts_us // 86_400_000_000 == _day_number(day)]
        counts[side] = len(requests)
        for t in requests:
            for p, ph in steps(t):
                if ph.status == "observed" and not (p == "tcp" and ph.failure):   # a refusal is not a fast connection
                    getattr(found.setdefault(p, Step(p)), side).append(ph.duration_ms)
    order = {p: i for i, p in enumerate(PHASES)}
    rows = sorted(found.values(), key=lambda s: (order[COMPOSITES[s.phase][0] if s.phase in COMPOSITES else s.phase],
                                                 s.phase in COMPOSITES))
    slower = [s for s in rows if s.change == "slower"]
    return Comparison(good, slow, counts["good"], counts["slow"], rows, max(slower, key=lambda s: s.diff_ms, default=None))


def _day_number(day: str) -> int:
    return (date.fromisoformat(day) - date(1970, 1, 1)).days
