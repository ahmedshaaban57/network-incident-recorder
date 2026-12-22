"""Is the internet connection itself weak, or is it one slow server? (viewer, report and JSON)

Every packet of a computer crosses the same first part: Wi-Fi or cable, the router, and the
internet provider's line. Only after that do the ways to different servers split. So:

  * the fastest round trip to any server is the most that shared part can have added. If it is
    short, the shared part was not slow at that moment, whatever single servers did;
  * long trips or lost data to many servers at once point at the shared part; the same to one
    server, while others are fine, point at that server or the way to it.

A capture on one computer cannot split the shared part into Wi-Fi, router and provider, so the
answer never names one of them; it says what to test next.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

MIN_SERVERS = 3       # outside servers needed before "every server" means anything
MIN_SEGMENTS = 300    # TCP data segments needed before a loss rate means anything
MIN_SERVER_SEGMENTS = 50
SLOW_TRIP_MS = 100.0  # the limit of the Connecting step
LOSS = 0.02           # 2% resent data slows TCP clearly; healthy lines stay well under 1%
SWING_MS = 100.0      # typical trip this much above the best trip to the same server


@dataclass
class Server:
    address: str
    name: str | None
    local: bool
    connections: int = 0
    segments: int = 0
    resent: int = 0
    received: int = 0
    trips: int = 0
    trip_min: float | None = None
    trip_median: float | None = None

    @property
    def loss(self) -> float | None:
        return self.resent / self.segments if self.segments >= MIN_SERVER_SEGMENTS else None

    @property
    def lossy(self) -> bool:
        return self.loss is not None and self.loss >= LOSS and self.resent >= 3

    @property
    def far(self) -> bool:
        return self.trip_min is not None and self.trip_min >= SLOW_TRIP_MS


@dataclass
class Network:
    verdict: str                 # weak | server | fine | trips-fine | few | local
    problems: list = field(default_factory=list)   # of: trips, loss, swing
    servers: list = field(default_factory=list)    # outside servers, most used first
    best_trip: float | None = None
    segments: int = 0
    resent: int = 0
    peak_mbps: float = 0.0
    router: tuple | None = None  # (address, fastest answer in ms) of a DNS server inside the network
    sources: list = field(default_factory=list)

    @property
    def loss(self) -> float | None:
        return self.resent / self.segments if self.segments else None

    @property
    def odd_servers(self) -> list:
        return [s for s in self.servers if s.far or s.lossy]


def load(conn, branch: str, service: str, lo=None, hi=None) -> list[tuple[str, dict]]:
    out = []
    for r in conn.execute("SELECT n.*, s.path FROM networks n JOIN sources s ON s.id = n.source_id "
                          "WHERE n.branch = ? AND n.service = ? ORDER BY n.ts_us, n.id", (branch, service)):
        rec = json.loads(r["raw"])
        end = r["ts_us"] + int(rec["seconds"] * 1_000_000)
        if (lo is None or r["ts_us"] >= lo) and (hi is None or end <= hi):   # only captures wholly inside the window
            out.append((f"{r['path']}:{r['line_no']}", rec))
    return out


def _merge(records: list) -> dict:
    servers: dict[str, Server] = {}
    for _, rec in records:
        for d in rec["servers"]:
            s = servers.setdefault(d["address"], Server(d["address"], d.get("name"), d["local"]))
            s.name = s.name or d.get("name")
            s.connections += d["connections"]
            s.segments += d["segments"]
            s.resent += d["resent"]
            s.received += d["received_bytes"]
            if d.get("trips"):
                if d["trips"] > s.trips:
                    s.trip_median = d["trip_median_ms"]   # of the capture with the most connections
                s.trips = max(s.trips, d["trips"])
                s.trip_min = min(x for x in (s.trip_min, d["trip_min_ms"]) if x is not None)
    return servers


def assess(records: list) -> Network | None:
    """The verdict over every capture in scope; None when no capture was imported."""
    if not records:
        return None
    servers = _merge(records)
    outside = sorted((s for s in servers.values() if not s.local), key=lambda s: (-s.connections, s.address))
    timed = [s for s in outside if s.trip_min is not None]
    net = Network("few", servers=outside, best_trip=min((s.trip_min for s in timed), default=None),
                  segments=sum(s.segments for s in outside), resent=sum(s.resent for s in outside),
                  peak_mbps=max(rec["peak_mbps"] for _, rec in records), sources=[ref for ref, _ in records])
    routers = [(r["fastest_ms"], r["address"]) for _, rec in records for r in rec.get("resolvers", ()) if r["local"]
               and not r["address"].startswith("127.") and r["address"] != "::1"]
    if routers:
        ms, address = min(routers)
        net.router = (address, ms)
    if not outside:
        net.verdict = "local"
        return net
    counted = [s for s in outside if s.loss is not None]
    enough_loss = net.segments >= MIN_SEGMENTS and len(counted) >= MIN_SERVERS
    if len(timed) >= MIN_SERVERS:
        if net.best_trip >= SLOW_TRIP_MS:
            net.problems.append("trips")
        often = [s for s in timed if s.trips >= 4]
        swing = [s for s in often if s.trip_median >= s.trip_min + SWING_MS]
        if len(swing) >= MIN_SERVERS and len(swing) * 2 >= len(often):
            net.problems.append("swing")
    if enough_loss and net.loss >= LOSS:
        lossy = [s for s in counted if s.lossy]
        if len(lossy) >= MIN_SERVERS and len(lossy) * 2 >= len(counted):
            net.problems.append("loss")
    if net.problems:
        net.verdict = "weak"
    elif len(timed) >= MIN_SERVERS:
        net.verdict = "server" if net.odd_servers else "fine" if enough_loss else "trips-fine"
    return net
