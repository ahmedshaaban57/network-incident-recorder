"""How the connection itself behaved in a capture, per server: round trips, resent data, speed.

The five request steps say which step was slow. They do not say whether every server was hard to
reach, which is what a weak internet connection looks like. This module sums that up from the
same packets (one `network` record per capture, schema 1.5); nir/network.py draws the conclusion.

  round trip   TCP: client SYN -> SYN-ACK. QUIC: client's first Initial -> the server's first
               packet (this includes a little server work, so it is an upper bound). A connection
               whose first packet was sent again is left out: its time is a timeout, not a trip.
  resent       TCP data segments TShark flags as retransmitted or out of order, and repeated SYNs.
               "Spurious" ones (the original had arrived) are left out. QUIC loss is hidden by encryption.
  speed        most TCP and QUIC payload received from outside servers in any one second. The line
               can do at least this much; it says nothing about what more it could do.
"""
from __future__ import annotations

import ipaddress
from statistics import median

from .common import iso_from_epoch

NETWORK_FIELDS = ["ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "udp.length", "tcp.analysis.out_of_order"]
_LOCAL = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fe80::/10", "fc00::/7")]


# A lost segment that is sent again soon reaches the capture as "out of order": in the lab
# (lab/network_lab.py) half of the known losses showed up only under that name.
_RESENT = ("retransmission", "fast_retransmission", "out_of_order")


def is_local(address: str) -> bool:
    """True for this computer and the home or office network (private address ranges)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return any(ip.version == n.version and ip in n for n in _LOCAL)


def _one(v):
    return v[0] if isinstance(v, list) else v


def _address(r, side: str):
    return _one(r.get("ip." + side) or r.get("ipv6." + side))


def _yes(v) -> bool:
    return str(_one(v)).lower() in ("true", "1")


class _Server:
    def __init__(self):
        self.names: dict = {}
        self.trips: list = []
        self.connections = self.segments = self.resent = self.received = 0


def network_record(rows, streams: dict, quic: list, txs: list, base: dict, event_id: str) -> dict | None:
    """The `network` record of one capture, or None when it holds no connection to describe."""
    servers: dict[str, _Server] = {}
    seconds: dict[int, int] = {}
    by_stream: dict = {}
    first_ts = last_ts = None

    def server(address) -> _Server:
        return servers.setdefault(address, _Server())

    for r in rows:
        ts = float(r["frame.time_epoch"])
        first_ts = ts if first_ts is None else min(first_ts, ts)
        last_ts = ts if last_ts is None else max(last_ts, ts)
        sid = r.get("tcp.stream")
        if sid is None:
            continue
        sid = _one(sid)
        port = streams[sid]["server_port"] if sid in streams else None
        if port is None:
            continue   # the capture began in the middle: the client side is not known for sure
        from_server = r.get("tcp.srcport") == port
        address = _address(r, "src" if from_server else "dst")
        if address is None:
            continue
        s = by_stream.get(sid)
        if s is None:
            s = by_stream[sid] = server(address)
            s.connections += 1
        size = int(_one(r.get("tcp.len")) or 0)
        syn = _yes(r.get("tcp.flags.syn"))
        if size or syn:
            s.segments += 1
            if any(_yes(r.get("tcp.analysis." + k)) for k in _RESENT) and not _yes(r.get("tcp.analysis.spurious_retransmission")):
                s.resent += 1
        if from_server and size:
            s.received += size
            if not is_local(address):
                seconds[int(ts)] = seconds.get(int(ts), 0) + size
    number = {}
    for r in rows:
        if "tcp.stream" in r and _yes(r.get("tcp.flags.syn")):
            number[int(r["frame.number"])] = float(r["frame.time_epoch"])
    for sid, st in streams.items():
        s = by_stream.get(sid)
        if s is None:
            continue
        name = (st["exchanges"][0]["host"] if st["exchanges"] else None) or st["sni"]
        if name:
            s.names[name] = s.names.get(name, 0) + 1
        if st["syn"] and st["synack"] and not st["syn_retr"] and not st["synack_retr"]:
            s.trips.append((number[st["synack"]] - number[st["syn"]]) * 1000)
    for q in quic:
        s = server(q["address"])
        s.connections += 1
        if q["host"]:
            s.names[q["host"]] = s.names.get(q["host"], 0) + 1
        if q["trip_ms"] is not None:
            s.trips.append(q["trip_ms"])
        for ts, size in q["received"]:
            s.received += size
            if not is_local(q["address"]):
                seconds[int(ts)] = seconds.get(int(ts), 0) + size
    if not servers:
        return None

    def describe(address: str, s: _Server) -> dict:
        out = {"address": address, "local": is_local(address), "connections": s.connections,
               "segments": s.segments, "resent": s.resent, "received_bytes": s.received}
        if s.names:
            out["name"] = max(s.names, key=lambda n: (s.names[n], n))
        if s.trips:
            out.update(trips=len(s.trips), trip_min_ms=round(min(s.trips), 3), trip_median_ms=round(median(s.trips), 3))
        return out

    resolvers: dict = {}
    for t in txs:
        if t["ats"] is not None and not t["retrans"] and t["server"]:
            resolvers.setdefault(t["server"], []).append((float(t["ats"]) - float(t["qts"])) * 1000)
    rec = dict(base, kind="network", ts=iso_from_epoch(f"{first_ts:.6f}"), event_id=event_id,
               seconds=round(last_ts - first_ts, 3), peak_mbps=round(max(seconds.values(), default=0) * 8 / 1e6, 3),
               servers=[describe(a, s) for a, s in sorted(servers.items(), key=lambda kv: -kv[1].connections)])
    if resolvers:
        rec["resolvers"] = [{"address": a, "local": is_local(a), "answers": len(v), "fastest_ms": round(min(v), 3)}
                            for a, v in sorted(resolvers.items(), key=lambda kv: -len(kv[1]))]
    return rec
