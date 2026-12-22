"""Requests inside HTTP/2 connections and, with a TLS key log, inside HTTP/3 (QUIC) connections.

HTTP/1.1 sends one request at a time on a connection. HTTP/2 and HTTP/3 send many at once: every
request and its response travel on a numbered stream, and packets of different streams are mixed.
TShark decrypts the packets (with the key log) and names the stream of every frame; this module
follows each stream and finds the same three moments NIR measures for HTTP/1.1 (findings H1-H4):

  request sent    the client's frame that ends the request (END_STREAM / FIN), so an upload's own
                  time is not counted as the server's; the request's first frame if the server
                  answered before the request ended
  first byte      the first response HEADERS frame of the stream; "100 Continue" and other 1xx
                  answers are not the response
  response done   HTTP/2: the server's frame with END_STREAM. HTTP/3: the packet that completes the
                  stream's bytes up to its FIN, because UDP packets may arrive in any order

A stream that was reset has no end. Nothing here guesses: without keys TShark shows no HTTP/2 or
HTTP/3 frames, so there are no exchanges and the connection stays "not decrypted".
"""
from __future__ import annotations

import bisect
import heapq

H2_FIELDS = ["http2.streamid", "http2.type", "http2.flags", "http2.headers.method", "http2.headers.path",
             "http2.headers.authority", "http2.headers.status", "http2.header.name", "http2.header.value"]
H3_FIELDS = ["quic.stream.stream_id", "quic.stream.fin", "quic.stream.off", "quic.stream.len",
             "quic.stream.offset", "quic.stream.length", "quic.rsts.stream_id",
             "http3.headers.method", "http3.headers.path", "http3.headers.authority", "http3.headers.status",
             "http3.header.header.name", "http3.headers.header.value"]
_DATA, _HEADERS, _RST = "0", "1", "3"
_ID_HEADERS = ("x-request-id", "traceparent")


def _list(v) -> list:
    return [] if v is None else v if isinstance(v, list) else [v]


def _yes(v) -> bool:
    return str(v).lower() in ("true", "1")


def _id_lines(names: list, values: list) -> list:
    """The request-id headers of each request in one packet: [["x-request-id: a"], [], ...]. Header
    lists of several requests arrive as one flat list; every request starts at its `:method`."""
    if len(names) != len(values):
        return []
    out: list = []
    for name, value in zip(names, values):
        if name == ":method":
            out.append([])
        elif out and name.lower() in _ID_HEADERS:
            out[-1].append(f"{name}: {value}")
    return out


def pack(layers: dict) -> dict:
    """Shrink one packet's fields right after reading it: of the headers only the request ids are
    kept (no cookies or tokens), and QUIC stream frames become (stream, offset, length, fin)."""
    for names, values, key in (("http2.header.name", "http2.header.value", "nir.h2.ids"),
                               ("http3.header.header.name", "http3.headers.header.value", "nir.h3.ids")):
        if names in layers or values in layers:
            ids = _id_lines(_list(layers.pop(names, None)), _list(layers.pop(values, None)))
            if any(ids):
                layers[key] = [ids]
    sids = layers.pop("quic.stream.stream_id", None)
    fins, offs, lens, offsets, lengths = (layers.pop("quic.stream." + k, None) or []
                                          for k in ("fin", "off", "len", "offset", "length"))
    if sids:
        frames = []
        if len(sids) == len(fins) == len(offs) == len(lens):
            o, n = iter(offsets), iter(lengths)
            for sid, fin, off, ln in zip(sids, fins, offs, lens):
                # OFF bit unset: the frame starts at 0. LEN bit unset: it fills the rest of the packet.
                frames.append((int(sid), int(next(o, 0)) if _yes(off) else 0,
                               int(next(n, 0)) if _yes(ln) else None, _yes(fin)))
        if frames:
            layers["nir.quic.streams"] = [tuple(frames)]
    return layers


def _exchange(proto: str, stream: int, n: int) -> dict:
    return {"proto": proto, "stream": stream, "n": n, "start": n, "sent": None, "method": None, "uri": None,
            "host": None, "ids": [], "first": None, "status": None, "end": None, "reset": None,
            "resent": [], "gap": None}


def _name(exchanges: list, row, prefix: str, ids_key: str) -> None:
    """Give the requests that start in this packet their method, path, host and id headers, in
    order. If the packet does not name exactly these requests, they stay unnamed."""
    methods = _list(row.get(prefix + ".headers.method"))
    if not methods or len(methods) != len(exchanges):
        return
    paths, hosts = _list(row.get(prefix + ".headers.path")), _list(row.get(prefix + ".headers.authority"))
    ids = row.get(ids_key) or []
    for i, x in enumerate(exchanges):
        x["method"] = methods[i]
        if len(paths) == len(methods):
            x["uri"] = paths[i]
        if len(hosts) == len(methods):
            x["host"] = hosts[i].rsplit(":", 1)[0] if not hosts[i].endswith("]") else hosts[i]
        if len(ids) == len(methods):
            x["ids"] = ids[i]


def _finish(exchanges) -> list:
    """Settle when each request was sent: its last frame, unless the server answered first."""
    out = sorted(exchanges, key=lambda x: (x["n"], x["stream"]))
    for x in out:
        if x["sent"] is not None and (x["first"] is None or x["sent"] < x["first"]):
            x["start"] = x["sent"]
    return out


def h2_exchanges(frames: list, server_port) -> list:
    """Requests of one TCP connection. `frames`: (frame number, row) of its HTTP/2 packets."""
    found: dict = {}
    for n, r in frames:
        sids, types, flags = (_list(r.get("http2." + k)) for k in ("streamid", "type", "flags"))
        if not len(sids) == len(types) == len(flags):
            # The connection preface ("magic") has a stream but no type or flags; it opens the packet.
            sids = sids[len(sids) - len(types):]
            if not len(sids) == len(types) == len(flags):
                continue
        server = r.get("tcp.srcport") == server_port
        statuses = iter(_list(r.get("http2.headers.status")))
        new = []
        for sid, typ, flag in zip(sids, types, flags):
            sid, flag = int(sid), int(flag, 0)
            if sid == 0:
                continue
            x = found.get(sid)
            if x is None:
                if server or typ != _HEADERS:
                    continue   # the request itself is not in the capture (or is a server push)
                x = found[sid] = _exchange("HTTP/2", sid, n)
                new.append(x)
            if typ == _RST:
                if x["end"] is None and x["reset"] is None:
                    x["reset"] = (n, "server" if server else "client")
                continue
            if typ not in (_DATA, _HEADERS):
                continue
            if server and typ == _HEADERS and x["first"] is None:
                status = next(statuses, None)
                if status and status.startswith("1") and len(status) == 3:
                    continue
                x["first"], x["status"] = n, status
            if flag & 1:
                if server and x["end"] is None and x["first"] is not None:
                    x["end"] = n
                elif not server and x["sent"] is None:
                    x["sent"] = n
        _name(new, r, "http2", "nir.h2.ids")
    return _finish(found.values())


class _Side:
    """One direction of a QUIC stream: which bytes were seen, and when they were complete."""

    def __init__(self):
        self.frames: list = []    # (frame number, offset, length or None, fin), new offsets only
        self.offsets: set = set()
        self.resent: list = []

    def add(self, n: int, offset: int, length, fin: bool) -> None:
        if offset in self.offsets and not (fin and not any(f[3] for f in self.frames)):
            if not self.resent or self.resent[-1] != n:
                self.resent.append(n)
            return
        self.offsets.add(offset)
        self.frames.append((n, offset, length, fin))

    def complete(self):
        """(frame that completes the bytes up to the FIN or None, True if bytes are missing)."""
        starts = sorted(self.offsets)
        final, reached, waiting = None, 0, []
        for n, offset, length, fin in self.frames:
            if length is None:   # up to the end of its packet: at least up to the next frame's start
                i = bisect.bisect_right(starts, offset)
                length = starts[i] - offset if i < len(starts) else 0
            if fin:
                final = offset + length
            heapq.heappush(waiting, (offset, offset + length))
            while waiting and waiting[0][0] <= reached:
                reached = max(reached, heapq.heappop(waiting)[1])
            if final is not None and reached >= final:
                return n, False
        return None, final is not None


def h3_exchanges(rows: list, server_port) -> list:
    """Requests of one QUIC connection, from its decrypted STREAM frames."""
    found: dict = {}
    sides: dict = {}
    for r in rows:
        n = int(r["frame.number"])
        server = r.get("udp.srcport") == server_port
        for sid in _list(r.get("quic.rsts.stream_id")):
            x = found.get(int(sid))
            if x is not None and x["reset"] is None:
                x["reset"] = (n, "server" if server else "client")
        statuses = iter(_list(r.get("http3.headers.status")))
        here = []
        for sid, offset, length, fin in r.get("nir.quic.streams") or ():
            if sid % 4:     # requests use client-opened two-way streams: 0, 4, 8, ...
                continue
            x = found.get(sid)
            if x is None:
                if server:
                    continue
                x = found[sid] = _exchange("HTTP/3", sid, n)
                sides[sid] = (_Side(), _Side())
            if not server:
                if x["method"] is None and x not in here:
                    here.append(x)
            elif offset == 0 and x["first"] is None:
                status = next(statuses, None)
                x["first"], x["status"] = n, status
            elif x["first"] is None:
                x["first"] = n   # the packet with the start of the answer came later or is missing
            sides[sid][server].add(n, offset, length, fin)
        if here:
            _name(here, r, "http3", "nir.h3.ids")
    for sid, x in found.items():
        client, srv = sides[sid]
        x["sent"] = client.complete()[0]
        x["end"], missing = srv.complete()
        if missing:
            x["end"] = srv.frames[-1][0]
            x["gap"] = "bytes of the response are missing from the capture"
        x["resent"] = client.resent + srv.resent
    return _finish(found.values())
