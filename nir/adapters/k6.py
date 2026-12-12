"""Convert k6 `--out json=FILE` output into schema-v1 events.

k6 emits one Point per metric per request; points of one request share their tags and time.
The Point time is when the request finished (checked against the scenario's own clock in
evidence/compare: point time - start = sum of the phases, within 1 ms), so
start = time - (blocked + connecting + tls_handshaking + sending + waiting + receiving).

Mapping, from the upstream comparison (REA calls 09 and 10, k6 v2.4.0):
  http_req_blocked   -> composite "dns+wait". k6 resolves names in its own dialer, so DNS time
                        lands in `blocked` (documented as waiting for a connection slot), and
                        the `looking_up` timing stays 0 even when DNS took 800 ms.
  http_req_connecting -> tcp; exactly 0 on a request whose blocked time is ~0 means the connection
                        was reused (k6 reports 0, not "not applicable") -> "skipped"
  http_req_tls_handshaking -> tls (0 on http:// -> "skipped")
  sending + waiting  -> app (request sent to first byte);  receiving -> transfer
Requests are identified by a `request_id` tag (set it with `tags: {request_id: ...}`);
without one they are named by URL and order, with a correlation note.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from decimal import Decimal

from .common import iso_from_epoch

METRICS = ("http_req_blocked", "http_req_connecting", "http_req_tls_handshaking",
           "http_req_sending", "http_req_waiting", "http_req_receiving")


def _epoch(ts: str) -> Decimal:
    # k6 writes nanosecond precision; keep microseconds
    main, _, frac = ts.rstrip("Z").partition(".")
    dt = datetime.fromisoformat(main).replace(tzinfo=timezone.utc)
    secs = Decimal(int(dt.timestamp()))
    return secs + Decimal("0." + (frac or "0"))


def convert(path: str, branch: str, service: str) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        data = fh.read()
    tag = hashlib.sha256(data).hexdigest()[:12]
    name = os.path.basename(path)
    reqs: dict[tuple, dict] = {}
    order = []
    for line in data.decode().splitlines():
        if not line.strip():
            continue
        rec = json.loads(line, parse_float=Decimal)
        if rec.get("type") != "Point" or rec.get("metric") not in METRICS:
            continue
        d = rec["data"]
        tags = d.get("tags") or {}
        key = (d["time"], tags.get("url"), tags.get("request_id"))
        if key not in reqs:
            reqs[key] = {"tags": tags, "time": d["time"]}
            order.append(key)
        reqs[key][rec["metric"]] = Decimal(str(d["value"]))
    events = []
    for i, key in enumerate(order):
        r = reqs[key]
        tags = r["tags"]
        rid = tags.get("request_id") or f"{name}#{i + 1}"
        corr = None if tags.get("request_id") else "no request_id tag; named by order in k6 output"
        url = tags.get("url", "")
        host = url.split("/")[2].rsplit(":", 1)[0] if "//" in url else None
        g = lambda m: r.get(m, Decimal(0))
        end = _epoch(r["time"])
        total = sum(g(m) for m in METRICS)
        t0 = end - total / 1000
        base = {"branch": branch, "service": service, "observer": "k6", "request_id": rid,
                "host": host, "correlation": corr}

        def ev(at_ms, phase, edge, detail):
            events.append(dict(base, ts=iso_from_epoch(t0 + at_ms / 1000), phase=phase, edge=edge,
                               detail=detail, event_id=f"k6:{tag}:{i}:{phase}:{edge}"))

        at = Decimal(0)
        blocked, conn, tls = g("http_req_blocked"), g("http_req_connecting"), g("http_req_tls_handshaking")
        reused = conn == 0 and blocked < Decimal("0.05")
        if reused:
            for ph in ("dns", "tcp", "tls"):
                ev(at, ph, "skipped", f"k6 connecting=0 and blocked={blocked} ms: connection reused")
            at += blocked
        else:
            ev(at, "dns+wait", "start", "k6 http_req_blocked start")
            ev(at + blocked, "dns+wait", "end", f"http_req_blocked={blocked} ms (k6 counts DNS here; "
               "looking_up is not populated)")
            at += blocked
            ev(at, "tcp", "start", "http_req_connecting start")
            ev(at + conn, "tcp", "end", f"http_req_connecting={conn} ms")
            at += conn
            if url.startswith("https") or tls > 0:
                ev(at, "tls", "start", "http_req_tls_handshaking start")
                ev(at + tls, "tls", "end", f"http_req_tls_handshaking={tls} ms")
                at += tls
            else:
                ev(at, "tls", "skipped", "plain HTTP (k6 tls_handshaking=0)")
        snd, wait, rcv = g("http_req_sending"), g("http_req_waiting"), g("http_req_receiving")
        ev(at, "app", "start", "http_req_sending start")
        ev(at + snd + wait, "app", "end", f"first byte: sending={snd} + waiting={wait} ms")
        at += snd + wait
        ev(at, "transfer", "start", "http_req_receiving start")
        ev(at + rcv, "transfer", "end", f"http_req_receiving={rcv} ms; {tags.get('method', '')} {url} "
           f"status {tags.get('status', '')}")
    return events, {"k6_output": name, "requests": len(order)}
