"""Convert curl `--write-out '%{json}'` output into schema-v1 events.

curl's timings are cumulative seconds from the start of each transfer (curl docs). Mapping:
  dns       start .. time_namelookup
  tcp       time_namelookup .. time_connect        ("skipped" when num_connects == 0: C1)
  tls       time_connect .. time_appconnect         (https only; "skipped" for http or reuse)
  app       time_pretransfer .. time_starttransfer  (time to first byte: T2/C3)
  transfer  time_starttransfer .. time_total

curl prints no absolute start time, so the caller supplies one (`--started-at`, or a sidecar
`<file>.meta.json` written by lab/run_capture.sh: {"started_at": "<epoch>", "request_ids": [..]}).
For several transfers in one curl run, transfer k is assumed to start when transfer k-1
ended; that estimate is written into each event's detail. Durations do not depend on it.
"""
from __future__ import annotations

import hashlib
import json
import os
from decimal import Decimal

from .common import connect_trip, iso_from_epoch


def load_meta(path: str) -> dict:
    side = os.path.splitext(path)[0] + ".meta.json"
    if os.path.exists(side):
        with open(side, encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def _trip(w: dict, reused: bool, trips: dict, at: Decimal) -> dict:
    """The round trip for this transfer's network travel: the time curl needed to connect (schema 1.8)."""
    num = w.get("conn_id")
    if reused:
        known = trips.get(num) if num is not None else None
        if known is None:
            return {"unknown": "reused"}
        trip, since = known
        return trip if "unknown" in trip else dict(trip, age_s=round(max(0.0, float(at - since)), 3))
    ms = (Decimal(str(w.get("time_connect") or 0)) - Decimal(str(w.get("time_namelookup") or 0))) * 1000
    if w.get("proxy_used") or w.get("http_connect"):
        trip = {"unknown": "proxy"}
    elif str(w.get("http_version")) == "3" or ms <= 0:
        trip = {"unknown": "mixed"}   # HTTP/3 connects and encrypts in one go
    else:
        trip = connect_trip(float(ms), "time_connect - time_namelookup")
    if num is not None:
        trips[num] = (trip, at)
    return trip


def convert(path: str, branch: str, service: str, started_at: str | None = None,
            request_ids: list | None = None) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        data = fh.read()
    tag = hashlib.sha256(data).hexdigest()[:12]
    meta = load_meta(path)
    started_at = started_at or meta.get("started_at")
    if not started_at:
        raise ValueError(f"{path}: curl output has no absolute start time; pass --started-at "
                         "or provide a .meta.json sidecar")
    request_ids = request_ids or meta.get("request_ids") or []
    transfers = [json.loads(l) for l in data.decode().splitlines() if l.strip()]
    events = []
    t0 = Decimal(str(started_at))
    trips: dict = {}   # curl's conn_id -> trip of that connection
    name = os.path.basename(path)
    for k, w in enumerate(transfers):
        rid = request_ids[k] if k < len(request_ids) else f"{name}#{k + 1}"
        corr = None if k < len(request_ids) else "no request id supplied; named by position in curl output"
        estimated = " (start estimated from previous transfer)" if k else ""
        g = lambda key: t0 + Decimal(str(w.get(key) or 0))
        base = {"branch": branch, "service": service, "observer": "curl", "request_id": rid,
                "host": w.get("url_effective", "").split("/")[2].rsplit(":", 1)[0]
                if "//" in w.get("url_effective", "") else None,
                "correlation": corr}

        def ev(ts, phase, edge, detail, **extra):
            e = dict(base, ts=iso_from_epoch(ts), phase=phase, edge=edge, detail=detail + estimated,
                     event_id=f"curl:{tag}:{k}:{phase}:{edge}", **extra)
            events.append(e)

        reused = int(w.get("num_connects") or 0) == 0
        https = str(w.get("scheme", "")).lower() == "https" or w.get("url_effective", "").startswith("https")
        if reused:
            ev(g("time_pretransfer"), "dns", "skipped", "curl num_connects=0: connection reused, no lookup")
            ev(g("time_pretransfer"), "tcp", "skipped",
               f"curl num_connects=0: connection reused (time_connect={w.get('time_connect')})")
            ev(g("time_pretransfer"), "tls", "skipped", "connection reused")
        else:
            ev(t0, "dns", "start", "curl transfer start")
            ev(g("time_namelookup"), "dns", "end", f"time_namelookup={w.get('time_namelookup')}")
            ev(g("time_namelookup"), "tcp", "start", f"time_namelookup={w.get('time_namelookup')}")
            ev(g("time_connect"), "tcp", "end", f"time_connect={w.get('time_connect')}")
            if https:
                ev(g("time_connect"), "tls", "start", f"time_connect={w.get('time_connect')}")
                ev(g("time_appconnect"), "tls", "end", f"time_appconnect={w.get('time_appconnect')}")
            else:
                ev(g("time_connect"), "tls", "skipped", "plain HTTP (no TLS)")
        ev(g("time_pretransfer"), "app", "start", f"time_pretransfer={w.get('time_pretransfer')}",
           trip=_trip(w, reused, trips, g("time_pretransfer")))
        ev(g("time_starttransfer"), "app", "end", f"time_starttransfer={w.get('time_starttransfer')}")
        ev(g("time_starttransfer"), "transfer", "start", f"time_starttransfer={w.get('time_starttransfer')}")
        ev(g("time_total"), "transfer", "end",
           f"time_total={w.get('time_total')} HTTP {w.get('http_code')} {w.get('url_effective')}")
        t0 = g("time_total")
    return events, {"curl_output": name, "transfers": len(transfers), "started_at": str(started_at)}
