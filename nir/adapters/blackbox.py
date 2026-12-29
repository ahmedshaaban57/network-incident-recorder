"""Convert one Prometheus blackbox_exporter HTTP probe (the /probe response) into events.

blackbox_exporter reports probe_http_duration_seconds{phase=resolve|connect|tls|processing|transfer}
for one fresh connection per probe (0.30.0 observed in the upstream comparison: resolve is
measured from the first DNS query to the final answer, including a lost first query).
The response carries no absolute time, so the probe start comes from a sidecar
`<file>.meta.json` ({"started_at", "request_ids": [id], "target"}) or --started-at.
tls = 0 on an http:// target is reported as "skipped" (blackbox_exporter uses 0 for both).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from decimal import Decimal

from .common import epoch_of, iso_from_epoch

LINE = re.compile(r'^probe_http_duration_seconds\{phase="(\w+)"\}\s+(\S+)$')


def convert(path: str, branch: str, service: str, started_at: str | None = None,
            request_id: str | None = None, target: str | None = None) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        data = fh.read()
    tag = hashlib.sha256(data).hexdigest()[:12]
    side = os.path.splitext(path)[0] + ".meta.json"
    meta = {}
    if os.path.exists(side):
        with open(side, encoding="utf-8") as fh:
            meta = json.load(fh)
    started_at = started_at or meta.get("started_at")
    if not started_at:
        raise ValueError(f"{path}: blackbox probe output has no absolute start; pass --started-at "
                         "or provide a .meta.json sidecar")
    request_id = request_id or (meta.get("request_ids") or [None])[0] or os.path.basename(path)
    target = target or meta.get("target") or ""
    phases, success = {}, None
    for line in data.decode().splitlines():
        m = LINE.match(line.strip())
        if m:
            phases[m.group(1)] = Decimal(m.group(2))
        elif line.startswith("probe_success "):
            success = line.split()[1]
    host = target.split("/")[2].rsplit(":", 1)[0] if "//" in target else None
    base = {"branch": branch, "service": service, "observer": "blackbox_exporter",
            "request_id": request_id, "host": host}
    events = []
    t0 = epoch_of(started_at)
    at = Decimal(0)

    def ev(phase, edge, secs, detail):
        events.append(dict(base, ts=iso_from_epoch(t0 + secs), phase=phase, edge=edge, detail=detail,
                           event_id=f"bbe:{tag}:{phase}:{edge}"))

    for src, dst in (("resolve", "dns"), ("connect", "tcp"), ("tls", "tls"),
                     ("processing", "app"), ("transfer", "transfer")):
        if src not in phases:
            continue
        v = phases[src]
        if src == "tls" and v == 0 and not target.startswith("https"):
            ev(dst, "skipped", at, "plain HTTP (blackbox_exporter reports tls=0)")
            continue
        ev(dst, "start", at, f'phase="{src}" start')
        ev(dst, "end", at + v, f'probe_http_duration_seconds{{phase="{src}"}}={v}; probe_success={success}')
        at += v
    return events, {"probe": os.path.basename(path), "target": target, "success": success}
