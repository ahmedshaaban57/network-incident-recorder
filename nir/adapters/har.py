"""Convert a HAR 1.2 file into schema-v1 events.

Generic HAR 1.2 (spec): timings are sequential from startedDateTime:
  blocked -> dns -> connect (includes ssl) -> send -> wait -> receive; -1 = not applicable.
Mapping: dns -> dns; connect - ssl -> tcp; ssl -> tls; send + wait -> app (request sent to first
byte); receive -> transfer. A -1 becomes a "skipped" edge. A missing key emits nothing.

mitmproxy (creator.name == "mitmproxy"), from REA finding M1 on mitmproxy 12.3.1:
  * there is no `dns` key and `connect` includes name resolution, so connect becomes the
    composite phase "dns+tcp" (it is never blamed on TCP alone);
  * `wait` starts when the proxy received the client request, before the upstream connect,
    so it overlaps `connect`. Phases are laid out as send, connect, (wait - connect), receive,
    and app = wait - connect. The entry's `time` (the plain sum) is not used.

Browser-made HARs (log.browser present, or creator Playwright / WebInspector), from REA findings
B1 and B2 on Playwright 1.66.0 recordHar with Chrome 158 (evidence/lab-browser/):
  * B1: for a cleartext http:// URL the HAR still carries a positive `ssl` (about dns + connect)
    and the entry `time` adds it again. The URL scheme decides: http:// means TLS is skipped and
    `connect` is all TCP; `ssl` and `time` are ignored. In any HAR, an `ssl` larger than
    `connect` breaks HAR 1.2 (ssl is part of connect), so neither TCP nor TLS is emitted.
  * B2: `dns` / `connect` = -1 does not prove a reused connection. Chrome had resolved the name
    and opened a new TCP connection just before startedDateTime (seen on the wire). For browser
    HARs a -1 therefore emits nothing: the phase stays `unknown` unless another source (a pcap)
    measured it.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from decimal import Decimal

from .common import iso_from_epoch


def _epoch(started: str) -> Decimal:
    dt = datetime.fromisoformat(started.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"HAR startedDateTime {started!r} has no timezone")
    delta = dt.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / Decimal(1_000_000)


def convert(path: str, branch: str, service: str) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        data = fh.read()
    tag = hashlib.sha256(data).hexdigest()[:12]
    har = json.loads(data, parse_float=Decimal)
    log = har["log"]
    creator = log.get("creator", {})
    producer = str(creator.get("name", "unknown"))
    mitm = producer.lower() == "mitmproxy"
    browser_made = "browser" in log or producer.lower() in ("playwright", "webinspector")
    name = os.path.basename(path)
    events = []
    for i, entry in enumerate(log.get("entries", [])):
        t = entry.get("timings", {})
        hdrs = entry.get("request", {}).get("headers", [])
        ids = sorted({h["value"] for h in hdrs if h.get("name", "").lower() == "x-request-id"})
        rid = ids[0] if len(ids) == 1 else f"{name}#{i}"
        corr = None if len(ids) == 1 else (
            f"request named by its HAR entry index {i}; " +
            (f"X-Request-ID is ambiguous ({', '.join(ids)})" if ids else "no X-Request-ID header"))
        url = entry.get("request", {}).get("url", "")
        host = url.split("/")[2].rsplit(":", 1)[0] if "//" in url else None
        base = {"branch": branch, "service": service, "observer": f"har:{producer}",
                "request_id": rid, "conn_id": (f"har:{name}:{entry['connection']}"
                                               if entry.get("connection") else None),
                "host": host, "correlation": corr}
        t0 = _epoch(entry["startedDateTime"])
        ptr = f"/log/entries/{i}"

        def ev(at_ms, phase, edge, detail):
            events.append(dict(base, ts=iso_from_epoch(t0 + Decimal(str(at_ms)) / 1000),
                               phase=phase, edge=edge, detail=f"{ptr}: {detail}",
                               event_id=f"har:{tag}:{i}:{phase}:{edge}"))

        g = lambda k: (Decimal(str(t[k])) if k in t and t[k] is not None else None)
        blocked, dns, connect, ssl = g("blocked"), g("dns"), g("connect"), g("ssl")
        send, wait, receive = g("send") or Decimal(0), g("wait"), g("receive")
        if mitm:
            at = send
            if connect is not None and connect >= 0:
                ev(at, "dns+tcp", "start", "mitmproxy upstream connect start (includes DNS: finding M1)")
                ev(at + connect, "dns+tcp", "end", f"timings.connect={t['connect']} (includes DNS)")
                at = at + connect
                if ssl is not None and ssl >= 0:
                    ev(at, "tls", "start", "timings.ssl start")
                    ev(at + ssl, "tls", "end", f"timings.ssl={t['ssl']}")
                    at = at + ssl
                else:
                    ev(at, "tls", "skipped", "timings.ssl=-1 (no TLS to the server)")
                app_ms = (wait - connect - (ssl if ssl and ssl > 0 else 0)) if wait is not None else None
            else:
                for ph in ("dns", "tcp", "tls"):
                    ev(at, ph, "skipped", "timings.connect=-1: upstream connection reused")
                app_ms = wait
            if app_ms is not None:
                ev(at, "app", "start", "proxy sent request upstream (derived)")
                ev(at + app_ms, "app", "end", f"first response byte; derived wait - connect "
                   f"(wait={t.get('wait')}, connect={t.get('connect')}) because mitmproxy's wait "
                   "includes the upstream connect (finding M1)")
                at = at + app_ms
            if receive is not None:
                ev(at, "transfer", "start", "response start")
                ev(at + receive, "transfer", "end", f"timings.receive={t.get('receive')}")
            continue
        at = blocked if blocked is not None and blocked > 0 else Decimal(0)
        cleartext = url.lower().startswith("http://")
        if dns is not None:
            if dns < 0:
                if browser_made:
                    pass  # B2: not proof of reuse; leave unknown
                else:
                    ev(at, "dns", "skipped", "timings.dns=-1 (not applicable)")
            else:
                ev(at, "dns", "start", "timings.dns start")
                ev(at + dns, "dns", "end", f"timings.dns={t['dns']}")
                at += dns
        if connect is not None:
            if connect < 0:
                if browser_made:
                    if cleartext:
                        ev(at, "tls", "skipped", "cleartext http:// URL")
                else:
                    ev(at, "tcp", "skipped", "timings.connect=-1: connection reused")
                    ev(at, "tls", "skipped", "timings.connect=-1: connection reused")
            elif cleartext:
                ev(at, "tcp", "start", "timings.connect start")
                ev(at + connect, "tcp", "end", f"timings.connect={t['connect']} (cleartext: all TCP"
                   + (f"; timings.ssl={t['ssl']} ignored, finding B1)" if ssl is not None and ssl >= 0 else ")"))
                at += connect
                ev(at, "tls", "skipped", "cleartext http:// URL")
            elif ssl is not None and ssl > connect:
                at += connect  # B1: inconsistent; TCP and TLS stay unknown
            else:
                tls = ssl if ssl is not None and ssl >= 0 else None
                tcp_ms = connect - (tls or 0)
                ev(at, "tcp", "start", "timings.connect start")
                ev(at + tcp_ms, "tcp", "end", f"timings.connect={t['connect']} minus ssl")
                at += tcp_ms
                if tls is not None:
                    ev(at, "tls", "start", "timings.ssl start (included in connect per HAR 1.2)")
                    ev(at + tls, "tls", "end", f"timings.ssl={t['ssl']}")
                    at += tls
                else:
                    ev(at, "tls", "skipped", "timings.ssl=-1 (no TLS)")
        if wait is not None and wait >= 0:
            ev(at, "app", "start", "request send start")
            ev(at + send + wait, "app", "end", f"first byte: send={t.get('send')} + wait={t.get('wait')}")
            at += send + wait
        if receive is not None and receive >= 0:
            ev(at, "transfer", "start", "response first byte")
            ev(at + receive, "transfer", "end", f"timings.receive={t.get('receive')}")
    return events, {"har": name, "producer": f"{producer} {creator.get('version', '')}".strip(),
                    "entries": len(log.get("entries", []))}
