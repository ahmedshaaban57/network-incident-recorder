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

Firefox (creator.name == "Firefox"), from comparing its HARs with the packets of the same page load
(evidence/lab-browser-h2-h3/; not a REA finding). Firefox's network panel writes whole milliseconds:
  * F1: `ssl` is NOT part of `connect`; the two follow each other, and the entry `time` is their
    plain sum. So connect is all TCP and ssl is all TLS.
  * F2: 0 for dns, connect or ssl does not mean "instant" or "reused". A new HTTP/3 connection
    whose handshake took 66 ms on the wire has connect=0 and ssl=0. A 0 emits nothing.

In every HAR, response.status 0 means no answer arrived (F3: Firefox writes wait=0 for a refused
connection), so app and transfer emit nothing.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from decimal import Decimal

from .common import connect_trip, iso_from_epoch


def _epoch(started: str) -> Decimal:
    dt = datetime.fromisoformat(started.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"HAR startedDateTime {started!r} has no timezone")
    delta = dt.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return Decimal(delta.days * 86400 + delta.seconds) + Decimal(delta.microseconds) / Decimal(1_000_000)


def _trip(entry: dict, ptr: str, tcp_ms, connect, trips: dict, at: Decimal) -> dict:
    """The round trip for this entry's network travel: the TCP part of `connect` (schema 1.9)."""
    url = entry.get("request", {}).get("url", "")
    # Playwright and Firefox do not name the connection; an earlier connect to the same site and
    # address is then the nearest thing, and `from` says that it was another entry's.
    num = entry.get("connection") or ("/".join(url.split("/")[:3]), entry.get("serverIPAddress"))
    version = str(entry.get("response", {}).get("httpVersion") or entry.get("request", {}).get("httpVersion") or "").lower()
    if tcp_ms:
        trip = {"unknown": "mixed"} if version.startswith(("h3", "http/3")) else connect_trip(float(tcp_ms), f"connect without ssl, {ptr}")
        trips[num] = (trip, at)
        return trip
    if num in trips:
        trip, since = trips[num]
        return trip if "unknown" in trip else dict(trip, age_s=round(max(0.0, float(at - since)), 3))
    return {"unknown": "mixed" if connect is not None and connect > 0 else "reused"}


def convert(path: str, branch: str, service: str) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        data = fh.read()
    tag = hashlib.sha256(data).hexdigest()[:12]
    har = json.loads(data, parse_float=Decimal)
    log = har["log"]
    creator = log.get("creator", {})
    producer = str(creator.get("name", "unknown"))
    mitm = producer.lower() == "mitmproxy"
    firefox = producer.lower() == "firefox"
    browser_made = "browser" in log or producer.lower() in ("playwright", "webinspector")
    name = os.path.basename(path)
    events = []
    trips: dict = {}   # connection id, or site without one -> (trip, when it was measured)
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

        def ev(at_ms, phase, edge, detail, **extra):
            events.append(dict(base, ts=iso_from_epoch(t0 + Decimal(str(at_ms)) / 1000),
                               phase=phase, edge=edge, detail=f"{ptr}: {detail}",
                               event_id=f"har:{tag}:{i}:{phase}:{edge}", **extra))

        g = lambda k: (Decimal(str(t[k])) if k in t and t[k] is not None else None)
        blocked, dns, connect, ssl = g("blocked"), g("dns"), g("connect"), g("ssl")
        send, wait, receive = g("send") or Decimal(0), g("wait"), g("receive")
        if entry.get("response", {}).get("status") == 0:
            wait = receive = None   # F3: no answer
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
                ev(at, "app", "start", "proxy sent request upstream (derived)",
                   trip={"unknown": "mixed" if connect is not None and connect >= 0 else "reused"})
                ev(at + app_ms, "app", "end", f"first response byte; derived wait - connect "
                   f"(wait={t.get('wait')}, connect={t.get('connect')}) because mitmproxy's wait "
                   "includes the upstream connect (finding M1)")
                at = at + app_ms
            if receive is not None:
                ev(at, "transfer", "start", "response start")
                ev(at + receive, "transfer", "end", f"timings.receive={t.get('receive')}")
            continue
        tcp_ms = None      # set when this entry opened a connection and timed it
        at = blocked if blocked is not None and blocked > 0 else Decimal(0)
        cleartext = url.lower().startswith("http://")
        if firefox:
            dns, connect, ssl = (v or None for v in (dns, connect, ssl))   # F2: 0 says nothing
            if ssl is not None and not cleartext:
                ssl = max(ssl, Decimal(0))
                connect = max(connect or Decimal(0), Decimal(0)) + ssl     # F1: as HAR 1.2 counts it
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
                tcp_ms = connect
                ev(at, "tls", "skipped", "cleartext http:// URL")
            elif ssl is not None and ssl > connect:
                at += connect  # B1: inconsistent; TCP and TLS stay unknown
            else:
                tls = ssl if ssl is not None and ssl >= 0 else None
                tcp_ms = connect - (tls or 0)
                if not firefox:
                    ev(at, "tcp", "start", "timings.connect start")
                    ev(at + tcp_ms, "tcp", "end", f"timings.connect={t['connect']} minus ssl")
                elif tcp_ms:
                    ev(at, "tcp", "start", "timings.connect start")
                    ev(at + tcp_ms, "tcp", "end", f"timings.connect={t['connect']} (Firefox: without ssl)")
                at += tcp_ms
                if tls is not None:
                    ev(at, "tls", "start", "timings.ssl start " + ("(after connect in Firefox)" if firefox
                                                                   else "(included in connect per HAR 1.2)"))
                    ev(at + tls, "tls", "end", f"timings.ssl={t['ssl']}")
                    at += tls
                elif not firefox:
                    ev(at, "tls", "skipped", "timings.ssl=-1 (no TLS)")
        elif firefox and cleartext:
            ev(at, "tls", "skipped", "cleartext http:// URL")
        if wait is not None and wait >= 0:
            ev(at, "app", "start", "request send start", trip=_trip(entry, ptr, tcp_ms, connect, trips, t0 + at / 1000))
            ev(at + send + wait, "app", "end", f"first byte: send={t.get('send')} + wait={t.get('wait')}")
            at += send + wait
        if receive is not None and receive >= 0:
            ev(at, "transfer", "start", "response first byte")
            ev(at + receive, "transfer", "end", f"timings.receive={t.get('receive')}")
    return events, {"har": name, "producer": f"{producer} {creator.get('version', '')}".strip(),
                    "entries": len(log.get("entries", []))}
