"""Convert OpenTelemetry traces in OTLP/JSON into schema-v1 events.

Input: what the OpenTelemetry Collector's file exporter writes (one ExportTraceServiceRequest per
line, `{"resourceSpans": [...]}`), or a single such JSON document. IDs are hex as the OTLP/JSON
spec requires; base64 IDs (plain protobuf-JSON) are converted.

Verified against (tools/otel-lab, evidence/lab-otel, REA calls 28-31): Go SDK v1.48.0 with
contrib otelhttp v0.73.0 (CLIENT and SERVER spans, W3C traceparent) and otelhttptrace v0.73.0
(net/http/httptrace sub-spans). Other instrumentations are only read where they use the same
span names; anything else gives no phase (unknown), never a guess.

  request_id  the W3C trace id (32 hex), which is also on the wire in the `traceparent` header,
              so pcaps join exactly. A trace with several HTTP client requests uses
              `<trace id>-<client span id>` with a correlation note.
  dns         http.dns span                           (otelhttptrace)
  tcp         http.connect span
  tls         http.tls span; "skipped" for http:// URLs
  dns/tcp/tls "skipped" when http.getconn says http.conn.reused=true
  app         end of http.send (request written) -> start of http.receive (first response byte).
              otelhttptrace has no span for the wait itself (finding O1).
  transfer    http.receive span: first byte -> connection back in the idle pool (finding O2)
  app (server) a SERVER span with HTTP attributes, as a separate observer: the server's own
              handling time, which excludes the network round trip.
A CLIENT span without httptrace sub-spans covers DNS..transfer as one block; it is not split
or assigned to a phase (reported in meta["unsplit"]).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
from decimal import Decimal

from .common import iso_from_epoch

KIND_SERVER, KIND_CLIENT = 2, 3
KIND_NAMES = {"SPAN_KIND_SERVER": 2, "SPAN_KIND_CLIENT": 3}


class OtelError(ValueError):
    pass


def _hex(v) -> str:
    v = v or ""
    if len(v) in (16, 32) and all(c in "0123456789abcdefABCDEF" for c in v):
        return v.lower()
    try:
        return base64.b64decode(v, validate=True).hex()
    except (binascii.Error, ValueError):
        return v


def _attrs(lst) -> dict:
    out = {}
    for a in lst or []:
        val = a.get("value") or {}
        for k in ("stringValue", "intValue", "boolValue", "doubleValue"):
            if k in val:
                out[a.get("key")] = val[k]
                break
    return out


def _kind(k) -> int:
    if isinstance(k, str):
        return KIND_NAMES.get(k, 0)
    return int(k or 0)


def _ts(nanos) -> Decimal:
    return Decimal(int(nanos)) / Decimal(1_000_000_000)


def load_spans(path: str) -> list[dict]:
    with open(path, encoding="utf-8-sig") as fh:
        text = fh.read()
    docs = []
    try:
        docs = [json.loads(text)]
    except ValueError:
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip():
                try:
                    docs.append(json.loads(line))
                except ValueError as exc:
                    raise OtelError(f"{path}:{n}: not JSON ({exc})") from exc
    spans = []
    for line_no, d in enumerate(docs, 1):
        if not isinstance(d, dict) or "resourceSpans" not in d:
            raise OtelError(f"{path}: expected OTLP/JSON with resourceSpans")
        for rs in d["resourceSpans"]:
            res = _attrs((rs.get("resource") or {}).get("attributes"))
            for ss in rs.get("scopeSpans") or rs.get("instrumentationLibrarySpans") or []:
                scope = (ss.get("scope") or ss.get("instrumentationLibrary") or {}).get("name", "")
                for s in ss.get("spans") or []:
                    spans.append({
                        "trace": _hex(s.get("traceId")), "id": _hex(s.get("spanId")),
                        "parent": _hex(s.get("parentSpanId")), "name": s.get("name", ""),
                        "kind": _kind(s.get("kind")), "start": _ts(s["startTimeUnixNano"]),
                        "end": _ts(s["endTimeUnixNano"]), "attrs": _attrs(s.get("attributes")),
                        "service": res.get("service.name", "unknown_service"), "scope": scope,
                        "line": line_no if len(docs) > 1 else None,
                        "error": (s.get("status") or {}).get("code") in (2, "STATUS_CODE_ERROR")})
    return spans


def _is_http(s) -> bool:
    a = s["attrs"]
    return "http.request.method" in a or "http.method" in a


def _url(s) -> str:
    a = s["attrs"]
    return a.get("url.full") or a.get("http.url") or a.get("url.path") or a.get("http.target") or ""


def convert(path: str, branch: str, service: str) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        sha = hashlib.sha256(fh.read()).hexdigest()
    tag = sha[:12]
    spans = load_spans(path)
    by_id = {(s["trace"], s["id"]): s for s in spans}
    children: dict = {}
    for s in spans:
        children.setdefault((s["trace"], s["parent"]), []).append(s)

    def descendants(s):
        # visited set: a span that names itself (or an ancestor) as parent must not loop forever
        # (found by the phase 3 fuzzer: spans with empty ids hung `nir convert otel`)
        out, todo, seen = [], [s], {id(s)}
        while todo:
            cur = todo.pop()
            for c in children.get((cur["trace"], cur["id"]), []):
                if id(c) not in seen:
                    seen.add(id(c))
                    out.append(c)
                    todo.append(c)
        return out

    def where(s):
        return (f"span {s['name']!r} {s['id']} (trace {s['trace']}, service {s['service']}"
                + (f", {os.path.basename(path)} line {s['line']}" if s["line"] else "") + ")")

    events: list[dict] = []

    def ev(ts, phase, edge, s, suffix, detail, rid, corr=None, observer=None):
        e = {"branch": branch, "service": service, "observer": observer or f"otel:{s['service']}",
             "ts": iso_from_epoch(ts), "phase": phase, "edge": edge,
             "event_id": f"otel:{tag}:{s['id']}:{suffix}", "detail": detail, "request_id": rid}
        host = s["attrs"].get("server.address")
        if host:
            e["host"] = str(host).rsplit(":", 1)[0] if ":" in str(host) and not str(host).startswith("[") else str(host)
        if corr:
            e["correlation"] = corr
        events.append(e)

    roots = [s for s in spans if s["kind"] == KIND_CLIENT and _is_http(s)
             and not (by_id.get((s["trace"], s["parent"])) and _is_http(by_id[(s["trace"], s["parent"])])
                      and by_id[(s["trace"], s["parent"])]["kind"] == KIND_CLIENT)]
    per_trace: dict = {}
    for r in roots:
        per_trace.setdefault(r["trace"], []).append(r)
    unsplit = []
    client_rid = {}
    for r in sorted(roots, key=lambda s: s["start"]):
        many = len(per_trace[r["trace"]]) > 1
        rid = f"{r['trace']}-{r['id']}" if many else r["trace"]
        corr = (f"trace {r['trace']} holds {len(per_trace[r['trace']])} HTTP client requests; this one is "
                f"named by its client span id {r['id']}") if many else None
        client_rid[(r["trace"], r["id"])] = rid
        sub = {s["name"]: s for s in descendants(r)}
        method = r["attrs"].get("http.request.method") or r["attrs"].get("http.method")
        what = f"{method} {_url(r)}".strip()
        if not any(n.startswith("http.") for n in sub):
            unsplit.append(rid)
            continue
        gc = sub.get("http.getconn")
        reused = bool(gc and gc["attrs"].get("http.conn.reused") in (True, "true"))
        scheme = _url(r).split(":", 1)[0].lower() if "://" in _url(r) else r["attrs"].get("url.scheme", "")
        if reused:
            for ph in ("dns", "tcp", "tls"):
                ev(gc["end"], ph, "skipped", gc, f"{ph}-skip",
                   f"connection reused (http.getconn http.conn.reused=true, idle "
                   f"{gc['attrs'].get('http.conn.idletime', '?')}); {where(gc)}", rid, corr)
        else:
            for ph, name in (("dns", "http.dns"), ("tcp", "http.connect"), ("tls", "http.tls")):
                s = sub.get(name)
                if s:
                    ev(s["start"], ph, "start", s, "start", f"{name} start; {where(s)}", rid, corr)
                    ev(s["end"], ph, "end", s, "end", f"{name} end"
                       + (f", addrs {s['attrs'].get('http.dns.addrs')}" if ph == "dns" else "")
                       + ("; span status ERROR" if s["error"] else "") + f"; {where(s)}", rid, corr)
                elif ph == "tls" and scheme == "http":
                    anchor = gc or r
                    ev(anchor["end"], "tls", "skipped", anchor, "tls-skip", f"cleartext http:// URL; {where(r)}",
                       rid, corr)
        send, recv = sub.get("http.send"), sub.get("http.receive")
        if send:
            ev(send["end"], "app", "start", send, "app-start",
               f"http.send end (request written): {what}; {where(send)}", rid, corr)
        if recv:
            ev(recv["start"], "app", "end", recv, "app-end",
               f"http.receive start (first response byte); {where(recv)}", rid, corr)
            ev(recv["start"], "transfer", "start", recv, "xfer-start",
               f"http.receive start (first response byte); {where(recv)}", rid, corr)
            ev(recv["end"], "transfer", "end", recv, "xfer-end",
               f"http.receive end (connection returned to the idle pool, finding O2); {where(recv)}", rid, corr)
    servers = 0
    for s in spans:
        if s["kind"] != KIND_SERVER or not _is_http(s):
            continue
        parent = by_id.get((s["trace"], s["parent"]))
        rid = client_rid.get((s["trace"], s["parent"])) or (
            s["trace"] if len(per_trace.get(s["trace"], [])) <= 1 else f"{s['trace']}-{s['parent']}")
        method = s["attrs"].get("http.request.method") or s["attrs"].get("http.method")
        servers += 1
        note = ("server-side handling only: excludes the network round trip and the client's own work"
                + ("" if parent else "; the client side of this trace is not in the file"))
        ev(s["start"], "app", "start", s, "srv-start",
           f"SERVER span start {method} {_url(s)}; {where(s)}", rid, note, f"otel-server:{s['service']}")
        ev(s["end"], "app", "end", s, "srv-end", f"SERVER span end; {where(s)}", rid, note,
           f"otel-server:{s['service']}")
    meta = {"otel": os.path.basename(path), "sha256": sha, "spans": len(spans),
            "traces": len({s["trace"] for s in spans}), "requests": len(roots), "server_spans": servers,
            "unsplit": unsplit}
    return events, meta
