"""Convert a pcap/pcapng into schema-v1 events, using TShark (run as a separate program).

What is measured, per HTTP/1.x request found in the capture:
  dns       first query -> answer, for the lookup that preceded this request's connection
            (retransmitted queries are emitted as duplicates of the start edge: finding T1)
  tcp       client SYN -> server SYN-ACK; "skipped" when the request reused a connection (C1)
  tls       ClientHello -> the frame that completes the handshake for the client: the later of
            the client's and the server's ChangeCipherSpec/Finished flights (TLS 1.3: the client's
            Finished; full TLS 1.2: the server's Finished). "skipped" for cleartext streams and
            for later requests on a reused TLS connection.
            HTTPS payload is only readable with the session keys (SSLKEYLOGFILE, `--tls-keylog`).
            Without them a TLS stream yields TCP, TLS and (via SNI) DNS only: app and transfer
            stay unknown, because TLS 1.3 session tickets sent after the handshake look exactly
            like response data on the wire (finding L1).
  app       request frame -> first response payload byte (time to first byte, T2/C3)
  transfer  first response payload byte -> frame that completes the response

Correlation:
  * request_id comes from a single, unambiguous X-Request-ID header. Several distinct values
    (curl applies every -H to every URL: finding C2) do not pick one; the request is then
    named by its position on its TCP stream and the ambiguity is recorded in `correlation`.
    The same value on several exchanges (finding B3) keeps the id on the earliest one only.
  * TCP and HTTP evidence is joined exactly, by TCP stream.
  * DNS has no identifier on the wire. A lookup is joined to a request only when its name
    equals the Host header and it is the only lookup of that name between the previous
    connection to that host and this connection's SYN. Such joins carry a `correlation` note
    and are shown as inferred. Anything else is emitted without request_id (reported unjoined).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess

from .common import iso_from_epoch

FIELDS = [
    "frame.number", "frame.time_epoch",
    "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack", "tcp.len",
    "udp.srcport", "udp.dstport",
    "dns.id", "dns.flags.response", "dns.qry.name", "dns.qry.type",
    "dns.retransmission", "dns.retransmit_request_in", "dns.response_to", "dns.time",
    "http.request", "http.response", "http.host", "http.request.method", "http.request.uri",
    "http.request.line", "http.response.code", "http.request_in",
    "tls.handshake.type", "tls.record.content_type", "tls.record.opaque_type",
    "tls.handshake.extensions.supported_version", "tls.handshake.extensions_server_name",
]


class PcapError(RuntimeError):
    pass


def _true(v) -> bool:
    return v is not None and str(v).lower() in ("true", "1")


def _vals(r: dict, key: str) -> list:
    v = r.get(key)
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def _request_ids(lines) -> set:
    """X-Request-ID values; without one, the trace id of a W3C traceparent header (OpenTelemetry)."""
    xr = {l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("x-request-id:")}
    if xr:
        return xr
    out = set()
    for l in lines:
        if l.lower().startswith("traceparent:"):
            parts = l.split(":", 1)[1].strip().split("-")
            if len(parts) >= 4 and len(parts[1]) == 32:
                out.add(parts[1].lower())
    return out


def run_tshark(path: str, tshark: str | None = None, keylog: str | None = None) -> list[dict]:
    tshark = tshark or os.environ.get("NIR_TSHARK") or shutil.which("tshark")
    if not tshark:
        raise PcapError("tshark not found; install Wireshark's tshark 4.x or set NIR_TSHARK")
    cmd = [tshark, "-n", "-2", "-r", path, "-Y", "dns || tcp", "-T", "json"]
    if keylog:
        if not os.path.isfile(keylog):
            raise PcapError(f"TLS key log not found: {keylog}")
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    for f in FIELDS:
        cmd += ["-e", f]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise PcapError(f"tshark failed ({proc.returncode}): {proc.stderr.strip()[-500:]}")
    rows = []
    for pkt in json.loads(proc.stdout or "[]"):
        layers = pkt["_source"]["layers"]
        row = {}
        for k, v in layers.items():
            row[k] = v if k == "http.request.line" else (v[0] if len(v) == 1 else v)
        rows.append(row)
    rows.sort(key=lambda r: int(r["frame.number"]))
    return rows


def tshark_version(tshark: str | None = None) -> str:
    tshark = tshark or os.environ.get("NIR_TSHARK") or shutil.which("tshark")
    out = subprocess.run([tshark, "--version"], capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else "unknown"


def _tls_handshake(st: dict) -> int | None:
    """Frame that completes the TLS handshake for the client, or None if it is not visible."""
    sh = st["tls_sh"]
    if sh is None:
        return None
    c = next((n for n, side, ct in st["tls_recs"] if side == "c" and n >= sh and "20" in ct), None)
    s = next((n for n, side, ct in st["tls_recs"] if side == "s" and n >= sh and "20" in ct), None)
    if st["tls13"]:  # a TLS 1.3 peer may skip the compatibility ChangeCipherSpec
        if c is None:
            c = next((n for n, side, ct in st["tls_recs"] if side == "c" and n > sh), None)
        if s is None:
            s = sh
    if c is None or s is None:
        return None
    return max(c, s)


def _tls_events(ev, by_frame, st: dict, sid, common: dict) -> list:
    out = []
    ch = st["tls_ch"]
    if ch is None:
        return out
    ver = "TLS 1.3" if st["tls13"] else ("TLS 1.2 or older" if st["tls_sh"] else "version unknown")
    out.append(ev(by_frame[ch]["frame.time_epoch"], "tls", "start", f"tcp{sid}:tls-ch",
                  f"frame {ch} ClientHello" + (f" (SNI {st['sni']})" if st["sni"] else ""), **common))
    end = _tls_handshake(st)
    if end is not None:
        who = "client" if any(n == end and side == "c" for n, side, _ in st["tls_recs"]) else "server"
        out.append(ev(by_frame[end]["frame.time_epoch"], "tls", "end", f"tcp{sid}:tls-done",
                      f"frame {end} {who} Finished completes the {ver} handshake "
                      f"(ServerHello frame {st['tls_sh']})", **common))
    return out


def convert(path: str, branch: str, service: str, tshark: str | None = None,
            keylog: str | None = None) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        sha = hashlib.sha256(fh.read()).hexdigest()
    cap = os.path.basename(path)
    tag = sha[:12]
    rows = run_tshark(path, tshark, keylog)
    obs = f"pcap:{cap}"
    base = {"branch": branch, "service": service, "observer": obs}
    events: list[dict] = []

    def ev(ts_epoch, phase, edge, event_id, detail, **kw):
        e = dict(base, ts=iso_from_epoch(ts_epoch), phase=phase, edge=edge,
                 event_id=f"pcap:{tag}:{event_id}", detail=detail)
        e.update(kw)
        return e

    by_frame = {int(r["frame.number"]): r for r in rows}

    # ---- DNS transactions -------------------------------------------------------------
    queries, retrans, answers = {}, [], {}
    for r in rows:
        if "dns.id" not in r:
            continue
        n = int(r["frame.number"])
        if not _true(r.get("dns.flags.response")):
            if _true(r.get("dns.retransmission")) and r.get("dns.retransmit_request_in"):
                retrans.append((n, int(r["dns.retransmit_request_in"])))
            else:
                queries[n] = r
        elif r.get("dns.response_to"):
            answers[int(r["dns.response_to"])] = r
    txs = []
    for qn, q in queries.items():
        a = answers.get(qn)
        txs.append({"qframe": qn, "name": q.get("dns.qry.name"), "qtype": q.get("dns.qry.type"),
                    "qts": q["frame.time_epoch"],
                    "aframe": int(a["frame.number"]) if a else None,
                    "ats": a["frame.time_epoch"] if a else None,
                    "dnstime": a.get("dns.time") if a else None,
                    "retrans": [rn for rn, orig in retrans if orig == qn]})
    txs.sort(key=lambda t: t["qframe"])

    # ---- TCP streams and HTTP exchanges ----------------------------------------------
    streams: dict[str, dict] = {}
    for r in rows:
        s = r.get("tcp.stream")
        if s is None:
            continue
        st = streams.setdefault(s, {"syn": None, "synack": None, "client_port": None,
                                    "server_port": None, "requests": [], "responses": {},
                                    "server_data": [], "tls": False, "tls_ch": None,
                                    "tls_sh": None, "tls13": False, "tls_recs": [], "sni": None})
        n = int(r["frame.number"])
        syn, ack = _true(r.get("tcp.flags.syn")), _true(r.get("tcp.flags.ack"))
        if syn and not ack and st["syn"] is None:
            st["syn"] = n
            st["client_port"], st["server_port"] = r.get("tcp.srcport"), r.get("tcp.dstport")
        elif syn and ack and st["synack"] is None:
            st["synack"] = n
        hs = _vals(r, "tls.handshake.type")
        cts = _vals(r, "tls.record.content_type") + _vals(r, "tls.record.opaque_type")
        if hs or cts:
            st["tls"] = True
            side = "s" if st["server_port"] is not None and r.get("tcp.srcport") == st["server_port"] else "c"
            st["tls_recs"].append((n, side, cts))
            if "1" in hs and st["tls_ch"] is None:
                st["tls_ch"] = n
                st["sni"] = (_vals(r, "tls.handshake.extensions_server_name") or [None])[0]
            if "2" in hs and st["tls_sh"] is None:
                st["tls_sh"] = n
                st["tls13"] = "0x0304" in _vals(r, "tls.handshake.extensions.supported_version")
        if "http.request" in r or r.get("http.request.method"):
            st["requests"].append(n)
            if st["client_port"] is None:
                st["client_port"], st["server_port"] = r.get("tcp.srcport"), r.get("tcp.dstport")
        if r.get("http.request_in"):
            st["responses"][int(r["http.request_in"])] = n
        if st["server_port"] is not None and r.get("tcp.srcport") == st["server_port"] \
                and int(r.get("tcp.len") or 0) > 0:
            # On TLS only a decrypted application-data record is response data: TLS 1.3 servers
            # send session tickets (handshake records) after the handshake, which would otherwise
            # pass for the first response byte (finding L1).
            if not st["tls"] or "23" in _vals(r, "tls.record.content_type"):
                st["server_data"].append(n)

    used_tx = set()
    last_conn_to_host: dict[str, float] = {}
    # The same X-Request-ID on several exchanges (a browser adds extra headers to every request
    # of the page, e.g. its /favicon.ico: finding B3) must not merge them into one request. The
    # earliest exchange keeps the id; later ones become "<id>~<n>" with a correlation note.
    id_seen: dict = {}
    repeat_name: dict = {}
    for sid in streams:
        for reqn in streams[sid]["requests"]:
            lines = by_frame[reqn].get("http.request.line") or []
            vals = _request_ids(lines)
            if len(vals) == 1:
                id_seen.setdefault(vals.pop(), []).append(reqn)
    for rid0, frames in id_seen.items():
        frames.sort()
        for n, reqn in enumerate(frames[1:], start=2):
            repeat_name[reqn] = (f"{rid0}~{n}", frames[0])
    for sid in sorted(streams, key=lambda s: (streams[s]["syn"] or streams[s]["requests"][0]
                                              if streams[s]["requests"] or streams[s]["syn"] else 0)):
        st = streams[sid]
        conn = f"{cap}:tcp{sid}"
        if not st["requests"]:
            if st["tls_ch"] is None:
                continue
            host = st["sni"]
            note = (f"HTTPS on TCP stream {sid} is not decrypted (no TLS key log): the requests on this "
                    "connection cannot be told apart and app/transfer are not measured, because "
                    "encrypted session tickets look like response data (finding L1); the stream is "
                    "named by position" + (f"; server name {host} from the ClientHello SNI" if host else ""))
            common = dict(request_id=f"{cap}:tcp{sid}#1", conn_id=conn, host=host, correlation=note)
            if st["syn"] is not None:
                events.append(ev(by_frame[st["syn"]]["frame.time_epoch"], "tcp", "start",
                                 f"tcp{sid}:syn", f"frame {st['syn']} SYN", **common))
            if st["synack"] is not None:
                events.append(ev(by_frame[st["synack"]]["frame.time_epoch"], "tcp", "end",
                                 f"tcp{sid}:synack", f"frame {st['synack']} SYN-ACK", **common))
            events.extend(_tls_events(ev, by_frame, st, sid, common))
        else:
            first_req = by_frame[st["requests"][0]]
            host = (first_req.get("http.host") or "").rsplit(":", 1)[0] or st["sni"] or None
            for i, reqn in enumerate(st["requests"]):
                req = by_frame[reqn]
                lines = req.get("http.request.line") or []
                ids = sorted(_request_ids(lines))
                corr = None
                if len(ids) == 1 and reqn in repeat_name:
                    rid, first = repeat_name[reqn]
                    corr = (f"X-Request-ID {ids[0]} also on the earlier request in frame {first}; this "
                            f"exchange (GET {req.get('http.request.uri')}) is listed separately")
                elif len(ids) == 1:
                    rid = ids[0]
                else:
                    rid = f"{cap}:tcp{sid}#{i + 1}"
                    corr = (f"request named by its position on TCP stream {sid} (exchange {i + 1}); "
                            + (f"X-Request-ID is ambiguous ({', '.join(ids)})" if ids
                               else "no X-Request-ID header"))
                common = dict(request_id=rid, conn_id=conn, host=host, correlation=corr)
                t_req = req["frame.time_epoch"]
                uri = req.get("http.request.uri")
                # TCP
                if i == 0:
                    if st["syn"] is not None:
                        events.append(ev(by_frame[st["syn"]]["frame.time_epoch"], "tcp", "start",
                                         f"tcp{sid}:syn", f"frame {st['syn']} SYN", **common))
                    if st["synack"] is not None:
                        events.append(ev(by_frame[st["synack"]]["frame.time_epoch"], "tcp", "end",
                                         f"tcp{sid}:synack", f"frame {st['synack']} SYN-ACK", **common))
                else:
                    events.append(ev(t_req, "tcp", "skipped", f"tcp{sid}:{reqn}:tcp-skip",
                                     f"connection reused: TCP stream {sid} was opened"
                                     + (f" at frame {st['syn']}" if st["syn"] else "")
                                     + " for an earlier request", **common))
                    events.append(ev(t_req, "dns", "skipped", f"tcp{sid}:{reqn}:dns-skip",
                                     "connection reused: no lookup needed for this request", **common))
                if not st["tls"]:
                    events.append(ev(t_req, "tls", "skipped", f"tcp{sid}:{reqn}:tls-skip",
                                     f"cleartext HTTP on TCP stream {sid}", **common))
                elif i == 0:
                    events.extend(_tls_events(ev, by_frame, st, sid, common))
                else:
                    events.append(ev(t_req, "tls", "skipped", f"tcp{sid}:{reqn}:tls-skip",
                                     f"connection reused: the TLS session on TCP stream {sid} was "
                                     "set up for an earlier request", **common))
                # App / transfer
                events.append(ev(t_req, "app", "start", f"tcp{sid}:{reqn}:req",
                                 f"frame {reqn} {req.get('http.request.method', '')} {uri}".strip(), **common))
                resp_n = st["responses"].get(reqn)
                first = next((n for n in st["server_data"] if n > reqn and (resp_n is None or n <= resp_n)), None)
                if first is not None:
                    t_first = by_frame[first]["frame.time_epoch"]
                    events.append(ev(t_first, "app", "end", f"tcp{sid}:{reqn}:first-byte",
                                     f"frame {first} first response payload byte", **common))
                    events.append(ev(t_first, "transfer", "start", f"tcp{sid}:{reqn}:xfer-start",
                                     f"frame {first} first response payload byte", **common))
                if resp_n is not None:
                    resp = by_frame[resp_n]
                    events.append(ev(resp["frame.time_epoch"], "transfer", "end",
                                     f"tcp{sid}:{reqn}:resp", f"frame {resp_n} completes HTTP "
                                     f"{resp.get('http.response.code', '')} response", **common))
        # DNS for the first request on this connection
        if host and st["syn"] is not None:
            syn_ts = float(by_frame[st["syn"]]["frame.time_epoch"])
            after = last_conn_to_host.get(host, float("-inf"))
            cands = [t for t in txs if t["name"] == host and t["qframe"] not in used_tx
                     and after < float(t["qts"]) < syn_ts
                     and (t["ats"] is None or float(t["ats"]) <= syn_ts)]
            per_type: dict[str, list] = {}
            for t in cands:
                per_type.setdefault(t["qtype"], []).append(t)
            # A lookup may span several transactions: glibc retries with the same id (TShark marks
            # a retransmission), Go resolvers (k6, blackbox_exporter) retry with a NEW id, which
            # TShark treats as an unrelated query and times on its own. Accept several
            # transactions of one type only when every one but the last went unanswered.
            def chain_ok(v):
                v = sorted(v, key=lambda t: float(t["qts"]))
                return all(t["ats"] is None for t in v[:-1])
            if cands and all(chain_ok(v) for v in per_type.values()):
                first_ids = [e for e in events if e.get("conn_id") == conn and e["phase"] == "app"
                             and e["edge"] == "start"] or [e for e in events if e.get("conn_id") == conn]
                rid0 = first_ids[0]["request_id"]
                corr0 = first_ids[0].get("correlation")
                note = (f"DNS {host} joined by name and order: it matches the Host header (or TLS SNI) and is the only "
                        f"lookup of that name between the previous connection to {host} and SYN frame "
                        f"{st['syn']}")
                if corr0:
                    note = corr0 + "; " + note
                q0 = min(cands, key=lambda t: float(t["qts"]))
                answered = [t for t in cands if t["ats"] is not None]
                common = dict(request_id=rid0, conn_id=None, host=host, correlation=note)
                types = "/".join(sorted({t["qtype"] for t in cands}))
                events.append(ev(q0["qts"], "dns", "start", f"dns-q:{q0['qframe']}",
                                 f"frame {q0['qframe']} query {host} (type {types})", **common))
                for t in sorted(cands, key=lambda t: float(t["qts"])):
                    if t is not q0 and any(o["qtype"] == t["qtype"] and o["ats"] is None
                                           and float(o["qts"]) < float(t["qts"]) for o in cands):
                        events.append(ev(t["qts"], "dns", "start", f"dns-q:{q0['qframe']}",
                                         f"frame {t['qframe']} retry of unanswered query (new transaction "
                                         f"id); clock not restarted; TShark dns.time for this transaction "
                                         f"alone is {t['dnstime']} s", **common))
                    for rn in t["retrans"]:
                        events.append(ev(by_frame[rn]["frame.time_epoch"], "dns", "start",
                                         f"dns-q:{q0['qframe']}",
                                         f"frame {rn} retransmission of query frame {t['qframe']}; "
                                         "clock not restarted", **common))
                if answered and all(any(o["qtype"] == t["qtype"] and o["ats"] is not None for o in cands)
                                    for t in cands):
                    a_last = max(answered, key=lambda t: float(t["ats"]))
                    unanswered = [t["qframe"] for t in cands if t["ats"] is None]
                    events.append(ev(a_last["ats"], "dns", "end", f"dns-r:{a_last['aframe']}",
                                     f"frame {a_last['aframe']} answer {host} (last of {len(cands)} "
                                     f"transaction(s)" + (f"; unanswered attempts: frames {unanswered}" if unanswered else "")
                                     + ")",
                                     **common))
                used_tx.update(t["qframe"] for t in cands)
            last_conn_to_host[host] = syn_ts
    # DNS lookups that could not be attributed to one request
    for t in txs:
        if t["qframe"] in used_tx:
            continue
        common = dict(host=t["name"])
        events.append(ev(t["qts"], "dns", "start", f"dns-q:{t['qframe']}",
                         f"frame {t['qframe']} query {t['name']} (not attributable to one request)", **common))
        if t["ats"] is not None:
            events.append(ev(t["ats"], "dns", "end", f"dns-r:{t['aframe']}",
                             f"frame {t['aframe']} answer {t['name']}", **common))
    meta = {"pcap": cap, "sha256": sha, "tshark": tshark_version(tshark), "packets": len(rows),
            "keylog": os.path.basename(keylog) if keylog else None}
    return events, meta
