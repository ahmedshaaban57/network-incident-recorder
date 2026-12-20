"""Convert Zeek logs (conn.log, dns.log, http.log; TSV or JSON) into schema-v1 events.

Zeek is a passive sensor. Its default logs carry, per HTTP request:
  dns       one dns.log row per query/answer transaction (ts, rtt). A lookup is joined to the
            request's connection by name and order, like the pcap converter does, and chained
            across retries:
              * same-id retransmission: Zeek writes an EXTRA row with the same uid and trans_id,
                ts = the retransmission, no rtt and no rcode. It is not a failed lookup; it is a
                duplicate of the start edge (finding Z1, agrees with TShark T1).
              * new-id retry (Go resolvers): the first query is its own row with no answer, on its
                own uid (conn_state S0). The retry's rtt covers only the retry (finding Z2, like
                TShark T3), so the lookup is measured from the first attempt.
              * a NOERROR reply with no answer records (an empty AAAA) has rtt unset and
                rejected=T although the reply arrived (finding Z3). The answer time is then taken
                from conn.log (ts + duration of that one-query UDP flow) and labelled as such.
  tcp       start = conn.log ts when history begins with S (the originator's SYN; agrees with the
            SYN frame to the microsecond, Z4). Zeek's default logs have no SYN-ACK time, so the
            TCP end edge is absent and nir reports the phase as unknown rather than guess.
            trans_depth > 1 is a reused connection: tcp and dns are "skipped".
  tls       "skipped" when conn.log service is http without ssl.
  app       start = http.log ts (the request; agrees with the request frame, Z4). Default logs
            have no response timing, so app end and transfer are absent (unknown / not recorded).
            With the optional site policy lab/zeek/nir-request-id.zeek, http.log also carries
            nir_reply_ts (status line parsed = first response bytes) and nir_reply_done_ts
            (response complete), giving app end and transfer. These are labelled as site-policy
            fields, not Zeek defaults.
conn.log duration is NOT used as a request time: it runs until the connection closes, which for
a keep-alive client (k6) is seconds after the response (finding Z5).

request_id comes from an optional http.log `request_id` column (lab/zeek/nir-request-id.zeek logs
X-Request-ID). Without it a request is named zeek:<uid>#<trans_depth>, with a correlation note.
"""
from __future__ import annotations

import hashlib
import json
import os
from decimal import Decimal

from ..schema import lookup_failed
from .common import iso_from_epoch


class ZeekError(RuntimeError):
    pass


def read_log(path: str) -> list[dict]:
    """Read one Zeek log, ASCII TSV (with #fields header) or JSON lines. Values stay strings or
    Decimals so timestamps keep their exact digits; unset fields become None."""
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    rows: list[dict] = []
    first = next((l for l in text.splitlines() if l.strip()), "")
    if first.startswith("{"):
        for n, line in enumerate(text.splitlines(), 1):
            if line.strip():
                r = json.loads(line, parse_float=Decimal)
                r["_line"] = n
                rows.append(r)
        return rows
    sep, unset, empty, fields = "\t", "-", "(empty)", None
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("#"):
            key, _, val = line[1:].partition(" " if line.startswith("#separator") else "\t")
            if key == "separator":
                sep = val.encode().decode("unicode_escape")
            elif key == "unset_field":
                unset = val
            elif key == "empty_field":
                empty = val
            elif key == "fields":
                fields = val.split(sep)
            continue
        if not line.strip():
            continue
        if fields is None:
            raise ZeekError(f"{path}:{n}: data before #fields header")
        vals = line.split(sep)
        if len(vals) != len(fields):
            raise ZeekError(f"{path}:{n}: {len(vals)} values for {len(fields)} fields")
        r = {}
        for k, v in zip(fields, vals):
            r[k] = None if v == unset else ([] if v == empty else v)
        r["_line"] = n
        rows.append(r)
    return rows


def _find(directory: str, name: str) -> str | None:
    for cand in (f"{name}.log", f"{name}.json", f"{name}.log.json"):
        p = os.path.join(directory, cand)
        if os.path.exists(p):
            return p
    return None


def _d(v) -> Decimal | None:
    return None if v is None else Decimal(str(v))


def _bool(v) -> bool:
    return v is True or str(v) in ("T", "true", "True")


def dns_transactions(dns_rows: list[dict], conns: dict) -> list[dict]:
    """Group dns.log rows into query/answer transactions (findings Z1 and Z3)."""
    groups: dict[tuple, list] = {}
    for r in dns_rows:
        key = (r["uid"], r.get("trans_id"), r.get("query"), r.get("qtype_name") or r.get("qtype"))
        groups.setdefault(key, []).append(r)
    txs = []
    for (uid, tid, name, qtype), rows in groups.items():
        rows.sort(key=lambda r: _d(r["ts"]))
        answered = [r for r in rows if r.get("rtt") is not None]
        replied = [r for r in rows if r.get("rcode") is not None]
        first = rows[0]
        qts = _d(first["ts"])
        ats, how = None, None
        if answered:
            a = answered[0]
            ats = _d(a["ts"]) + _d(a["rtt"])
            how = f"dns.log line {a['_line']} rtt {a['rtt']} s"
        elif replied:
            c = conns.get(uid)
            same_uid = sum(1 for k in groups if k[0] == uid)
            if c and c.get("duration") is not None and int(c.get("resp_pkts") or 0) >= 1 and same_uid == 1:
                ats = _d(c["ts"]) + _d(c["duration"])
                how = (f"reply {replied[0].get('rcode_name')} with no answer records: dns.log rtt unset "
                       f"(rejected={replied[0].get('rejected')}); answer time from conn.log line {c['_line']} "
                       f"ts+duration (finding Z3)")
        retrans = [r for r in rows[1:] if r.get("rtt") is None and r.get("rcode") is None]
        rcode = (answered or replied or [{}])[0].get("rcode_name")
        txs.append({"rcode": rcode if rcode not in (None, "-", "NOERROR") else None, "uid": uid, "trans_id": tid, "name": name, "qtype": qtype, "qts": qts,
                    "qline": first["_line"], "ats": ats, "how": how, "rtt": answered[0]["rtt"] if answered else None,
                    "retrans": retrans})
    txs.sort(key=lambda t: t["qts"])
    return txs



def convert(directory: str, branch: str, service: str) -> tuple[list, dict]:
    paths = {n: _find(directory, n) for n in ("conn", "dns", "http")}
    if not paths["http"] and not paths["dns"]:
        raise ZeekError(f"{directory}: no http.log or dns.log found")
    logs = {n: (read_log(p) if p else []) for n, p in paths.items()}
    shas = {}
    for n, p in paths.items():
        if p:
            with open(p, "rb") as fh:
                shas[n] = hashlib.sha256(fh.read()).hexdigest()
    tag = hashlib.sha256("".join(shas.get(n, "") for n in ("conn", "dns", "http")).encode()).hexdigest()[:12]
    label = os.path.basename(os.path.normpath(directory))
    obs = f"zeek:{label}"
    base = {"branch": branch, "service": service, "observer": obs}
    events: list[dict] = []

    def ev(ts, phase, edge, eid, detail, **kw):
        e = dict(base, ts=iso_from_epoch(ts), phase=phase, edge=edge,
                 event_id=f"zeek:{tag}:{eid}", detail=detail)
        e.update(kw)
        return e

    conns = {c["uid"]: c for c in logs["conn"]}

    txs = dns_transactions(logs["dns"], conns)

    # ---- HTTP requests ---------------------------------------------------------------
    by_uid: dict[str, list] = {}
    for r in logs["http"]:
        by_uid.setdefault(r["uid"], []).append(r)
    order = sorted(by_uid, key=lambda u: _d(conns[u]["ts"]) if u in conns else _d(by_uid[u][0]["ts"]))
    used = set()
    last_conn_to_host: dict[str, Decimal] = {}
    for uid in order:
        reqs = sorted(by_uid[uid], key=lambda r: int(r.get("trans_depth") or 0))
        c = conns.get(uid)
        conn_id = f"zeek:{uid}"
        host = (reqs[0].get("host") or "").rsplit(":", 1)[0] or None
        first_common = None
        for r in reqs:
            depth = int(r.get("trans_depth") or 0)
            raw = r.get("request_id")
            ids = sorted({x.strip() for x in str(raw).split(",") if x.strip()}) if raw else []
            corr = None
            if len(ids) == 1:
                rid = ids[0]
            else:
                rid = f"zeek:{uid}#{depth}"
                corr = (f"request named by Zeek connection uid {uid} and trans_depth {depth}; "
                        + (f"X-Request-ID is ambiguous ({', '.join(ids)})" if ids
                           else "http.log has no request_id column"))
            common = dict(request_id=rid, conn_id=conn_id, host=host, correlation=corr)
            if first_common is None:
                first_common = common
            t_req = r["ts"]
            hl = f"http.log line {r['_line']}"
            if depth <= 1:
                if c and str(c.get("history") or "").startswith("S"):
                    events.append(ev(c["ts"], "tcp", "start", f"{uid}:syn",
                                     f"conn.log line {c['_line']} ts (originator SYN, history {c.get('history')}); "
                                     "Zeek's default logs have no SYN-ACK time", **common))
            else:
                events.append(ev(t_req, "tcp", "skipped", f"{uid}:{depth}:tcp-skip",
                                 f"connection reused: {hl} trans_depth {depth} on Zeek uid {uid}", **common))
                events.append(ev(t_req, "dns", "skipped", f"{uid}:{depth}:dns-skip",
                                 "connection reused: no lookup needed for this request", **common))
            svc = str((c or {}).get("service") or "")
            if c and "http" in svc.split(",") and "ssl" not in svc.split(","):
                events.append(ev(t_req, "tls", "skipped", f"{uid}:{depth}:tls-skip",
                                 f"cleartext HTTP (conn.log service={svc})", **common))
            reply, done = r.get("nir_reply_ts"), r.get("nir_reply_done_ts")
            events.append(ev(t_req, "app", "start", f"{uid}:{depth}:req",
                             f"{hl} {r.get('method') or ''} {r.get('uri') or ''} -> {r.get('status_code')}"
                             + ("" if reply is not None else "; default http.log has no response time"), **common))
            if reply is not None:
                events.append(ev(reply, "app", "end", f"{uid}:{depth}:reply",
                                 f"{hl} nir_reply_ts (response status line parsed; site policy "
                                 "nir-request-id.zeek, not a Zeek default field)", **common))
                events.append(ev(reply, "transfer", "start", f"{uid}:{depth}:xfer-start",
                                 f"{hl} nir_reply_ts", **common))
                if done is not None:
                    events.append(ev(done, "transfer", "end", f"{uid}:{depth}:reply-done",
                                     f"{hl} nir_reply_done_ts (response complete; site policy)", **common))
        # DNS for the first request on this connection (inferred join, like the pcap converter)
        if host and first_common is not None:
            # The lookup must finish before the SYN; without conn.log, before the request.
            syn_ts = _d(c["ts"]) if c is not None else _d(reqs[0]["ts"])
            bound = (f"the SYN (conn.log line {c['_line']})" if c is not None
                     else f"the request (http.log line {reqs[0]['_line']}; no conn.log row)")
            after = last_conn_to_host.get(host, Decimal("-Infinity"))
            cands = [t for t in txs if t["name"] == host and id(t) not in used
                     and after < t["qts"] < syn_ts and (t["ats"] is None or t["ats"] <= syn_ts)]
            per_type: dict[str, list] = {}
            for t in cands:
                per_type.setdefault(t["qtype"], []).append(t)

            def chain_ok(v):
                v = sorted(v, key=lambda t: t["qts"])
                return all(t["ats"] is None for t in v[:-1])
            if cands and all(chain_ok(v) for v in per_type.values()):
                note = (f"DNS {host} joined by name and order: it matches the Host header and is the only "
                        f"lookup of that name between the previous connection to {host} and {bound}")
                if first_common.get("correlation"):
                    note = first_common["correlation"] + "; " + note
                cm = dict(request_id=first_common["request_id"], conn_id=None, host=host, correlation=note)
                q0 = min(cands, key=lambda t: t["qts"])
                types = "/".join(sorted({str(t["qtype"]) for t in cands}))
                events.append(ev(q0["qts"], "dns", "start", f"dns-q:{q0['uid']}:{q0['trans_id']}:{q0['qtype']}",
                                 f"dns.log line {q0['qline']} query {host} (type {types})", **cm))
                for t in sorted(cands, key=lambda t: t["qts"]):
                    if t is not q0 and any(o["qtype"] == t["qtype"] and o["ats"] is None and o["qts"] < t["qts"]
                                           for o in cands):
                        events.append(ev(t["qts"], "dns", "start", f"dns-q:{q0['uid']}:{q0['trans_id']}:{q0['qtype']}",
                                         f"dns.log line {t['qline']} retry of unanswered query (new trans_id "
                                         f"{t['trans_id']}, new uid); clock not restarted; Zeek rtt for this "
                                         f"transaction alone is {t['rtt']} s (finding Z2)", **cm))
                    for rr in t["retrans"]:
                        events.append(ev(rr["ts"], "dns", "start", f"dns-q:{q0['uid']}:{q0['trans_id']}:{q0['qtype']}",
                                         f"dns.log line {rr['_line']}: retransmission of the query on line "
                                         f"{t['qline']} (same uid and trans_id, no rtt/rcode); not a failed "
                                         "lookup; clock not restarted (finding Z1)", **cm))
                if all(any(o["ats"] is not None for o in v) for v in per_type.values()):
                    answered = [t for t in cands if t["ats"] is not None]
                    last = max(answered, key=lambda t: t["ats"])
                    unanswered = [t["qline"] for t in cands if t["ats"] is None]
                    # a failed lookup only when every answer that came back is an error (as in the pcap converter)
                    fail = {"failure": last["rcode"]} if all(t["rcode"] for t in answered) else {}
                    text = lookup_failed(last["rcode"], float(last["ats"] - q0["qts"]) * 1000) + ": " if fail else ""
                    events.append(ev(last["ats"], "dns", "end", f"dns-r:{last['uid']}:{last['trans_id']}:{last['qtype']}",
                                     f"{text}answer {host} ({last['how']}; last of {len(cands)} transaction(s)"
                                     + (f"; unanswered attempts: dns.log lines {unanswered}" if unanswered else "")
                                     + ")", **fail, **cm))
                used.update(id(t) for t in cands)
            last_conn_to_host[host] = syn_ts
    for t in txs:
        if id(t) in used:
            continue
        cm = dict(host=t["name"])
        eid = f"dns-q:{t['uid']}:{t['trans_id']}:{t['qtype']}"
        events.append(ev(t["qts"], "dns", "start", eid,
                         f"dns.log line {t['qline']} query {t['name']} type {t['qtype']} "
                         "(not attributable to one request)", **cm))
        if t["ats"] is not None:
            fail = {"failure": t["rcode"]} if t["rcode"] else {}
            text = lookup_failed(t["rcode"], float(t["ats"] - t["qts"]) * 1000) + ": " if t["rcode"] else ""
            events.append(ev(t["ats"], "dns", "end", eid.replace("dns-q", "dns-r"),
                             f"{text}answer {t['name']} ({t['how']})", **fail, **cm))
    meta = {"directory": label, "logs": {n: os.path.basename(p) for n, p in paths.items() if p},
            "sha256": shas, "requests": sum(len(v) for v in by_uid.values()), "dns_rows": len(logs["dns"])}
    return events, meta
