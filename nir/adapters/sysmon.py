"""Convert Sysmon network events (Event ID 3 and Event ID 22) into schema-v1 events.

Sysmon (Microsoft Sysinternals) is a host sensor. It writes one record per event, with no
durations and no request identifiers:

  Event 3   "Network connection detected": process, protocol, source and destination address
            and port, DestinationHostname. Sysmon logs established connections only; refused,
            reset or blocked attempts are not logged (Microsoft Q&A 753777). So the record is
            taken as the TCP *end* edge (connection up). There is no SYN time, so the TCP
            phase stays **unknown**; nir never estimates it. Inbound connections
            (Initiated=false) and UDP are counted but not converted: they have no client
            connect phase.
  Event 22  "DNS query" (DNSEvent): QueryName, QueryStatus, QueryResults, process. It carries
            the result, so it describes a finished lookup; it is taken as the DNS *end* edge.
            The query start is not logged, so the DNS phase stays **unknown**. A non-zero
            QueryStatus (e.g. 9003 = name does not exist) is shown in `detail`.

Microsoft does not document the exact moment that UtcTime marks for either event. nir uses
UtcTime (the event's own time field) and puts the time the record was written (System
TimeCreated) in `detail`. A UtcTime more than 5 s before TimeCreated is flagged: for
short-lived processes Sysmon has been seen to write a wrong UtcTime in Event 22 (Microsoft
Q&A 265713). These edges have not yet been checked against a packet capture of the same
connections; treat them as host-side markers, not wire timings.

Joins (all inferred, and marked in `correlation`):
  * each outbound TCP Event 3 is its own request, named sysmon:<computer>#<EventRecordID>;
    conn_id is computer + 5-tuple.
  * an Event 22 is joined to the first Event 3 of the SAME process (ProcessGuid) at or after
    the lookup whose DestinationHostname equals QueryName, or whose DestinationIp is one of
    the QueryResults, and that is the most recent unused lookup of that name by that process.
    Anything else is kept unjoined (host only).

Inputs, all read without new dependencies:
  * XML: `wevtutil qe ... /f:xml` (concatenated <Event> elements), Event Viewer "Save As XML"
    (<Events> wrapper), Splunk XmlWinEventLog (one <Event> per line). UTF-8 or UTF-16.
  * JSON / JSON lines / JSON array: evtx_dump style {"Event": {"System", "EventData"}},
    Winlogbeat / Elastic {"winlog": {...}}, flat {"EventID"/"EventCode": 3, "UtcTime": ...},
    and PowerShell `Get-WinEvent | ConvertTo-Json` (fields read from the Message text).
  * EVTX: on Windows, converted with the built-in `wevtutil qe FILE /lf:true /f:xml`. Elsewhere
    nir asks for an XML export instead (no EVTX parser is bundled).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from . import pcap_programs

SYSMON_PROVIDER = "Microsoft-Windows-Sysmon"
EVTX_MAGIC = b"ElfFile\x00"
WANTED = (3, 22)
SKEW_FLAG_S = 5.0

# Win32 DNS status codes seen in Event 22 QueryStatus (winerror.h).
DNS_STATUS = {
    0: "success",
    87: "invalid parameter",
    123: "invalid name syntax",
    1460: "timeout",
    9002: "server failure (SERVFAIL)",
    9003: "name does not exist (NXDOMAIN)",
    9501: "no records found for the query",
    9701: "no records of the requested type",
    9560: "invalid DNS name",
}

EVENT_RE = re.compile(r"<Event[\s>].*?</Event>", re.S)
DOCTYPE_RE = re.compile(r"<!DOCTYPE|<!ENTITY", re.I)


class SysmonError(ValueError):
    pass


# ---------------------------------------------------------------------------------- reading

def read_text(path: str) -> str:
    with open(path, "rb") as fh:
        raw = fh.read()
    return decode(raw)


def decode(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16")
    if len(raw) > 3 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":  # UTF-16LE without BOM
        return raw.decode("utf-16-le")
    return raw.decode("utf-8-sig", errors="replace")


def sniff(head: bytes) -> str | None:
    """'evtx', 'xml' or 'json' when `head` looks like a Sysmon export, else None."""
    if head.startswith(EVTX_MAGIC):
        return "evtx"
    text = decode(head)
    if "Sysmon" not in text:
        return None
    s = text.lstrip()
    if s.startswith("<"):
        return "xml" if "<Event" in s else None
    if s.startswith(("{", "[")):
        return "json"
    return None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_xml_event(chunk: str) -> dict:
    root = ET.fromstring(chunk)
    rec = {"provider": None, "eid": None, "record_id": None, "computer": None,
           "time_created": None, "data": {}}
    for el in root.iter():
        t = _local(el.tag)
        if t == "Provider":
            rec["provider"] = el.get("Name")
        elif t == "EventID":
            rec["eid"] = (el.text or "").strip()
        elif t == "EventRecordID":
            rec["record_id"] = (el.text or "").strip()
        elif t == "Computer":
            rec["computer"] = (el.text or "").strip()
        elif t == "TimeCreated":
            rec["time_created"] = el.get("SystemTime")
        elif t == "Data" and el.get("Name"):
            rec["data"][el.get("Name")] = el.text if el.text is not None else ""
    return rec


def records_from_xml(text: str) -> list[dict]:
    if DOCTYPE_RE.search(text[:4096]):
        raise SysmonError("XML with a DOCTYPE/ENTITY declaration is not accepted")
    out = []
    for m in EVENT_RE.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        try:
            rec = _parse_xml_event(m.group(0))
        except ET.ParseError as exc:
            rec = {"error": f"XML parse error: {exc}"}
        rec["where"] = f"line {line}"
        out.append(rec)
    return out


def _first(d: dict, *keys):
    for k in keys:
        if isinstance(d, dict) and d.get(k) not in (None, ""):
            return d[k]
    return None


def _text(v):
    if isinstance(v, dict):
        return _first(v, "#text", "Value", "value")
    return v


MSG_LINE = re.compile(r"^\s*([A-Za-z][A-Za-z0-9]*):\s?(.*?)\s*$")
PS_DATE = re.compile(r"/Date\((-?\d+)\)/")


def _record_from_json(obj: dict) -> dict | None:
    """Return a normalised record, or None when the object is not a Windows event."""
    if not isinstance(obj, dict):
        return None
    if isinstance(obj.get("Event"), dict):  # evtx_dump / python-evtx / xmltodict style
        ev = obj["Event"]
        sysd = ev.get("System") or {}
        prov = sysd.get("Provider") or {}
        if isinstance(prov, dict):
            prov = _first(prov.get("#attributes") or {}, "Name") or _first(prov, "@Name", "Name")
        tc = sysd.get("TimeCreated") or {}
        if isinstance(tc, dict):
            tc = _first(tc.get("#attributes") or {}, "SystemTime") or _first(tc, "@SystemTime", "SystemTime")
        data = ev.get("EventData") or {}
        if isinstance(data, dict) and isinstance(data.get("Data"), list):  # xmltodict list form
            data = {d.get("@Name") or d.get("Name"): _text(d) for d in data["Data"] if isinstance(d, dict)}
        return {"provider": prov, "eid": _text(sysd.get("EventID")), "record_id": _text(sysd.get("EventRecordID")),
                "computer": _text(sysd.get("Computer")), "time_created": tc,
                "data": {k: v for k, v in data.items() if not str(k).startswith("#")}}
    if isinstance(obj.get("winlog"), dict):  # Winlogbeat / Elastic Agent
        w = obj["winlog"]
        return {"provider": w.get("provider_name"), "eid": w.get("event_id"), "record_id": w.get("record_id"),
                "computer": w.get("computer_name"),
                "time_created": _first(obj, "@timestamp") or _first(obj.get("event") or {}, "created"),
                "data": dict(w.get("event_data") or {})}
    if "Properties" in obj and "Id" in obj and isinstance(obj.get("Message"), str):  # PowerShell
        data = {}
        for line in obj["Message"].splitlines():
            m = MSG_LINE.match(line)
            if m:
                data.setdefault(m.group(1), m.group(2))
        tc = obj.get("TimeCreated")
        if isinstance(tc, str) and PS_DATE.search(tc):
            ms = int(PS_DATE.search(tc).group(1))
            tc = datetime.fromtimestamp(ms / 1000, tz=timezone.utc).isoformat()
        return {"provider": obj.get("ProviderName"), "eid": obj.get("Id"), "record_id": obj.get("RecordId"),
                "computer": obj.get("MachineName"), "time_created": tc if isinstance(tc, str) else None,
                "data": data}
    eid = _first(obj, "EventID", "EventCode", "event_id")
    if eid is not None and ("UtcTime" in obj or "QueryName" in obj or "DestinationIp" in obj):  # flat
        prov = _first(obj, "SourceName", "ProviderName", "Provider", "source") or SYSMON_PROVIDER
        return {"provider": prov, "eid": _text(eid), "record_id": _first(obj, "RecordNumber", "EventRecordID", "RecordId"),
                "computer": _first(obj, "Computer", "Hostname", "ComputerName"),
                "time_created": _first(obj, "TimeCreated", "EventTime"),
                "data": {k: v for k, v in obj.items() if isinstance(v, (str, int, float, bool))}}
    return None


def records_from_json(text: str) -> list[dict]:
    s = text.strip()
    docs: list[tuple[str, object]] = []
    try:
        whole = json.loads(s)
        items = whole if isinstance(whole, list) else [whole]
        docs = [(f"item {i + 1}" if isinstance(whole, list) else "document", o) for i, o in enumerate(items)]
    except ValueError:
        for n, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                docs.append((f"line {n}", json.loads(line)))
            except ValueError as exc:
                docs.append((f"line {n}", {"__error__": f"JSON parse error: {exc}"}))
    out = []
    for where, o in docs:
        if isinstance(o, dict) and "__error__" in o:
            out.append({"error": o["__error__"], "where": where})
            continue
        rec = _record_from_json(o)
        if rec is None:
            rec = {"error": "not a Windows event record", "where": where}
        rec["where"] = where
        out.append(rec)
    return out


def evtx_to_xml(path: str) -> str:
    """EVTX -> XML text with Windows' own wevtutil (no extra software)."""
    exe = shutil.which("wevtutil")
    if os.name != "nt" or not exe:
        raise SysmonError("EVTX files are read with Windows' built-in wevtutil, which is not available here. "
                          "On Windows run: wevtutil qe FILE.evtx /lf:true /f:xml > sysmon.xml and add sysmon.xml")
    q = "*[System[(EventID=3 or EventID=22)]]"
    res = subprocess.run([exe, "qe", os.path.abspath(path), "/lf:true", "/f:xml", f"/q:{q}"],
                         capture_output=True, timeout=600)
    if res.returncode != 0:
        raise SysmonError(f"wevtutil failed ({res.returncode}): {decode(res.stderr).strip()[:300]}")
    return decode(res.stdout)


def read_records(path: str) -> tuple[list[dict], str]:
    with open(path, "rb") as fh:
        head = fh.read(65536)
    kind = sniff(head) or ("xml" if decode(head).lstrip().startswith("<") else "json")
    if kind == "evtx":
        return records_from_xml(evtx_to_xml(path)), "evtx (via wevtutil)"
    text = read_text(path)
    if kind == "xml":
        return records_from_xml(text), "xml"
    return records_from_json(text), "json"


# ------------------------------------------------------------------------------- converting

def _utc_iso(s) -> str | None:
    """Sysmon UtcTime 'YYYY-MM-DD HH:MM:SS.fff' (UTC) or an ISO time -> ISO-8601 UTC string."""
    if s is None:
        return None
    s = str(s).strip()
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})[ T](\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:?\d{2})?", s)
    if not m:
        return None
    frac = (m.group(3) or "")[:6].ljust(6, "0")
    tz = m.group(4)
    base = f"{m.group(1)}T{m.group(2)}.{frac}"
    if tz in (None, "Z", "+00:00", "+0000", "-00:00"):
        return base + "Z"
    dt = datetime.fromisoformat(base + (tz if ":" in tz else tz[:3] + ":" + tz[3:]))
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _epoch(iso: str | None) -> float | None:
    if not iso:
        return None
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()


def _blank(v) -> str | None:
    v = None if v is None else str(v).strip()
    return None if v in (None, "", "-") else v


def _results_ips(results: str | None) -> set[str]:
    out = set()
    for part in (results or "").split(";"):
        p = part.strip()
        if p.startswith("::ffff:"):
            p = p[7:]
        if p and not p.startswith("type:"):
            out.add(p)
    return out


def convert(path: str, branch: str, service: str) -> tuple[list, dict]:
    with open(path, "rb") as fh:
        sha = hashlib.sha256(fh.read()).hexdigest()
    records, fmt = read_records(path)
    label = os.path.basename(path)
    counts = {"records": len(records), "event3": 0, "event22": 0, "inbound": 0, "udp": 0,
              "other": 0, "unreadable": 0, "no_time": 0, "joined_dns": 0}
    notes: list[str] = []
    conns, lookups = [], []
    for r in records:
        if "error" in r:
            counts["unreadable"] += 1
            notes.append(f"{label} {r['where']}: {r['error']}")
            continue
        prov = str(r.get("provider") or "")
        try:
            eid = int(str(r.get("eid")).strip())
        except (TypeError, ValueError):
            eid = None
        if (prov and "sysmon" not in prov.lower()) or eid not in WANTED:
            counts["other"] += 1
            continue
        d = {k: (None if v is None else str(v)) for k, v in r["data"].items()}
        ts = _utc_iso(d.get("UtcTime"))
        if ts is None:
            counts["no_time"] += 1
            notes.append(f"{label} {r['where']}: Event {eid} without a readable UtcTime ({d.get('UtcTime')!r}); skipped")
            continue
        computer = _blank(r.get("computer")) or "unknown-computer"
        rid = _blank(r.get("record_id"))
        if rid is None:
            rid = "h" + hashlib.sha256(json.dumps([eid, computer, sorted(d.items())]).encode()).hexdigest()[:16]
        tc = _utc_iso(r.get("time_created")) if r.get("time_created") else None
        item = {"eid": eid, "ts": ts, "computer": computer, "rid": rid, "tc": tc, "d": d, "where": r["where"]}
        if eid == 3:
            counts["event3"] += 1
            if str(d.get("Initiated", "true")).lower() != "true":
                counts["inbound"] += 1
                continue
            if str(d.get("Protocol", "tcp")).lower() != "tcp":
                counts["udp"] += 1
                continue
            conns.append(item)
        else:
            counts["event22"] += 1
            lookups.append(item)

    base = {"branch": branch, "service": service}
    events: list[dict] = []

    def when(it) -> str:
        s = f"{label} {it['where']}, EventRecordID {it['rid']} on {it['computer']}"
        if it["tc"]:
            gap = _epoch(it["tc"]) - _epoch(it["ts"])
            s += f"; written at {it['tc']} ({gap:+.3f} s after UtcTime)"
            if gap > SKEW_FLAG_S:
                s += ("; UtcTime is more than 5 s before the record was written: for short-lived processes "
                      "Sysmon has been seen to log a wrong UtcTime, so check this time")
        return s

    def program(d) -> dict:
        img = (_blank(d.get("Image")) or "").replace(chr(92), "/").rsplit("/", 1)[-1]   # never the path: it can hold a user name
        return {"program": pcap_programs.label((d.get("ProcessId") or "?", img))} if img and not img.startswith("<") else {}

    def proc(d) -> str:
        img = d.get("Image") or "?"
        return f"{img.replace(chr(92), '/').rsplit('/', 1)[-1]} (pid {d.get('ProcessId') or '?'})"

    conns.sort(key=lambda c: (c["ts"], c["rid"]))
    lookups.sort(key=lambda q: (q["ts"], q["rid"]))
    used: set[int] = set()
    last_conn: dict[tuple, str] = {}
    for c in conns:
        d = c["d"]
        dst_name = _blank(d.get("DestinationHostname"))
        dst_ip = _blank(d.get("DestinationIp")) or "?"
        host = dst_name or dst_ip
        req = f"sysmon:{c['computer']}#{c['rid']}"
        conn_id = (f"sysmon:{c['computer']}:{d.get('SourceIp')}:{d.get('SourcePort')}-"
                   f"{dst_ip}:{d.get('DestinationPort')}")
        corr = (f"request named by Sysmon Event 3 record {c['rid']} on {c['computer']} (one request per "
                "connection; Sysmon has no request id)")
        obs = f"sysmon:{c['computer']}"
        events.append(dict(base, ts=c["ts"], phase="tcp", edge="end", event_id=f"sysmon:{c['computer']}:{c['rid']}",
                           request_id=req, conn_id=conn_id, host=host, observer=obs, correlation=corr,
                           detail=(f"Sysmon Event 3 connection: {proc(d)} tcp {d.get('SourceIp')}:{d.get('SourcePort')} -> "
                                   f"{dst_ip}:{d.get('DestinationPort')}" + (f" ({dst_name})" if dst_name else "")
                                   + "; Sysmon logs established connections only and has no SYN time, so the "
                                   "TCP connect time is unknown; " + when(c)), **program(d)))
        # DNS: same process, same name (or an answer IP), latest unused lookup at or before the connect.
        pg = d.get("ProcessGuid")
        best = None
        key = (c["computer"], pg, host.lower())
        after = last_conn.get(key, "")
        last_conn[key] = c["ts"]
        for i, q in enumerate(lookups):
            if i in used or q["computer"] != c["computer"] or q["ts"] > c["ts"] or q["ts"] <= after:
                continue
            qd = q["d"]
            if not pg or qd.get("ProcessGuid") != pg or pg.strip("{}0-") == "":
                continue
            name = (_blank(qd.get("QueryName")) or "").lower().rstrip(".")
            by_name = dst_name and name == dst_name.lower().rstrip(".")
            by_ip = dst_ip in _results_ips(qd.get("QueryResults"))
            if by_name or by_ip:
                best = (i, "name" if by_name else "answer IP")
        if best is not None:
            i, how = best
            used.add(i)
            counts["joined_dns"] += 1
            q = lookups[i]
            events.append(_dns_event(base, q, label, when, proc,
                                     request_id=req,
                                     correlation=(corr + f"; DNS {q['d'].get('QueryName')} joined by {how}: same process "
                                                  f"(ProcessGuid {pg}), the latest such lookup before this connection "
                                                  "and after any earlier connection of this process to this host")))
    for i, q in enumerate(lookups):
        if i not in used:
            events.append(_dns_event(base, q, label, when, proc))
    meta = {"sysmon": label, "sha256": sha, "format": fmt, **counts, "notes": notes}
    return events, meta


def _dns_event(base, q, label, when, proc, request_id=None, correlation=None) -> dict:
    d = q["d"]
    try:
        status = int(str(d.get("QueryStatus") or "0").strip())
    except ValueError:
        status = None
    meaning = DNS_STATUS.get(status, "see Windows DNS error codes") if status is not None else "unreadable"
    results = (_blank(d.get("QueryResults")) or "").rstrip(";").strip() or "(none)"
    return dict(base, ts=q["ts"], phase="dns", edge="end", event_id=f"sysmon:{q['computer']}:{q['rid']}",
                request_id=request_id, host=_blank(d.get("QueryName")), observer=f"sysmon:{q['computer']}",
                correlation=correlation,
                detail=(f"Sysmon Event 22 lookup by {proc(d)}: {d.get('QueryName')} status {d.get('QueryStatus')} "
                        f"({meaning}), results {results}; the query start is not logged, so the DNS time is unknown; "
                        + when(q)))
