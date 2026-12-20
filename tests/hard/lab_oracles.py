"""Independent measurements of the same traffic: TShark fields, curl -w, Chrome HAR, Zeek, Suricata.

Every function returns phase durations in milliseconds (dns, tcp, tls, app, transfer; None when the
tool cannot say) plus a small `extra` dict. None of this uses nir.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

from .lab_engine import ROOT

PHASES = ("dns", "tcp", "tls", "app", "transfer")
FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "tcp.stream",
          "tcp.flags.syn", "tcp.flags.ack", "tcp.len", "dns.flags.response", "dns.qry.name", "dns.time",
          "tls.handshake.type", "tls.record.content_type", "http.request", "http.response", "http.time",
          "tcp.analysis.initial_rtt", "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
          "tcp.analysis.spurious_retransmission", "tcp.analysis.lost_segment"]
RETRANS = ("tcp.analysis.retransmission", "tcp.analysis.fast_retransmission", "tcp.analysis.spurious_retransmission")
ZEEK_ROOTFS = os.environ.get("ZEEK_ROOTFS", "/home/user/upstream/zeek-9.0.2/rootfs")


def tool_versions():
    def first(cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            return (r.stdout or r.stderr).splitlines()[0].strip()
        except (OSError, subprocess.SubprocessError, IndexError):
            return "not available"
    return {"tshark": first(["tshark", "--version"]), "tcpdump": first(["tcpdump", "--version"]),
            "curl": first(["curl", "--version"]).split(" (")[0], "suricata": first(["suricata", "--build-info"]),
            "zeek": "9.0.2 (chroot " + ZEEK_ROOTFS + ")" if os.path.isdir(ZEEK_ROOTFS) else "not available",
            "node": first(["node", "--version"]), "python": first(["python3", "--version"])}


# ---------------------------------------------------------------- TShark
def tshark_rows(pcap, keylog=None):
    cmd = ["tshark", "-n", "-2", "-r", pcap, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a", "-E", "aggregator=,"]
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    rows = []
    for line in out.splitlines():
        vals = line.split("\t") + [""] * len(FIELDS)
        rows.append(dict(zip(FIELDS, vals)))
    return rows


def _t(r):
    return float(r["frame.time_epoch"])


def _has(r, k):
    return r[k] != ""


def _is_true(r, k):
    return "1" in r[k].split(",") or "True" in r[k].split(",")


def tshark_measure(pcap, keylog=None):
    """Phase durations of the first TCP connection (and the DNS lookup before it), from raw frames."""
    rows = tshark_rows(pcap, keylog)
    out = {p: None for p in PHASES}
    extra = {"dns_time_ms": [], "initial_rtt_ms": None, "http_time_ms": None, "retransmissions": 0,
             "retransmitted_frames": [], "lost_segment_frames": [], "frames": {}}
    out["dns"] = _dns(rows, extra)
    syns = [r for r in rows if _is_true(r, "tcp.flags.syn") and not _is_true(r, "tcp.flags.ack")]
    if not syns:
        return out, extra
    syn = syns[_request_stream(rows, syns)]
    stream = [r for r in rows if r["tcp.stream"] == syn["tcp.stream"]]
    client_port = syn["tcp.srcport"]
    from_server = lambda r: r["tcp.srcport"] != client_port
    synack = next((r for r in stream if _is_true(r, "tcp.flags.syn") and _is_true(r, "tcp.flags.ack")), None)
    if synack:
        out["tcp"] = (_t(synack) - _t(syn)) * 1000
        extra["frames"]["syn"], extra["frames"]["synack"] = int(syn["frame.number"]), int(synack["frame.number"])
    rtts = [r["tcp.analysis.initial_rtt"] for r in stream if _has(r, "tcp.analysis.initial_rtt")]
    extra["initial_rtt_ms"] = float(rtts[0]) * 1000 if rtts else None
    for r in stream:
        if any(_is_true(r, k) for k in RETRANS):
            extra["retransmissions"] += 1
            extra["retransmitted_frames"].append(int(r["frame.number"]))
        if _is_true(r, "tcp.analysis.lost_segment"):
            extra["lost_segment_frames"].append(int(r["frame.number"]))
    _tls(stream, from_server, out, extra)
    _http(stream, from_server, keylog, out, extra)
    return out, extra


def _request_stream(rows, syns):
    """Index into `syns` of the connection that carries the first HTTP request (a browser may open
    spare connections); the first connection when no request is visible (HTTPS without keys)."""
    req = next((r for r in rows if _has(r, "http.request")), None)
    if req:
        for i, s in enumerate(syns):
            if s["tcp.stream"] == req["tcp.stream"]:
                return i
    return 0


def _dns(rows, extra):
    queries = [r for r in rows if _has(r, "dns.qry.name") and not _is_true(r, "dns.flags.response")]
    answers = [r for r in rows if _has(r, "dns.qry.name") and _is_true(r, "dns.flags.response")]
    extra["dns_time_ms"] = [float(r["dns.time"]) * 1000 for r in answers if _has(r, "dns.time")]
    if not queries or not answers:
        return None
    return (max(_t(a) for a in answers) - min(_t(q) for q in queries)) * 1000


def _tls(stream, from_server, out, extra):
    ch = next((r for r in stream if "1" in r["tls.handshake.type"].split(",")), None)
    sh = next((r for r in stream if "2" in r["tls.handshake.type"].split(",")), None)
    if not ch or not sh:
        return
    after = [r for r in stream if int(r["frame.number"]) > int(sh["frame.number"])]
    client_fin = next((r for r in after if not from_server(r) and r["tcp.len"] not in ("", "0")), None)
    if client_fin:
        out["tls"] = (_t(client_fin) - _t(ch)) * 1000
        extra["frames"]["client_hello"], extra["frames"]["tls_done"] = int(ch["frame.number"]), int(client_fin["frame.number"])


def _http(stream, from_server, keylog, out, extra):
    tls = any(_has(r, "tls.handshake.type") for r in stream)
    if tls and not keylog:
        return  # nothing but encrypted records: TShark cannot name the request either
    req = next((r for r in stream if _has(r, "http.request")), None)
    if not req:
        return
    n_req = int(req["frame.number"])
    def is_data(r):
        if not from_server(r) or int(r["frame.number"]) <= n_req or r["tcp.len"] in ("", "0"):
            return False
        return "23" in r["tls.record.content_type"].split(",") if tls else True
    first = next((r for r in stream if is_data(r)), None)
    resp = next((r for r in stream if _has(r, "http.response") and int(r["frame.number"]) > n_req), None)
    if first:
        out["app"] = (_t(first) - _t(req)) * 1000
        extra["frames"]["request"], extra["frames"]["first_byte"] = n_req, int(first["frame.number"])
    if resp and _has(resp, "http.time"):
        extra["http_time_ms"] = float(resp["http.time"]) * 1000
        if first:
            out["transfer"] = extra["http_time_ms"] - out["app"]
            extra["frames"]["response_done"] = int(resp["frame.number"])


# ---------------------------------------------------------------- curl
def curl_measure(w_json):
    """Phases from curl's -w '%{json}' document (seconds -> ms)."""
    d = w_json if isinstance(w_json, dict) else json.loads(w_json)
    ms = lambda k: d[k] * 1000
    tls = ms("time_appconnect") - ms("time_connect") if d["time_appconnect"] > 0 else None
    out = {"dns": ms("time_namelookup"), "tcp": ms("time_connect") - ms("time_namelookup"), "tls": tls,
           "app": ms("time_starttransfer") - ms("time_pretransfer"), "transfer": ms("time_total") - ms("time_starttransfer")}
    return out, {"http_code": d.get("http_code"), "num_connects": d.get("num_connects"), "total_ms": ms("time_total")}


# ---------------------------------------------------------------- HAR
def har_measure(har_path, url_part):
    """Phases of the first HAR entry whose URL contains url_part. HAR `connect` includes `ssl`."""
    har = json.load(open(har_path))
    entries = [e for e in har["log"]["entries"] if url_part in e["request"]["url"]]
    if not entries:
        return {p: None for p in PHASES}, {"entries": 0}
    t = entries[0]["timings"]
    https = entries[0]["request"]["url"].startswith("https:")
    val = lambda k: t[k] if t.get(k, -1) is not None and t.get(k, -1) >= 0 else None
    ssl, connect = (val("ssl") if https else None), val("connect")  # Playwright reports a bogus ssl value for http URLs
    tcp = None if connect is None else connect - (ssl or 0)
    out = {"dns": val("dns"), "tcp": tcp, "tls": ssl, "app": val("wait"), "transfer": val("receive")}
    return out, {"entries": len(entries), "raw_timings": t}


# ---------------------------------------------------------------- Zeek
def zeek_run(pcap, outdir):
    """Run Zeek over the pcap; return (summary dict, None) or (None, reason) when it cannot run."""
    if not os.path.isdir(ZEEK_ROOTFS):
        return None, f"Zeek rootfs not found at {ZEEK_ROOTFS}"
    r = subprocess.run(["sh", os.path.join(ROOT, "lab", "run_zeek.sh"), pcap, outdir, ZEEK_ROOTFS],
                       capture_output=True, text=True, timeout=180, env=dict(os.environ, ZEEK_JSON="1"))
    if r.returncode:
        return None, f"zeek failed: {r.stderr.strip()[-300:]}"
    return zeek_summary(outdir), None


def _jsonl(path):
    if not os.path.exists(path):
        return []
    return [json.loads(l) for l in open(path) if l.startswith("{")]


def zeek_summary(d):
    conns = _jsonl(os.path.join(d, "conn.log"))
    dns = _jsonl(os.path.join(d, "dns.log"))
    tcp = [c for c in conns if c.get("proto") == "tcp"]
    return {"dns_rtt_ms": [round(x["rtt"] * 1000, 3) for x in dns if "rtt" in x],
            "tcp_history": [c["history"] for c in tcp],
            "tcp_retransmit_letters": sum(c["history"].count("t") + c["history"].count("T") for c in tcp),
            "syn_repeats": sum(max(0, c["history"].count("S") - 1) for c in tcp),
            "missed_bytes": sum(c.get("missed_bytes", 0) for c in tcp),
            "tcp_duration_ms": [round(c.get("duration", 0) * 1000, 3) for c in tcp]}


# ---------------------------------------------------------------- Suricata
def suricata_run(pcap, outdir):
    """Run Suricata offline; return ({retransmission_events, stream_anomalies, ...}, None) or (None, reason)."""
    if not shutil.which("suricata"):
        return None, "suricata not installed"
    os.makedirs(outdir, exist_ok=True)
    conf = os.path.join(outdir, "suricata.yaml")
    text = open("/etc/suricata/suricata.yaml").read()
    text = re.sub(r"#\s*stream: no", "stream: yes", text, count=1)  # log TCP stream anomalies (retransmissions)
    open(conf, "w").write(text)
    r = subprocess.run(["suricata", "-c", conf, "-r", pcap, "-l", outdir, "-k", "none", "-S", "/dev/null"],
                       capture_output=True, text=True, timeout=180)
    if r.returncode:
        return None, f"suricata failed: {r.stderr.strip()[-300:]}"
    events = _jsonl(os.path.join(outdir, "eve.json"))
    anomalies = [e["anomaly"].get("event", "") for e in events if e.get("event_type") == "anomaly"]
    return {"stream_anomalies": sorted(set(anomalies)), "retransmission_events": sum("retransmission" in a for a in anomalies),
            "anomaly_count": len(anomalies), "reassembly_gap": _stat(events, "reassembly_gap")}, None


def _stat(events, key):
    stats = [e for e in events if e.get("event_type") == "stats"]
    return stats[-1]["stats"]["tcp"].get(key) if stats else None
