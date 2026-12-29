"""Public real captures: conversion, frame references, numbers equal TShark's own fields,
QUIC, IPv6, out-of-order, truncated. Oracle = TShark fields read independently of NIR."""
from __future__ import annotations

import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import types

from . import data_captures
from .data_common import (BRANCH, ROOT, SERVICE, analyse_lines, case, have_pcap_tools, run, tool, tshark_fields)
from .data_fuzz import traceback_site
from nir.schema import PHASES, parse_ts

G = "public"
FRAME = re.compile(r"\bframe (\d+)")


def convert_cli(pcap, workdir, keylog=None, name="o"):
    out = os.path.join(workdir, name + ".jsonl")
    cmd = [sys.executable, "-m", "nir", "convert", "pcap", pcap, "--branch", BRANCH, "--service", SERVICE, "--out", out]
    if keylog:
        cmd += ["--tls-keylog", keylog]
    p = subprocess.run(cmd, capture_output=True, cwd=workdir, timeout=900,
                       env={**os.environ, "PYTHONPATH": ROOT, "PYTHONDONTWRITEBYTECODE": "1"})
    err = p.stderr.decode("utf-8", "replace")
    lines = []
    if p.returncode == 0 and os.path.exists(out):
        with open(out, encoding="utf-8") as fh:
            # events only: the `network` record (schema 1.5) has no phases to check
            lines = [l.rstrip("\n") for l in fh if l.strip() and not l.startswith("#") and '"kind": "network"' not in l]
    return p.returncode, err, lines, p.stdout.decode("utf-8", "replace")


def frame_table(pcap, keylog=None):
    """frame -> dict of independent tshark fields."""
    fields = ["frame.number", "frame.time_epoch", "tcp.flags.syn", "tcp.flags.ack", "tcp.stream", "ip.src", "ipv6.src",
              "http3.headers.method", "http3.headers.status", "quic.stream.stream_id",
              "dns.flags.response", "dns.response_to", "dns.time", "dns.qry.type", "http.time", "quic.header_form",
              "quic.long.packet_type", "dns.id", "http.request", "tls.handshake.type"]
    t = {}
    for r in tshark_fields(pcap, fields, keylog=keylog, extra=["-2"]):
        r += [""] * (len(fields) - len(r))
        d = dict(zip(fields, r))
        try:
            t[int(d["frame.number"])] = d
        except ValueError:
            continue
    return t


def _us(frame_row):
    return round(float(frame_row["frame.time_epoch"]) * 1_000_000)


def check_conversion(name, pcap, keylog, workdir):
    rc, err, lines, _ = convert_cli(pcap, workdir, keylog, "conv-" + name)
    if "Traceback (most recent call last)" in err:
        return None, case(G, f"{name}: converts without crash", "FAIL", "traceback in CLI: " + (err.strip().splitlines() or [''])[-1][:200],
                          site=traceback_site(err))
    if rc != 0:
        return None, case(G, f"{name}: converts without crash", "FAIL", f"exit {rc}: {(err.strip() or '(no message)')[:200]}")
    return lines, case(G, f"{name}: converts without crash", "PASS", f"{len(lines)} events" + (f"; stderr: {err.strip()[:100]}" if err.strip() else ""))


def check_frame_refs(name, lines, table):
    bad, n = [], 0
    for ln in lines:
        e = json.loads(ln)
        if e["edge"] not in ("start", "end"):
            continue
        n += 1
        m = FRAME.search(e.get("detail", ""))
        if not m:
            bad.append(f"{e['event_id']}: no frame reference in detail {e.get('detail')!r}")
            continue
        f = int(m.group(1))
        row = table.get(f)
        if row is None:
            bad.append(f"{e['event_id']}: cites frame {f} which tshark does not show")
            continue
        d = abs(parse_ts(e["ts"]) - _us(row))
        if d > 2:
            bad.append(f"{e['event_id']}: ts differs from frame {f} by {d} us")
    if n == 0:
        return case(G, f"{name}: every number has a frame reference", "NOT RUN", "NIR emitted no start/end event for this capture (nothing to reference)")
    return case(G, f"{name}: every number has a frame reference", "FAIL" if bad else "PASS",
                f"{n} start/end events checked" + ("; " + "; ".join(bad[:3]) if bad else ""))


def _frames(ev):
    m = FRAME.search(ev.detail or "") if ev else None
    return int(m.group(1)) if m else None


def checks_numbers(name, lines, table, workdir):
    """tcp / dns / http numbers against TShark fields. Returns list of cases."""
    out = []
    an = analyse_lines(lines, workdir, name=f"an-{name}.jsonl")
    # ---- tcp: SYN -> SYN-ACK
    bad, n = [], 0
    for t in an.requests:
        ph = t.phases["tcp"]
        if ph.status != "observed" or not (ph.observer or "").startswith("pcap"):
            continue
        n += 1
        a, b = table.get(_frames(ph.start)), table.get(_frames(ph.end))
        if not a or not b:
            bad.append(f"{t.request_id}: missing frame row")
            continue
        if not (a["tcp.flags.syn"] == "1" and a["tcp.flags.ack"] == "0" and b["tcp.flags.syn"] == "1" and b["tcp.flags.ack"] == "1"
                and a["tcp.stream"] == b["tcp.stream"]):
            bad.append(f"{t.request_id}: edges are not SYN/SYN-ACK of one stream (frames {_frames(ph.start)}/{_frames(ph.end)})")
            continue
        want = (float(b["frame.time_epoch"]) - float(a["frame.time_epoch"])) * 1000
        if abs(ph.duration_ms - want) > 0.003:
            bad.append(f"{t.request_id}: tcp {ph.duration_ms:.3f} ms vs tshark {want:.3f} ms")
    out.append(case(G, f"{name}: tcp = SYN to SYN-ACK frames", "NOT RUN", "no observed tcp phase in this capture") if n == 0 else
                case(G, f"{name}: tcp = SYN to SYN-ACK frames", "FAIL" if bad else "PASS", f"{n} phases; " + "; ".join(bad[:3])))
    # ---- http: app + transfer = http.time
    bad, n, skipped = [], 0, 0
    for t in an.requests:
        a, x = t.phases["app"], t.phases["transfer"]
        if a.status != "observed" or x.status != "observed" or not (a.observer or "").startswith("pcap"):
            continue
        end = table.get(_frames(x.end))
        ht = end and end.get("http.time")
        if not ht:
            skipped += 1
            continue
        n += 1
        want = float(ht) * 1000
        got = a.duration_ms + x.duration_ms
        if abs(got - want) > 1.0:
            bad.append(f"{t.request_id}: app+transfer {got:.3f} ms vs http.time {want:.3f} ms (frames {_frames(a.start)}..{_frames(x.end)})")
    if n == 0:
        out.append(case(G, f"{name}: app + transfer = http.time", "NOT RUN",
                        f"no request with both app and transfer observed and an http.time on its last frame ({skipped} without http.time)"))
    else:
        out.append(case(G, f"{name}: app + transfer = http.time", "FAIL" if bad else "PASS", f"{n} requests ({skipped} without http.time); " + "; ".join(bad[:3])))
    # ---- dns: from events (works for unjoined lookups too)
    starts, ends = {}, []
    for ln in lines:
        e = json.loads(ln)
        if e["phase"] != "dns":
            continue
        m = re.search(r"dns-q:(\d+)$", e["event_id"])
        if e["edge"] == "start" and m:
            q = int(m.group(1))
            starts[q] = min(starts.get(q, 1 << 62), parse_ts(e["ts"]))
        elif e["edge"] == "end":
            ends.append(e)
    bad, n, nc = [], 0, 0
    for e in ends:
        f = _frames(type("X", (), {"detail": e["detail"]}))
        row = table.get(f)
        if not row or not row.get("dns.time") or not row.get("dns.response_to"):
            continue
        q = int(row["dns.response_to"])
        n += 1
        if q not in starts:
            nc += 1   # NIR started the clock from an earlier (retransmitted) query
            continue
        got = (parse_ts(e["ts"]) - starts[q]) / 1000
        want = float(row["dns.time"]) * 1000
        if abs(got - want) > 1.0:
            bad.append(f"answer frame {f}: NIR {got:.3f} ms vs dns.time {want:.3f} ms")
    if n == 0:
        out.append(case(G, f"{name}: dns = dns.time", "NOT RUN", "no DNS answer with dns.time in NIR's output for this capture"))
    else:
        out.append(case(G, f"{name}: dns = dns.time", "FAIL" if bad else "PASS",
                        f"{n} answers, {nc} started from a retransmitted query (compared separately in retransmission tests); " + "; ".join(bad[:3])))
    return out, an


def check_quic(name, lines, table, an):
    # independent view: client = sender of the first Initial
    client, has_server, has_client_short = None, False, False
    for f in sorted(table):
        r = table[f]
        src = r["ip.src"] or r["ipv6.src"]
        if r["quic.long.packet_type"] == "0" and client is None:
            client = src
    for f in sorted(table):
        r = table[f]
        src = r["ip.src"] or r["ipv6.src"]
        if client and src != client and r["quic.header_form"] == "1":
            has_server = True
        if client and src == client and r["quic.header_form"] == "0":
            has_client_short = True
    out, bad = [], []

    def is_quic(t):
        for ev in t.events:
            r = table.get(_frames(ev))
            if r and r["quic.header_form"] != "":
                return True
        return False
    qreqs = [t for t in an.requests if is_quic(t)]
    for t in qreqs:
        for p in ("app", "transfer"):
            ph = t.phases[p]
            if ph.status != "observed":
                continue
            # Allowed only when the capture has its keys: TShark itself must show the decrypted request
            # and the final response headers in the cited frames, and its frame times must give the number.
            a, b = table.get(_frames(ph.start)), table.get(_frames(ph.end))
            shown = a and b and (a["http3.headers.method"] and b["http3.headers.status"] if p == "app"
                                 else a["http3.headers.status"] and b["quic.stream.stream_id"])
            if not shown:
                bad.append(f"{t.request_id}: {p} is a number ({ph.duration_ms:.1f} ms) on QUIC where nothing on the wire separates a response byte")
            elif abs(ph.duration_ms - (_us(b) - _us(a)) / 1000) > 0.01:
                bad.append(f"{t.request_id}: {p} {ph.duration_ms:.3f} ms differs from TShark's frame times")
        if t.phases["tcp"].status == "observed":
            bad.append(f"{t.request_id}: tcp is a number on QUIC")
    out.append(case(G, f"{name}: QUIC tcp never a number, app/transfer only from decrypted frames", "FAIL" if bad else "PASS", f"{len(qreqs)} QUIC requests (of {len(an.requests)} in the capture); " + "; ".join(bad[:3])))
    if client and has_server and has_client_short:
        st = [t.phases["tls"].status for t in qreqs]
        ok = bool(st) and "observed" in st
        det = f"capture has client Initial, server long-header packets and client 1-RTT packets; tls statuses {st}"
        if ok:
            t = next(t for t in qreqs if t.phases["tls"].status == "observed")
            f0 = table.get(_frames(t.phases["tls"].start))
            if not f0 or f0["quic.long.packet_type"] != "0":
                ok, det = False, det + "; tls start frame is not a QUIC Initial"
        out.append(case(G, f"{name}: QUIC tls = handshake", "PASS" if ok else "FAIL", det))
    else:
        out.append(case(G, f"{name}: QUIC tls = handshake", "NOT RUN", "capture does not contain a complete handshake seen from both sides plus 1-RTT data; nothing to hold NIR to"))
    return out


def check_ipv6(name, lines, table, an):
    out = []
    v6_pairs = 0
    syn = {}
    req_streams = {r["tcp.stream"] for r in table.values() if r["tcp.stream"] and (r["http.request"] == "1" or r["tls.handshake.type"])}
    for f in sorted(table):
        r = table[f]
        if r["ipv6.src"] and r["tcp.flags.syn"] == "1" and r["tcp.stream"] in req_streams:
            if r["tcp.flags.ack"] == "0":
                syn[r["tcp.stream"]] = f
            elif r["tcp.stream"] in syn:
                v6_pairs += 1
    measured = 0
    for t in an.requests:
        ph = t.phases["tcp"]
        if ph.status == "observed":
            a = table.get(_frames(ph.start))
            if a and a["ipv6.src"]:
                measured += 1
    if v6_pairs == 0:
        out.append(case(G, f"{name}: TCP over IPv6 measured", "NOT RUN", "capture has no IPv6 TCP handshake on a stream with an HTTP request or TLS handshake that TShark can dissect (NIR reports TCP per request, not per bare connection)"))
    else:
        out.append(case(G, f"{name}: TCP over IPv6 measured", "PASS" if measured else "FAIL",
                        f"{v6_pairs} IPv6 handshakes in the capture, {measured} measured as tcp phases"
                        + ("" if measured else "; NIR produced no tcp phase for any of them")))
    # DNS answers over IPv6 / AAAA
    want = [f for f, r in table.items() if r["dns.flags.response"] == "1" and r["dns.qry.type"] and "28" in r["dns.qry.type"].split(",")]
    v6dns = [f for f, r in table.items() if r["dns.flags.response"] == "1" and r["ipv6.src"]]
    have = set()
    for ln in lines:
        e = json.loads(ln)
        if e["phase"] == "dns" and e["edge"] == "end":
            have.add(_frames(type("X", (), {"detail": e["detail"]})))
    for label, frames in (("DNS AAAA answers measured", want), ("DNS answers over IPv6 measured", v6dns)):
        if not frames:
            out.append(case(G, f"{name}: {label}", "NOT RUN", "capture has no such answers"))
            continue
        missing = [f for f in frames if f not in have]
        out.append(case(G, f"{name}: {label}", "FAIL" if missing else "PASS",
                        f"{len(frames) - len(missing)}/{len(frames)} answer frames have a dns end edge" + (f"; missing frames {missing[:8]}" if missing else "")))
    return out


def run_capture(entry, workdir):
    name = entry["name"]
    path, why = data_captures.fetch(entry)
    if path is None:
        return [case(G, f"{name}: download", "NOT RUN", why)]
    if not have_pcap_tools():
        return [case(G, name, "NOT RUN", "tshark not found")]
    keylog = None
    lines, c = check_conversion(name, path, keylog, workdir)
    out = [c]
    if lines is None:
        return out
    try:
        table = frame_table(path)
    except Exception as exc:  # noqa: BLE001
        return out + [case(G, f"{name}: oracle", "NOT RUN", f"tshark could not read the capture for the oracle: {exc}")]
    out.append(check_frame_refs(name, lines, table))
    tags = entry["tags"]
    try:
        nums, an = checks_numbers(name, lines, table, workdir)
    except Exception as exc:  # noqa: BLE001
        return out + [case(G, f"{name}: numbers", "FAIL", f"analysis crashed: {type(exc).__name__}: {exc}")]
    # per-capture numeric checks only where the capture is meant for them
    keep = []
    for c in nums:
        if c["status"] == "NOT RUN" and not (("http" in tags and "app + transfer" in c["id"]) or ("dns" in tags and "dns.time" in c["id"])
                                              or ("tcp = SYN" in c["id"] and ("http" in tags or "tls" in tags))):
            continue   # not applicable to this capture type, not a case
        keep.append(c)
    out += keep
    if "quic" in tags:
        out += check_quic(name, lines, table, an)
    if "ipv6" in tags or "aaaa" in tags:
        out += check_ipv6(name, lines, table, an)
    return out


# --------------------------------------------------------------------------- out of order
def read_classic(path):
    with open(path, "rb") as fh:
        data = fh.read()
    magic = data[:4]
    endian = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">", b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\xd4": ">"}.get(magic)
    if endian is None:
        return None
    off, recs = 24, []
    while off + 16 <= len(data):
        incl = struct.unpack(endian + "I", data[off + 8:off + 12])[0]
        if off + 16 + incl > len(data):
            break
        recs.append(data[off:off + 16 + incl])
        off += 16 + incl
    return data[:24], recs


def shuffle_windows(path, out, window, seed):
    parsed = read_classic(path)
    if parsed is None:
        return False
    head, recs = parsed
    rng = random.Random(seed)
    new = []
    for i in range(0, len(recs), window):
        chunk = recs[i:i + window]
        rng.shuffle(chunk)
        new += chunk
    with open(out, "wb") as fh:
        fh.write(head + b"".join(new))
    return True


def phase_multiset(analysis):
    items = []
    for t in analysis.requests:
        for p in PHASES:
            ph = t.phases[p]
            items.append((p, ph.status, None if ph.duration_ms is None else round(ph.duration_ms, 3)))
    return sorted(items, key=lambda x: (x[0], x[1], -1 if x[2] is None else x[2]))


def out_of_order_cases(name, path, workdir):
    res = []
    if not have_pcap_tools():
        return [case(G, f"{name}: out-of-order", "NOT RUN", "tshark not found")]
    rc, err, base_lines, _ = convert_cli(path, workdir, None, "ooo-base")
    if rc != 0:
        return [case(G, f"{name}: out-of-order", "NOT RUN", f"baseline did not convert (exit {rc}): {err.strip()[:100]}")]
    base = phase_multiset(analyse_lines(base_lines, workdir, name="ooo-base-an.jsonl"))
    for window in (2, 4, 16):
        cid = f"{name}: shuffled in windows of {window} packets = same numbers as ordered"
        shuf = os.path.join(workdir, f"shuf{window}.pcap")
        if not shuffle_windows(path, shuf, window, seed=20261220 + window):
            res.append(case(G, cid, "NOT RUN", "capture is not classic pcap; the Python rewriter handles classic pcap only"))
            continue
        rc, err, lines, _ = convert_cli(shuf, workdir, None, f"ooo{window}")
        if rc != 0 or "Traceback" in err:
            res.append(case(G, cid, "FAIL", f"exit {rc}: {err.strip()[:150]}", site=traceback_site(err)))
            continue
        got = phase_multiset(analyse_lines(lines, workdir, name=f"ooo{window}-an.jsonl"))
        if got == base:
            res.append(case(G, cid, "PASS", f"{len(base)} phase results identical"))
        else:
            from collections import Counter
            miss, extra = Counter(map(str, base)) - Counter(map(str, got)), Counter(map(str, got)) - Counter(map(str, base))
            wrong = sum(1 for x in extra.elements() if "'observed'" in x)   # a number in the shuffled run that the ordered run did not produce
            lost = sum(1 for x in miss.elements() if "'observed'" in x) - sum(1 for x in extra.elements() if "'observed'" in x)
            res.append(case(G, cid, "FAIL", f"{sum(miss.values())} phase results only in ordered file, {sum(extra.values())} only in shuffled "
                            f"({wrong} numbers in the shuffled run that the ordered run does not have; ordered run has {max(lost, 0)} more numbers); "
                            f"e.g. ordered {list(miss)[:2]} shuffled {list(extra)[:2]}"))
    # reordercap is the inverse tool: sorting the shuffled file restores order, so NIR must match again
    if tool("reordercap"):
        shuf = os.path.join(workdir, "shuf16.pcap")
        fixed = os.path.join(workdir, "reordered.pcap")
        if os.path.exists(shuf) and run([tool("reordercap"), shuf, fixed]).returncode == 0:
            rc, err, lines, _ = convert_cli(fixed, workdir, None, "reord")
            got = phase_multiset(analyse_lines(lines, workdir, name="reord-an.jsonl")) if rc == 0 else None
            sorted_orig = os.path.join(workdir, "orig-sorted.pcap")
            run([tool("reordercap"), path, sorted_orig])
            rc0, _, l0, _ = convert_cli(sorted_orig, workdir, None, "orig-sorted")
            want = phase_multiset(analyse_lines(l0, workdir, name="orig-sorted-an.jsonl")) if rc0 == 0 else base
            res.append(case(G, f"{name}: shuffled then reordercap = same numbers as reordercap(original)", "PASS" if got == want else "FAIL",
                            "identical" if got == want else f"exit {rc}; phase results differ"))
    else:
        res.append(case(G, f"{name}: shuffled then reordercap", "NOT RUN", "reordercap not found"))
    return res


# --------------------------------------------------------------------------- truncated
def _same_frames(an, phase, frames):
    """The measured `phase` with exactly these edge frames, whatever the request is called now, or None."""
    for t in an.requests:
        ph = t.phases[phase]
        if ph.status == "observed" and [_frames(ph.start), _frames(ph.end)] == frames:
            return ph
    edges = {_frames(u.evidence): u.evidence for u in an.unjoined if u.evidence.phase == phase}
    if None not in frames and all(f in edges for f in frames):
        ms = (edges[frames[1]].ts_us - edges[frames[0]].ts_us) / 1000
        return types.SimpleNamespace(status="observed", duration_ms=ms)
    return None


def truncated_cases(name, path, workdir, points=10, seed=20261220):
    res = []
    G2 = "public-truncated"
    if not have_pcap_tools():
        return [case(G2, name, "NOT RUN", "tshark not found")]
    rc, err, base_lines, _ = convert_cli(path, workdir, None, "tr-base")
    if rc != 0:
        return [case(G2, name, "NOT RUN", f"baseline did not convert: {err.strip()[:100]}")]
    base_an = analyse_lines(base_lines, workdir, name="tr-base-an.jsonl")
    with open(path, "rb") as fh:
        data = fh.read()
    rng = random.Random(f"{seed}/{name}")
    cuts = sorted({rng.randrange(60, len(data) - 1) for _ in range(points * 3)})[:points] if len(data) > 400 else \
        sorted({max(30, int(len(data) * (i + 1) / (points + 1))) for i in range(points)})
    for k, cut in enumerate(cuts):
        cid = f"{name}: cut at byte {cut} of {len(data)}"
        tp = os.path.join(workdir, f"cut{k}.pcap")
        with open(tp, "wb") as fh:
            fh.write(data[:cut])
        # independent oracle: how many packets does tshark still read, and does it say the file is cut
        p = run([tool("tshark"), "-n", "-r", tp, "-T", "fields", "-e", "frame.number"])
        nread = len([l for l in p.stdout.decode().splitlines() if l.strip().isdigit()])
        tshark_says_cut = ("cut short" in p.stderr.decode() or "appears to be damaged" in p.stderr.decode())
        rc, err, lines, _ = convert_cli(tp, workdir, None, f"cut{k}")
        if "Traceback (most recent call last)" in err:
            res.append(case(G2, cid, "FAIL", "traceback: " + (err.strip().splitlines() or [''])[-1][:160], site=traceback_site(err)))
            continue
        if rc != 0:
            if err.strip() and len(err.strip().splitlines()) <= 3:
                res.append(case(G2, cid, "PASS", f"clean error (exit {rc}): {err.strip()[:120]}; tshark read {nread} packets"))
            else:
                res.append(case(G2, cid, "FAIL", f"exit {rc} with unclear message: {err.strip()[:120]!r}"))
            continue
        bad = []
        if tshark_says_cut and "warning" not in err.lower():
            bad.append("tshark reports the file is cut short but NIR printed no warning on stderr")
        if not lines:
            res.append(case(G2, cid, "FAIL" if bad else "PASS", f"no events ({nread} packets readable); " + "; ".join(bad)))
            continue
        an = analyse_lines(lines, workdir, name=f"cut{k}-an.jsonl")
        # Requests without an X-Request-ID are named after the capture file ("<file>:tcp0#1"), so the
        # cut copy names them "cutN.pcap:..."; compare on the part after the file name (review fix).
        base_name = os.path.basename(path)
        got = {}
        for t in an.requests:
            got.setdefault(t.request_id.replace(f"cut{k}.pcap", base_name), t)
        for t0 in base_an.requests:
            for p_ in PHASES:
                ph0 = t0.phases[p_]
                if ph0.status != "observed":
                    continue
                fr = [_frames(ph0.start), _frames(ph0.end)]
                affected = any(f is None or f > nread for f in fr)
                t1 = got.get(t0.request_id)
                # A cut can take the frame that names the request (its X-Request-ID). The numbers are then still there,
                # under the connection's own name, or as a lookup that no connection follows yet (was bug T1).
                ph1 = t1.phases[p_] if t1 else _same_frames(an, p_, fr)
                if not affected:
                    if ph1 is None or ph1.status != "observed" or abs(ph1.duration_ms - ph0.duration_ms) > 0.002:
                        bad.append(f"{t0.request_id}/{p_} should be unchanged ({ph0.duration_ms:.3f} ms, frames {fr} <= {nread}) but is {ph1 and (ph1.status, ph1.duration_ms)}")
                elif ph1 is not None and ph1.status == "observed" and abs(ph1.duration_ms - ph0.duration_ms) > 0.002:
                    bad.append(f"{t0.request_id}/{p_} lost frames (edges {fr}, only {nread} packets present) yet is a different number {ph1.duration_ms:.3f} ms vs {ph0.duration_ms:.3f} ms")
        res.append(case(G2, cid, "FAIL" if bad else "PASS", f"{nread} packets readable; " + ("; ".join(bad[:3]) if bad else "unaffected phases identical")))
        os.unlink(tp)
    return res


def run_all(workdir, only=None):
    out = []
    caps = data_captures.load()
    for entry in caps:
        if only and entry["name"] not in only:
            continue
        w = tempfile.mkdtemp(dir=workdir)
        out += run_capture(entry, w)
        shutil.rmtree(w, ignore_errors=True)
    return out


# --------------------------------------------------------------------------- synthetic IPv6 (ground truth by construction)
def _v6(src, dst, nxt, body):
    import socket
    hdr = struct.pack("!IHBB", 6 << 28, len(body), nxt, 64) + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
    return b"\0\0\0\0\0\2" + b"\0\0\0\0\0\1" + b"\x86\xdd" + hdr + body


def _tcp6(src, dst, sport, dport, seq, ack, flags, payload=b""):
    import socket
    th = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    pseudo = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!IBBBB", len(th) + len(payload), 0, 0, 0, 6)
    from tests.pcapgen import _csum
    th = th[:16] + struct.pack("!H", _csum(pseudo + th + payload)) + th[18:]
    return _v6(src, dst, 6, th + payload)


def make_ipv6_synth(path, dns_ms=37.0, tcp_ms=15.0, app_ms=100.0):
    """DNS AAAA lookup, TCP handshake and one HTTP/1.1 request over IPv6 with exactly known gaps."""
    import socket
    from tests.pcapgen import write_pcap
    C, S, R = "2001:db8::1", "2001:db8::80", "2001:db8::53"
    t0 = 1_800_000_000.0
    name = b"\x04ipv6\x03lab\x04test\x00"
    q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + name + struct.pack("!HH", 28, 1)
    a = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + name + struct.pack("!HH", 28, 1) + \
        b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, S)
    def udp6(src, dst, sp, dp, payload):
        return _v6(src, dst, 17, struct.pack("!HHHH", sp, dp, 8 + len(payload), 0) + payload)
    req = b"GET /x HTTP/1.1\r\nHost: ipv6.lab.test\r\nX-Request-ID: v6-001\r\n\r\n"
    body = b"hello ipv6"
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    td, tt, ta = dns_ms / 1000, tcp_ms / 1000, app_ms / 1000
    t_syn = t0 + td + 0.003
    t_syna = t_syn + tt
    t_req = t_syna + 0.0005
    t_resp = t_req + ta
    frames = [
        (t0, udp6(C, R, 40000, 53, q)),
        (t0 + td, udp6(R, C, 53, 40000, a)),
        (t_syn, _tcp6(C, S, 50000, 80, 1000, 0, 2)),
        (t_syna, _tcp6(S, C, 80, 50000, 5000, 1001, 18)),
        (t_syna + 0.0002, _tcp6(C, S, 50000, 80, 1001, 5001, 16)),
        (t_req, _tcp6(C, S, 50000, 80, 1001, 5001, 24, req)),
        (t_req + 0.0001, _tcp6(S, C, 80, 50000, 5001, 1001 + len(req), 16)),
        (t_resp, _tcp6(S, C, 80, 50000, 5001, 1001 + len(req), 24, resp)),
        (t_resp + 0.0002, _tcp6(C, S, 50000, 80, 1001 + len(req), 5001 + len(resp), 16)),
    ]
    write_pcap(path, frames)
    return {"dns": dns_ms, "tcp": tcp_ms, "app": app_ms}


def ipv6_synth_cases(workdir):
    G2 = "public-ipv6-synthetic"
    if not have_pcap_tools():
        return [case(G2, "ipv6-synthetic", "NOT RUN", "tshark not found")]
    path = os.path.join(workdir, "ipv6-synth.pcap")
    truth = make_ipv6_synth(path)
    rc, err, lines, _ = convert_cli(path, workdir, None, "v6")
    if rc != 0:
        return [case(G2, "ipv6-synthetic: converts", "FAIL", f"exit {rc}: {err.strip()[:150]}", site=traceback_site(err))]
    an = analyse_lines(lines, workdir, name="v6-an.jsonl")
    out = []
    if len(an.requests) != 1:
        return [case(G2, "ipv6-synthetic: one request", "FAIL", f"{len(an.requests)} requests found")]
    t = an.requests[0]
    for p in ("dns", "tcp", "app"):
        ph = t.phases[p]
        want = truth[p]
        ok = ph.status == "observed" and abs(ph.duration_ms - want) <= 0.01
        out.append(case(G2, f"ipv6-synthetic: {p} = {want} ms by construction", "PASS" if ok else "FAIL",
                        f"NIR says {ph.status} {ph.duration_ms}" + ("" if ok else f" ({ph.reason})")))
    return out
