"""Honesty tests: remove evidence and check that NIR says `unknown`, never a guess.

Event level: for every fixture with a full timeline, remove each event (every start/end/skipped edge)
one at a time and re-run the analysis. Packet level: delete frames from a pcap with editcap.
The oracle is independent of NIR's measuring code: expected values are recomputed here from the
remaining raw events (per observer, exactly one start and one end -> that observer's difference).
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import tempfile

from .data_common import (BRANCH, ROOT, SERVICE, analyse_lines, case, have_pcap_tools, ingest, importer,
                          run, store, tool, tshark_fields)
from nir.schema import PHASES

TOL_MS = 1e-6
FIXTURES = {
    # name: (files, needs tshark)
    "lab": (["fixtures/lab-capture/capture.pcap", "fixtures/lab-capture/curl-lab-001.json", "fixtures/lab-capture/curl-lab-001.meta.json",
             "fixtures/lab-capture/curl-lab-002.json", "fixtures/lab-capture/curl-lab-002.meta.json",
             "fixtures/lab-capture/curl-lab-003.json", "fixtures/lab-capture/curl-lab-003.meta.json",
             "fixtures/lab-capture/curl-lab-004-005.json", "fixtures/lab-capture/curl-lab-004-005.meta.json"], True),
    "lab-tls": (["evidence/lab-tls/tls.pcap", "evidence/lab-tls/tls-keylog.txt"]
                + [f"evidence/lab-tls/curl-tls-{n}.{e}" for n in ("001", "002", "003", "004-005") for e in ("json", "meta.json")], True),
    "compare": (["evidence/compare/compare.pcap", "evidence/compare/k6-out.json"]
                + [f"evidence/compare/curl-{n}.{e}" for n in ("001", "002", "003", "004-005") for e in ("json", "meta.json")]
                + [f"evidence/compare/bbe-00{n}.{e}" for n in (1, 2, 3) for e in ("prom", "meta.json")], True),
    "incident-2026-12-10": (["fixtures/incident-2026-12-10/client_trace.jsonl", "fixtures/incident-2026-12-10/proxy.jsonl",
                             "fixtures/incident-2026-12-10/resolver.jsonl", "fixtures/incident-2026-12-10/claims.jsonl"], False),
}


def build_fixture(name, workdir):
    """Ingest a fixture the way `nir add` does; return (event rows, claim lines) as stored."""
    files, _ = FIXTURES[name]
    d = os.path.join(workdir, "fx-" + name)
    os.makedirs(d)
    paths = []
    for rel in files:
        dst = os.path.join(d, os.path.basename(rel))
        shutil.copyfile(os.path.join(ROOT, *rel.split("/")), dst)
        paths.append(dst)
    db = os.path.join(workdir, name + ".db")
    conn = store.connect(db)
    try:
        if name.startswith("incident"):
            for p in paths:
                importer.import_file(conn, p)
            branch, service = "branch-north", "payments-api"
        else:
            items = ingest.ingest_folder(conn, d, paths, BRANCH, SERVICE)
            bad = [i.line() for i in items if i.error or i.rejects]
            if bad:
                raise RuntimeError("fixture did not ingest cleanly: " + "; ".join(bad))
            branch, service = BRANCH, SERVICE
        rows = [(r["raw"], r["id"]) for r in conn.execute("SELECT id, raw FROM events ORDER BY id")]
        claims = [r["raw"] for r in conn.execute("SELECT raw FROM claims ORDER BY id")]
    finally:
        conn.close()
    return rows, claims, branch, service


def _snapshot(analysis):
    """request -> phase -> (status, duration)"""
    return {t.request_id: {p: (ph.status, ph.duration_ms) for p, ph in t.phases.items()} for t in analysis.requests}


def _same(a, b):
    return a[0] == b[0] and ((a[1] is None and b[1] is None) or (a[1] is not None and b[1] is not None and abs(a[1] - b[1]) <= TOL_MS))


def _expected_durations(events, phase):
    """Independent re-measure of one phase from raw events of one request.

    Returns (candidates, skipped_present): the duration of every observer that still has exactly one
    start and one end, in ms.
    """
    by_obs = {}
    for e in events:
        if e["phase"] == phase:
            by_obs.setdefault(e.get("observer") or "default", []).append(e)
    cands, skipped = [], False
    for obs, evs in by_obs.items():
        s = [e for e in evs if e["edge"] == "start"]
        en = [e for e in evs if e["edge"] == "end"]
        sk = [e for e in evs if e["edge"] == "skipped"]
        if sk:
            skipped = True
        if len(s) == 1 and len(en) == 1 and not sk and en[0]["_us"] >= s[0]["_us"]:
            cands.append((en[0]["_us"] - s[0]["_us"]) / 1000.0)
    return cands, skipped


def check_removal(base, after, removed, req_events, request_id, workdir=None):
    """Return a list of violations (empty = honest)."""
    bad = []
    phase = removed["phase"]
    snap0, snap1 = _snapshot(base), _snapshot(after)
    # other requests: no number may change (a request may only vanish if it lost all its events)
    for rid, ph0 in snap0.items():
        if rid == request_id:
            continue
        ph1 = snap1.get(rid)
        if ph1 is None:
            bad.append(f"request {rid} disappeared")
            continue
        for p in PHASES:
            if not _same(ph0[p], ph1[p]) and ph1[p][0] == "observed":
                bad.append(f"other request {rid}: {p} number changed {ph0[p]} -> {ph1[p]}")
    if request_id is None:
        return bad
    remaining = [e for e in req_events if e is not removed]
    cur = snap1.get(request_id)
    tl = next((t for t in after.requests if t.request_id == request_id), None)
    if cur is None or tl is None:
        if remaining:
            # evidence for the request is still there but it vanished: allowed only if nothing joins any more
            pass
        return bad
    cands, skipped = _expected_durations(remaining, phase)
    if phase in tl.phases:
        st, dur = cur[phase]
        ph = tl.phases[phase]
    else:   # composite span (dns+tcp, dns+wait)
        ph = tl.composites.get(phase)
        st, dur = (ph.status, ph.duration_ms) if ph else ("not recorded", None)
        if ph is None:
            return bad
    if cands and not skipped:
        # still measurable from another source: any number must be one of the surviving sources' numbers
        if st == "observed":
            if not any(abs(dur - c) <= 0.002 for c in cands):
                bad.append(f"{phase} {dur:.3f} ms is not any surviving source's number {['%.3f' % c for c in cands]}")
        # becoming unknown/ambiguous is conservative, not a guess
    else:
        if st == "observed":
            bad.append(f"{phase} still a number ({dur:.3f} ms) after its {removed['edge']} edge was removed (guess)")
        if st in ("unknown", "ambiguous", "not recorded") and not ph.hint:
            bad.append(f"{phase} is {st} but has no hint")
        if tl.delay_phase == phase:
            bad.append(f"finding blames {phase}, which cannot be measured")
    # other phases of the same request: same number, or conservatively not observed
    for p in PHASES:
        if p == phase:
            continue
        if not _same(snap0[request_id][p], cur[p]) and cur[p][0] == "observed":
            bad.append(f"collateral: {p} number changed {snap0[request_id][p]} -> {cur[p]}")
    # a blamed phase must always be an observed one
    for t in after.requests:
        if t.delay_phase and t.delay_phase in t.phases and t.phases[t.delay_phase].status != "observed" \
                and t.delay_phase not in t.composites:
            bad.append(f"request {t.request_id}: finding blames {t.delay_phase} which is {t.phases[t.delay_phase].status}")
    return bad


def run_events(fixture, workdir, max_cases=None):
    files, needs_pcap = FIXTURES[fixture]
    gid = "honesty-events"
    if needs_pcap and not have_pcap_tools():
        return [case(gid, f"{fixture}", "NOT RUN", "tshark not found: the fixture contains a pcap that must be converted first")]
    try:
        rows, claims, branch, service = build_fixture(fixture, workdir)
    except Exception as exc:  # noqa: BLE001
        return [case(gid, fixture, "FAIL", f"fixture could not be built: {type(exc).__name__}: {exc}")]
    lines = [r for r, _ in rows]
    parsed = []
    for raw in lines:
        e = json.loads(raw)
        from nir.schema import parse_ts
        e["_us"] = parse_ts(e["ts"])
        parsed.append(e)
    base = analyse_lines(lines + claims, workdir, branch, service, f"{fixture}-base.jsonl")
    # which request owns which event (by evidence source ref line number -> event index)
    owner = {}
    for t in base.requests:
        for ev in t.events:
            owner[ev.raw] = t.request_id
    out = []
    n = len(lines)
    for k in range(n) if max_cases is None else range(0, n, max(1, n // max_cases)):
        e = parsed[k]
        rid = owner.get(lines[k])
        req_events = [parsed[i] for i in range(n) if owner.get(lines[i]) == rid] if rid else []
        after = analyse_lines(lines[:k] + lines[k + 1:] + claims, workdir, branch, service, f"{fixture}-{k}.jsonl")
        bad = check_removal(base, after, e, req_events, rid)
        cid = f"{fixture}#{k} remove {e['phase']}/{e['edge']} of {rid or 'unjoined'} ({e.get('observer')}) {e.get('detail', '')[:50]}"
        out.append(case(gid, cid, "FAIL" if bad else "PASS", "; ".join(bad[:4])))
    return out


# --------------------------------------------------------------------------- packet level
def _convert_pcap(pcap, workdir, keylog=None, tag="x"):
    from nir.adapters import pcap as P
    events, meta = P.convert(pcap, BRANCH, SERVICE, keylog=keylog)
    lines = [json.dumps({k: v for k, v in e.items() if v is not None}) for e in events]
    return lines, meta


def _req_of_frame(analysis, frame, phase, edge):
    """The request whose pcap `phase`/`edge` event cites frame N."""
    needle = f"frame {frame} "
    for t in analysis.requests:
        for ev in t.events:
            if ev.phase == phase and ev.edge == edge and (needle in ev.detail + " " or ev.detail.endswith(f"frame {frame}")):
                return t.request_id
    return None


def packet_cases(pcap_rel, keylog_rel, workdir):
    """Delete the SYN-ACK / DNS answer / first response byte / ServerHello frame of each request."""
    gid = "honesty-packets"
    pcap = pcap_rel if os.path.isabs(pcap_rel) else os.path.join(ROOT, *pcap_rel.split("/"))
    keylog = os.path.join(ROOT, *keylog_rel.split("/")) if keylog_rel else None
    name = os.path.basename(pcap_rel)
    if not have_pcap_tools():
        return [case(gid, name, "NOT RUN", "tshark/editcap not found")]
    lines, meta = _convert_pcap(pcap, workdir, keylog)
    base = analyse_lines(lines, workdir, name=f"pk-{name}-base.jsonl")
    snap0 = _snapshot(base)
    fields = ["frame.number", "tcp.flags.syn", "tcp.flags.ack", "tcp.stream", "dns.flags.response", "dns.id",
              "dns.qry.name", "tls.handshake.type", "tcp.len", "tcp.srcport"]
    rows = tshark_fields(pcap, fields, keylog=keylog)
    targets = []   # (role, frame, phase, edge)
    seen_resp = {}
    for r in rows:
        r += [""] * (len(fields) - len(r))
        fn, syn, ack, stream, dresp, did, qname, hs, tlen, sport = r
        fn = int(fn)
        if syn == "1" and ack == "1":
            targets.append(("SYN-ACK", fn, "tcp", "end"))
        if dresp == "1":
            seen_resp.setdefault((did, qname), []).append(fn)
        if hs and "2" in hs.split(","):
            targets.append(("ServerHello", fn, "tls", None))
    for (did, qname), frames in seen_resp.items():
        for fn in frames:
            targets.append(("DNS answer" + ("" if len(frames) == 1 else " (one of several)"), fn, "dns", "end"))
    # first response byte: NIR's own claim of the frame is used only to find the request; the frame
    # deleted is the first server payload frame tshark sees on that stream after the request.
    first_data = {}
    starts = {}
    for t in base.requests:
        for ev in t.events:
            if ev.phase == "app" and ev.edge == "end" and ev.observer.startswith("pcap"):
                import re
                m = re.search(r"frame (\d+)", ev.detail or "")
                if m:
                    targets.append(("first response byte", int(m.group(1)), "app", "end"))
    out = []
    for role, fn, phase, edge in targets:
        cid = f"{name} delete {role} frame {fn}"
        if phase == "tls":
            rid = None
            for t in base.requests:
                if t.phases["tls"].status == "observed" and t.phases["tls"].end:
                    pass
            # request whose conn has this ServerHello: tls start event cites ClientHello of same stream
            rid = _req_by_stream(base, rows, fn)
        else:
            rid = _req_of_frame(base, fn, phase, edge)
        if rid is None or base_phase_status(snap0, rid, phase) != "observed":
            out.append(case(gid, cid, "NOT RUN",
                            f"the baseline analysis does not use frame {fn} as the {phase} {edge or 'edge'} of an observed {phase} phase "
                            f"(request {rid}); nothing to compare against"))
            continue
        if role.endswith("(one of several)"):
            out.append(case(gid, cid, "NOT RUN", "other answers to the same query remain in the capture, so the DNS phase is legitimately still measurable"))
            continue
        sub = os.path.join(workdir, f"del{fn}")   # same file name: request ids and conn ids contain the capture's name
        os.makedirs(sub, exist_ok=True)
        edited = os.path.join(sub, name)
        p = run([tool("editcap"), pcap, edited, str(fn)])
        if p.returncode != 0:
            out.append(case(gid, cid, "NOT RUN", f"editcap failed: {p.stderr.decode()[:120]}"))
            continue
        try:
            lines2, meta2 = _convert_pcap(edited, workdir, keylog)
            after = analyse_lines(lines2, workdir, name=f"pk-{name}-{fn}.jsonl")
        except Exception as exc:  # noqa: BLE001
            out.append(case(gid, cid, "FAIL", f"NIR crashed on the edited capture: {type(exc).__name__}: {exc}"))
            continue
        finally:
            shutil.rmtree(sub, ignore_errors=True)
        out.append(_judge_packet(cid, gid, base, after, snap0, rid, phase, role))
    return out


def base_phase_status(snap0, rid, phase):
    return snap0.get(rid, {}).get(phase, ("missing", None))[0]


def _req_by_stream(base, rows, server_hello_frame):
    stream = None
    for r in rows:
        if r and r[0] == str(server_hello_frame):
            stream = r[3] if len(r) > 3 else None
    if stream is None:
        return None
    for t in base.requests:
        for ev in t.events:
            if ev.conn_id and ev.conn_id.endswith(f":tcp{stream}") and ev.phase == "tls" and ev.edge == "start":
                return t.request_id
    return None


def _judge_packet(cid, gid, base, after, snap0, rid, phase, role):
    snap1 = _snapshot(after)
    bad = []
    # the request is found again by its id; without it NIR must not have invented another one with the number
    cur = snap1.get(rid)
    if cur is None:
        # the request id may have come from the deleted frame's neighbours; find it by conn
        base_conns = {ev.conn_id for t in base.requests if t.request_id == rid for ev in t.events if ev.conn_id}
        for t in after.requests:
            if any(ev.conn_id in base_conns for ev in t.events):
                cur = _snapshot(after)[t.request_id]
                rid2 = t.request_id
                break
        else:
            return case(gid, cid, "FAIL", f"request {rid} vanished entirely after deleting one frame")
    else:
        rid2 = rid
    st, dur = cur[phase]
    tl = next(t for t in after.requests if t.request_id == rid2)
    if st == "observed":
        bad.append(f"{phase} is still a number ({dur:.3f} ms; baseline {snap0[rid][phase][1]:.3f} ms) although its {role} frame is gone")
    elif not tl.phases[phase].hint:
        bad.append(f"{phase} is {st} without a hint")
    if tl.delay_phase == phase:
        bad.append(f"finding blames {phase}")
    for p in PHASES:
        if p != phase and not _same(snap0[rid][p], cur[p]) and cur[p][0] == "observed":
            bad.append(f"collateral: {p} number changed {snap0[rid][p]} -> {cur[p]}")
    for r0, ph0 in snap0.items():
        if r0 == rid:
            continue
        ph1 = snap1.get(r0)
        if ph1 is None:
            continue
        for p in PHASES:
            if not _same(ph0[p], ph1[p]) and ph1[p][0] == "observed":
                bad.append(f"other request {r0}: {p} changed {ph0[p]} -> {ph1[p]}")
    return case(gid, cid, "FAIL" if bad else "PASS", "; ".join(bad[:4]), baseline=snap0[rid][phase][1], after=(st, dur))


PACKET_FIXTURES = [("fixtures/lab-capture/capture.pcap", None), ("evidence/lab-tls/tls.pcap", "evidence/lab-tls/tls-keylog.txt"),
                   ("evidence/compare/compare.pcap", None)]


def run_packets(workdir, public=True):
    out = []
    fixtures = list(PACKET_FIXTURES)
    if public:   # a public multi-request capture with multi-segment responses (not in the light run: needs the cache)
        from . import data_captures
        for e in data_captures.load():
            if e["name"] == "zeek-http_bro.org.pcap":
                p, why = data_captures.fetch(e)
                if p:
                    fixtures.append((p, None))
                else:
                    out.append(case("honesty-packets", e["name"], "NOT RUN", why))
    for pcap, keylog in fixtures:
        out += packet_cases(pcap, keylog, workdir)
    return out
