"""Correlate stored events into per-request timelines and measure phase durations.

Join rules, in order of reliability (see docs/SCHEMA.md):
  1. request_id on the event                    -> joined (key: request_id)
  2. conn_id bound to exactly one request_id    -> joined (key: conn_id via binding event)
     (a binding is any event carrying both request_id and conn_id)
  3. conn_id bound to several request_ids       -> NOT joined, reported as ambiguous
  4. no identifier / unbound conn_id            -> NOT joined, reported with time-proximity
                                                   candidates for a human to judge
Time proximity is never used to join; it is only offered as a hint.
"""
from __future__ import annotations

import json
import sqlite3
import sys
from dataclasses import dataclass, field

from . import network, programs, trouble, waiting
from .hints import PROXY, SPARE, UNUSED, hint_for, reason as why
from .i18n import tr
from .schema import COMPOSITES, CORE_PHASES, PHASES, format_us, parse_ts

DEFAULT_THRESHOLDS_MS = {"dns": 100.0, "tcp": 100.0, "tls": 200.0, "app": 1000.0,
                         "transfer": 1000.0, "dns+tcp": 200.0, "dns+wait": 100.0}
PHASE_LABEL = {"dns": "DNS resolution", "tcp": "TCP connect", "tls": "TLS handshake",
               "app": "Application response (to first byte)", "transfer": "Response transfer",
               "dns+tcp": "DNS resolution or TCP connect (source cannot separate them)",
               "dns+wait": "DNS resolution or waiting for a connection (k6 'blocked'; cannot separate them)"}
SHORT_LABEL = {"dns": "DNS", "tcp": "TCP", "tls": "TLS", "app": "App (TTFB)",
               "transfer": "Transfer"}
# Two sources "agree" on a duration when they differ by at most this much.
AGREE_ABS_MS = 5.0
AGREE_REL = 0.10
# Preferred source when several observed the same phase: a packet capture is a direct
# observation of the wire, so it wins over client-side self-reports.
def _observer_rank(obs: str) -> tuple:
    return (0 if obs.startswith("pcap") else 1, obs)


@dataclass(slots=True)   # millions of these exist for a big capture
class Evidence:
    row_id: int
    ts: str
    ts_us: int
    phase: str
    edge: str
    request_id: str | None
    conn_id: str | None
    host: str | None
    detail: str | None
    path: str
    line: int
    raw: str | None      # the original line; None when nobody asked for it (analyse(keep_raw=False))
    out_of_order: bool
    observer: str = "default"
    correlation: str | None = None
    join_key: str | None = None   # how it was attached to the request
    caveat: str | None = None     # optional schema 1.2 field: a limit of the evidence (e.g. truncated capture)
    gap: str | None = None        # optional schema 1.3 field: the capture is missing data inside this phase
    failure: str | None = None    # optional schema 1.4 field: the source says this phase ended in an error (DNS rcode)
    server: str | None = None     # optional schema 1.7 field: "address:port" the connection was opened to
    program: str | None = None        # optional schema 1.8 field: the program that made the request
    program_note: str | None = None   # optional schema 1.8 field: why the program is unknown
    trip: dict | None = None      # optional schema 1.9 field on app start: the connection's round trip
    http_status: str | None = None    # optional schema 1.10 field on transfer end: the answer's status code
    pending_ms: float | None = None   # optional schema 1.10 field: no answer yet this long after the start edge
    opened: dict | None = None        # optional schema 1.10 field on tcp end: a connection without a readable request

    @property
    def source(self) -> str:
        return f"{self.path}:{self.line}"

    ref = source


@dataclass(slots=True)
class PhaseResult:
    phase: str
    status: str          # observed | unknown | ambiguous | not performed | not recorded
    duration_ms: float | None = None
    start: Evidence | None = None
    end: Evidence | None = None
    reason: str = ""
    slow: bool = False
    threshold_ms: float = 0.0
    observer: str | None = None
    inferred: bool = False         # some evidence was joined by inference, not an identifier
    others: list = field(default_factory=list)   # other sources' results for this phase
    disagreement: str = ""
    reason_keys: list = field(default_factory=list)   # hints.REASONS keys behind `reason`
    missing: str = ""              # which edge is missing ("start", "end", "start or end")
    hint: str = ""                 # how to get this number next time (unknown/ambiguous/not recorded)
    failure: str = ""              # e.g. "lookup failed: SERVFAIL after 12 ms"; the duration is still a real measurement
    pending_ms: float | None = None   # still waiting when the recording ended: at least this long
    split: object = None           # waiting.Split of a measured app phase: network travel and the server's work

    def display(self) -> str:
        if self.status == "observed":
            ms = self.duration_ms
            txt = f"{ms:.1f} ms" if ms < 10 else f"{ms:.0f} ms"
            return ("~" if self.inferred else "") + txt + ("!" if self.disagreement else "") + (" FAIL" if self.failure else "")
        if self.status == "not performed":
            return "skipped"
        if self.status == "not recorded":
            return "-"
        return "FAIL" if self.failure and self.status == "unknown" else self.status


@dataclass(slots=True)
class RequestTimeline:
    request_id: str
    events: list
    phases: dict
    finding: str = ""
    delay_phase: str | None = None
    composites: dict = field(default_factory=dict)   # e.g. {"dns+tcp": PhaseResult}
    program: str | None = None     # e.g. "chrome.exe (PID 4242)"; None = unknown, and program_note says why
    program_note: str = ""

    @property
    def proxied(self) -> bool:
        """True if this request only asked a proxy to open the way to the server (HTTP CONNECT, hints.PROXY)."""
        return any(e.correlation and PROXY in e.correlation for e in self.events)

    @property
    def idle(self) -> bool:
        """True if the evidence proves that no request was sent on this connection (hints.SPARE, hints.UNUSED)."""
        return any(e.correlation and (SPARE in e.correlation or UNUSED in e.correlation) for e in self.events)

    @property
    def first_us(self) -> int:
        return min(e.ts_us for e in self.events)

    @property
    def last_us(self) -> int:
        return max(e.ts_us for e in self.events)


@dataclass
class Unjoined:
    evidence: Evidence
    reason: str
    candidates: list
    hint: str = ""     # how to get this event joined next time


@dataclass
class Claim:
    ts: str
    author: str
    text: str
    request_id: str | None
    asserted_phase: str | None
    source: str
    assessment: str = ""


@dataclass
class Analysis:
    branch: str
    service: str
    since: str | None
    until: str | None
    thresholds: dict
    requests: list
    unjoined: list
    duplicates: list = field(default_factory=list)
    rejects: list = field(default_factory=list)
    claims: list = field(default_factory=list)
    out_of_order: int = 0
    clock_offsets: list = field(default_factory=list)
    caveats: list = field(default_factory=list)   # (observer, text) of every event caveat in scope
    network: object = None                        # network.Network of the captures in scope, or None


def _extended(row) -> dict:
    """Optional fields newer than the database columns live only in the raw line."""
    try:
        rec = json.loads(row["raw"])
    except ValueError:
        return {}
    return rec if isinstance(rec, dict) else {}


def _shared(text: str | None) -> str | None:
    """One copy of a value that repeats on many rows (sqlite3 returns a new string for each row)."""
    return None if text is None else sys.intern(text)


def _evidence(row, keep_raw: bool = True) -> Evidence:
    ext = _extended(row)
    return Evidence(row_id=row["id"], ts=row["ts"], ts_us=row["ts_us"], phase=_shared(row["phase"]),
                    edge=_shared(row["edge"]), request_id=_shared(row["request_id"]), conn_id=_shared(row["conn_id"]),
                    host=_shared(row["host"]), detail=_shared(row["detail"]),
                    path=_shared(row["path"]), line=row["line_no"], raw=row["raw"] if keep_raw else None,
                    out_of_order=bool(row["out_of_order"]),
                    observer=_shared(row["observer"] or "default"), correlation=_shared(row["correlation"]),
                    caveat=ext.get("caveat"), gap=ext.get("gap"),
                    failure=ext.get("failure"), server=_shared(ext.get("server")),
                    program=_shared(ext.get("program")), program_note=_shared(ext.get("program_note")),
                    trip=ext.get("trip"), http_status=_shared(ext.get("http_status")),
                    pending_ms=ext.get("pending_ms"), opened=ext.get("opened"))


def _measure_one(phase: str, events: list, threshold_ms: float) -> PhaseResult:
    """Measure one phase from the events of a single observer; note a failure the source reported."""
    res = _measure_edges(phase, events, threshold_ms)
    if res.status in ("observed", "unknown") and (res.end is None or res.end.failure):
        res.failure = trouble.text(phase, res)
        if res.end is None and res.start is not None and not res.failure:
            res.pending_ms = res.start.pending_ms
    return res


def _measure_edges(phase: str, events: list, threshold_ms: float) -> PhaseResult:
    starts = [e for e in events if e.edge == "start"]
    ends = [e for e in events if e.edge == "end"]
    skips = [e for e in events if e.edge == "skipped"]
    res = PhaseResult(phase=phase, status="unknown", threshold_ms=threshold_ms)
    if skips and (starts or ends):
        res.status = "ambiguous"
        res.reason_keys = ["skipped_with_edges"]
        res.reason = why("skipped_with_edges", skips=", ".join(e.ref for e in skips),
                         edges=", ".join(e.ref for e in starts + ends))
        return res
    if skips:
        res.status = "not performed"
        res.reason = "; ".join(sorted({e.detail or tr("source marked phase as skipped") for e in skips}))
        res.start = skips[0]
        return res
    if len(starts) > 1 or len(ends) > 1:
        res.status = "ambiguous"
        res.reason_keys = ["multiple_edges"]
        res.reason = why("multiple_edges", n_start=len(starts), n_end=len(ends),
                         refs=", ".join(e.ref for e in starts + ends))
        return res
    res.start = starts[0] if starts else None
    res.end = ends[0] if ends else None
    missing = [edge for edge, ev in (("start", res.start), ("end", res.end)) if ev is None]
    if missing:
        res.missing = " or ".join(missing)
        res.reason_keys = ["missing_edge"]
        res.reason = why("missing_edge", phase=phase, missing=res.missing)
        gaps = sorted({e.gap for e in (res.start, res.end) if e and e.gap})
        if gaps:
            res.reason_keys.append("capture_gap")
            res.reason += "; " + why("capture_gap", gaps="; ".join(gaps))
        return res
    if res.end.ts_us < res.start.ts_us:
        res.status = "ambiguous"
        res.reason_keys = ["end_before_start"]
        res.reason = why("end_before_start", end=res.end.ref, start=res.start.ref)
        return res
    gaps = sorted({e.gap for e in (res.start, res.end) if e.gap})
    if gaps:   # the source says it missed data inside this phase: the two edges are not trustworthy
        res.status = "ambiguous"
        res.reason_keys = ["capture_gap"]
        res.reason = why("capture_gap", gaps="; ".join(gaps))
        return res
    res.status = "observed"
    res.duration_ms = (res.end.ts_us - res.start.ts_us) / 1000.0
    res.slow = res.duration_ms > threshold_ms
    res.inferred = any(e.correlation for e in (res.start, res.end))
    return res


_STATUS_RANK = {"observed": 0, "not performed": 1, "ambiguous": 2, "unknown": 3}


def measure_phase(phase: str, events: list, threshold_ms: float) -> PhaseResult:
    """Measure a phase, combining several observers (e.g. a packet capture and curl).

    Each observer is measured on its own; edges are never mixed across observers because
    their clocks may differ. Then:
      * observed by one source, "not performed" by another -> ambiguous (they contradict);
      * otherwise the best status wins (observed > not performed > ambiguous > unknown),
        preferring a packet capture among observed sources;
      * observed durations that differ by more than max(5 ms, 10 %) are flagged as a
        disagreement, with every source's value kept.
    """
    mine = [e for e in events if e.phase == phase]
    if not mine:
        res = PhaseResult(phase=phase, status="unknown" if phase in CORE_PHASES else "not recorded",
                          threshold_ms=threshold_ms)
        res.reason_keys = ["no_events"]
        res.reason = why("no_events", phase=phase)
        return res
    by_obs: dict[str, list] = {}
    for e in mine:
        by_obs.setdefault(e.observer, []).append(e)
    results = []
    for obs in sorted(by_obs, key=_observer_rank):
        r = _measure_one(phase, by_obs[obs], threshold_ms)
        r.observer = obs
        results.append(r)
    if len(results) == 1:
        return results[0]
    statuses = {r.status for r in results}
    if "observed" in statuses and "not performed" in statuses:
        res = PhaseResult(phase=phase, status="ambiguous", threshold_ms=threshold_ms, others=results)
        res.reason_keys = ["sources_contradict"]
        res.reason = why("sources_contradict", detail="; ".join(
            tr("{source} says {status}", source=r.observer, status=tr(r.status))
            + (f" ({r.duration_ms:.1f} ms)" if r.duration_ms is not None else "")
            for r in results))
        return res
    best = min(results, key=lambda r: _STATUS_RANK[r.status])
    best.others = [r for r in results if r is not best]
    observed = [r for r in results if r.status == "observed"]
    if len(observed) > 1:
        lo = min(r.duration_ms for r in observed)
        hi = max(r.duration_ms for r in observed)
        if hi - lo > max(AGREE_ABS_MS, AGREE_REL * hi):
            best.disagreement = tr("sources disagree: {values}", values=", ".join(
                f"{r.observer} {r.duration_ms:.1f} ms" for r in observed))
    return best


def _finding(tl: RequestTimeline) -> None:
    # A composite (e.g. dns+tcp) stands in for its parts only when no part is observed.
    usable = {}
    for name, parts in COMPOSITES.items():
        c = tl.composites.get(name)
        if c and c.status == "observed" and not any(tl.phases[p].status == "observed" for p in parts):
            usable[name] = c
    covered = {p for name in usable for p in COMPOSITES[name]}
    failed = [p for p in tl.phases.values() if p.failure]
    slow = [p for p in tl.phases.values() if p.slow] + [c for c in usable.values() if c.slow]
    unmeasured = [p for p in tl.phases.values()
                  if p.status in ("unknown", "ambiguous") and p.phase not in covered and not p.failure]
    if slow:
        first = min(slow, key=lambda p: p.start.ts_us)
        tl.delay_phase = first.phase
        tl.finding = tr("Observed delay starts in {phase}: {ms} (threshold {limit}), from {t0} [{ref0}] to {t1} [{ref1}]",
                        phase=tr(PHASE_LABEL[first.phase]), ms=f"{first.duration_ms:.0f} ms",
                        limit=f"{first.threshold_ms:.0f} ms", t0=first.start.ts, ref0=first.start.ref,
                        t1=first.end.ts, ref1=first.end.ref)
        tl.finding += (tr(", source {source}", source=first.observer) if first.observer != "default" else "") + "."
        if tl.idle:
            tl.finding += " " + tr("No request was sent on this connection.")
        if first.inferred:
            tl.finding += (" " + tr("Part of this evidence was joined by inference, not by an identifier:") + " "
                           + "; ".join(sorted({e.correlation for e in (first.start, first.end) if e.correlation})) + ".")
        if first.disagreement:
            tl.finding += " " + tr("Note: {text}.", text=first.disagreement)
        first_idx = PHASES.index(COMPOSITES[first.phase][0] if first.phase in COMPOSITES else first.phase)
        earlier_unknown = [p for p in unmeasured if p.phase in PHASES[:first_idx]]
        if earlier_unknown:
            tl.finding += " " + tr("An earlier phase is {phases}, so the delay could have started before this point.",
                                   phases=", ".join(f"{p.phase} {tr(p.status)}" for p in earlier_unknown))
    elif unmeasured:
        tl.finding = tr("No measured phase exceeded its threshold, but {phases}. A delay there cannot be ruled out.",
                        phases="; ".join(tr("{phase} is {status} ({reason})", phase=tr(PHASE_LABEL[p.phase]),
                                            status=tr(p.status), reason=p.reason) for p in unmeasured))
    else:
        tl.finding = tr("No phase exceeded its threshold.")
    if failed:   # a failed step is never reported as a healthy one, however short it was
        tl.finding = " ".join(f"{tr(PHASE_LABEL[p.phase])}: {p.failure} [{(p.end or p.start).ref}]." for p in failed) + " " + tl.finding


def analyse(conn: sqlite3.Connection, branch: str, service: str, since: str | None = None,
            until: str | None = None, thresholds: dict | None = None,
            proximity_s: float = 60.0, keep_raw: bool = True) -> Analysis:
    """keep_raw=False leaves out the original lines, which only the JSON report shows: on a big incident
    they are a third of the memory."""
    thresholds = {**DEFAULT_THRESHOLDS_MS, **(thresholds or {})}
    lo = parse_ts(since) if since else None
    hi = parse_ts(until) if until else None

    rows = conn.execute(
        "SELECT e.*, s.path FROM events e JOIN sources s ON s.id = e.source_id "
        "WHERE e.branch = ? AND e.service = ? ORDER BY e.ts_us, e.id", (branch, service))
    evs = [_evidence(r, keep_raw) for r in rows]

    # Bindings come from all events of this branch/service, not just the window, so a
    # connection opened just before the window can still be attributed.
    bindings: dict[str, set] = {}
    for e in evs:
        if e.request_id and e.conn_id:
            bindings.setdefault(e.conn_id, set()).add(e.request_id)

    grouped: dict[str, list] = {}
    pending_unjoined: list[tuple[Evidence, str, list]] = []
    for e in evs:
        if e.request_id:
            e.join_key = "request_id (inferred)" if e.correlation else "request_id"
            grouped.setdefault(e.request_id, []).append(e)
        elif e.conn_id and len(bindings.get(e.conn_id, ())) == 1:
            rid = next(iter(bindings[e.conn_id]))
            e.join_key = f"conn_id {e.conn_id} -> {rid}"
            grouped.setdefault(rid, []).append(e)
        elif e.conn_id and e.conn_id in bindings:
            cands = sorted(bindings[e.conn_id])
            pending_unjoined.append((e, "unjoined_shared", cands))
        elif e.conn_id:
            pending_unjoined.append((e, "unjoined_unbound", None))
        else:
            pending_unjoined.append((e, "unjoined_no_id", None))

    def in_window(us: int) -> bool:
        return (lo is None or us >= lo) and (hi is None or us <= hi)

    requests = []
    for rid, items in grouped.items():
        if not any(in_window(e.ts_us) for e in items):
            continue
        items.sort(key=lambda e: (e.ts_us, e.row_id))
        tl = RequestTimeline(request_id=rid, events=items, phases={
            p: measure_phase(p, items, thresholds[p]) for p in PHASES})
        for name, parts in COMPOSITES.items():
            if any(e.phase == name for e in items):
                c = measure_phase(name, items, thresholds[name])
                if c.status == "observed" and all(tl.phases[p].status == "observed" for p in parts):
                    total = sum(tl.phases[p].duration_ms for p in parts)
                    diff = abs(total - c.duration_ms)
                    c.disagreement = "" if diff <= max(AGREE_ABS_MS, AGREE_REL * max(total, c.duration_ms)) else (
                        f"{c.observer} {name} {c.duration_ms:.1f} ms vs {total:.1f} ms from separate phases")
                    c.reason = (f"{c.observer} measured {name} together ({c.duration_ms:.1f} ms); "
                                f"separate phases sum to {total:.1f} ms"
                                + (" (agrees)" if not c.disagreement else " (DISAGREES)"))
                tl.composites[name] = c
        for ph in list(tl.phases.values()) + list(tl.composites.values()):
            if ph.status in ("unknown", "ambiguous", "not recorded") and ph.reason_keys and not ph.failure:
                ph.hint = hint_for(ph.phase, ph.reason_keys, items, ph.missing)
        # Behind a proxy the wait is not "the server's own work", so it is not split.
        tl.phases["app"].split = None if tl.proxied else waiting.split(tl.phases["app"])
        _finding(tl)
        tl.program, tl.program_note = programs.of(items)
        requests.append(tl)
    requests.sort(key=lambda t: t.first_us)

    unjoined = []
    prox_us = int(proximity_s * 1_000_000)
    for e, key, cands in pending_unjoined:
        if not in_window(e.ts_us):
            continue
        if cands is None:  # time-proximity hint only
            cands = [t.request_id for t in requests
                     if t.first_us - prox_us <= e.ts_us <= t.last_us + prox_us]
        unjoined.append(Unjoined(evidence=e, reason=why(key, conn=e.conn_id), candidates=cands,
                                 hint=hint_for("", [key], [])))

    analysis = Analysis(branch=branch, service=service, since=since, until=until,
                        thresholds=thresholds, requests=requests, unjoined=unjoined)
    analysis.out_of_order = sum(e.out_of_order for t in requests for e in t.events) + \
        sum(u.evidence.out_of_order for u in unjoined)
    analysis.clock_offsets = clock_offsets(requests)
    analysis.caveats = sorted({(e.observer, e.caveat) for e in evs if e.caveat})
    _load_audit(conn, analysis, lo, hi)
    analysis.network = network.assess(network.load(conn, branch, service, lo, hi))
    return analysis


def clock_offsets(requests: list) -> list:
    """Estimate how far each source's clock is from the reference source's.

    Uses edges both sources recorded for the same request (same phase and edge). Durations
    are always computed within one source, so an offset never changes a duration; it only
    tells the reader how far apart cross-source rows in a timeline may be.
    """
    pairs: dict[tuple, list] = {}
    for t in requests:
        by_key: dict[tuple, dict] = {}
        for e in t.events:
            if e.edge in ("start", "end"):
                by_key.setdefault((e.phase, e.edge), {}).setdefault(e.observer, e.ts_us)
        for obs_map in by_key.values():
            if len(obs_map) < 2:
                continue
            ref = min(obs_map, key=_observer_rank)
            for obs, us in obs_map.items():
                if obs != ref:
                    pairs.setdefault((obs, ref), []).append((us - obs_map[ref]) / 1000.0)
    out = []
    for (obs, ref), diffs in sorted(pairs.items()):
        diffs.sort()
        out.append({"observer": obs, "reference": ref, "samples": len(diffs),
                    "median_ms": diffs[len(diffs) // 2], "min_ms": diffs[0], "max_ms": diffs[-1]})
    return out


def _load_audit(conn, analysis: Analysis, lo, hi) -> None:
    for d in conn.execute(
            "SELECT d.*, s.path, e.ts_us, k.path AS kept_path, e.line_no AS kept_line, "
            "json_extract(d.raw, '$.detail') AS dup_detail "
            "FROM duplicates d JOIN sources s ON s.id = d.source_id "
            "JOIN events e ON e.id = d.kept_event JOIN sources k ON k.id = e.source_id "
            "WHERE e.branch = ? AND e.service = ? ORDER BY d.id",
            (analysis.branch, analysis.service)):
        if (lo is None or d["ts_us"] >= lo) and (hi is None or d["ts_us"] <= hi):
            analysis.duplicates.append({
                "source": f"{d['path']}:{d['line_no']}",
                "kept": f"{d['kept_path']}:{d['kept_line']}",
                "payload_differs": bool(d["payload_differs"]),
                "detail": d["dup_detail"] if d["payload_differs"] else None})
    for r in conn.execute("SELECT r.*, s.path FROM rejects r JOIN sources s ON s.id = r.source_id"):
        analysis.rejects.append({"source": f"{r['path']}:{r['line_no']}", "error": r["error"]})
    by_id = {t.request_id: t for t in analysis.requests}
    for c in conn.execute(
            "SELECT c.*, s.path FROM claims c JOIN sources s ON s.id = c.source_id "
            "WHERE c.branch = ? AND c.service = ? ORDER BY c.ts_us",
            (analysis.branch, analysis.service)):
        if not ((lo is None or c["ts_us"] >= lo) and (hi is None or c["ts_us"] <= hi)):
            continue
        claim = Claim(ts=c["ts"], author=c["author"], text=c["text"], request_id=c["request_id"],
                      asserted_phase=c["asserted_phase"], source=f"{c['path']}:{c['line_no']}")
        claim.assessment = assess_claim(claim, by_id)
        analysis.claims.append(claim)


def assess_claim(claim: Claim, by_id: dict) -> str:
    if not claim.asserted_phase:
        return "Not evaluated: the claim names no phase the timing evidence could test."
    targets = [by_id[claim.request_id]] if claim.request_id in by_id else []
    if claim.request_id and not targets:
        return f"Cannot evaluate: no timeline for {claim.request_id} in this scope."
    if not targets:
        targets = list(by_id.values())
    parts = []
    for t in targets:
        p = t.phases[claim.asserted_phase]
        if p.status != "observed":
            parts.append(f"{t.request_id}: cannot evaluate, {p.phase} is {p.status}")
        elif p.slow:
            parts.append(f"{t.request_id}: consistent, {p.phase} observed {p.duration_ms:.0f} ms")
        else:
            where = f"; observed delay is in {t.delay_phase}" if t.delay_phase else ""
            parts.append(f"{t.request_id}: NOT supported, {p.phase} observed "
                         f"{p.duration_ms:.0f} ms (under {p.threshold_ms:.0f} ms){where}")
    return ("; ".join(parts) + ". Timing consistency does not establish cause.")


__all__ = ["analyse", "measure_phase", "assess_claim", "DEFAULT_THRESHOLDS_MS", "format_us"]


def summarize(a: Analysis) -> dict:
    """Per-phase statistics across the requests in scope (headline values only)."""
    out = {"requests": len(a.requests), "delay_starts": {}, "phases": {}}
    for t in a.requests:
        key = t.delay_phase or "none observed"
        out["delay_starts"][key] = out["delay_starts"].get(key, 0) + 1
    names = list(PHASES) + list(COMPOSITES)
    for p in names:
        vals, failed = [], 0
        counts = {"observed": 0, "slow": 0, "not performed": 0, "unknown": 0,
                  "ambiguous": 0, "not recorded": 0}
        for t in a.requests:
            ph = t.phases.get(p) or t.composites.get(p)
            if ph is None:
                continue
            counts[ph.status] += 1
            failed += bool(ph.failure)
            if ph.status == "observed":
                vals.append((ph.duration_ms, t.request_id))
                counts["slow"] += int(ph.slow)
        if not any(counts.values()):
            continue
        vals.sort()
        def pct(q):
            if not vals:
                return None
            return vals[min(len(vals) - 1, max(0, int(round(q * (len(vals) - 1)))))][0]
        out["phases"][p] = dict(counts, median_ms=pct(0.5), p95_ms=pct(0.95),
                                max_ms=vals[-1][0] if vals else None,
                                max_request=vals[-1][1] if vals else None,
                                **({"failed": failed} if failed else {}))
    return out
