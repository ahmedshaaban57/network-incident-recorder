"""Render an Analysis as plain text (terminal), Markdown (incident report) or JSON."""
from __future__ import annotations

import json

from . import failures, gui, programs, trouble, waiting
from .timeline import PHASE_LABEL, SHORT_LABEL, Analysis, summarize
from .schema import PHASES, format_us, lookup_failed


def _scope(a: Analysis) -> str:
    win = f"{a.since or '-inf'} .. {a.until or '+inf'}"
    return f"branch={a.branch} service={a.service} window={win}"


def _cells(t) -> list:
    """Summary-table cells; a composite dns+tcp fills the DNS column when parts are unmeasured."""
    from .schema import COMPOSITES
    cells = [t.phases[p].display() + ("*" if t.phases[p].slow else "") for p in PHASES]
    for name, c in t.composites.items():
        parts = COMPOSITES[name]
        if c.status == "observed" and not any(t.phases[p].status == "observed" for p in parts):
            cells[PHASES.index(parts[0])] = c.display() + "+" + ("*" if c.slow else "")
            for p in parts[1:]:
                cells[PHASES.index(p)] = f"(in {parts[0]}+)"
    return cells


def _network_lines(a: Analysis) -> list:
    """The connection check (nir/network.py) in the same words as the viewer."""
    from . import netui
    _, _, head, lines = netui.words(a.network)
    return [head] + lines + [f"{value}: {what}" for value, what in netui.facts(a.network)] + \
        ["Source: " + ", ".join(a.network.sources)]


def _network_json(n) -> dict:
    return {"verdict": n.verdict, "problems": n.problems, "best_trip_ms": n.best_trip, "segments": n.segments,
            "resent": n.resent, "peak_mbps": n.peak_mbps, "sources": n.sources,
            "servers": [{"address": s.address, "name": s.name, "trips": s.trips, "trip_min_ms": s.trip_min,
                         "trip_median_ms": s.trip_median, "segments": s.segments, "resent": s.resent,
                         "received_bytes": s.received} for s in n.servers]}


def render_text(a: Analysis) -> str:
    out = [f"Scope: {_scope(a)}",
           "Thresholds: " + ", ".join(f"{p}>{a.thresholds[p]:.0f}ms" for p in PHASES), ""]
    answer = gui.simple_answer(a)
    out += ["Answer: " + answer["headline"]] + ["  " + x for x in answer["lines"]] + [""]
    w = max([10] + [len(t.request_id) for t in a.requests])
    out.append(f"{'request':<{w}} " + " ".join(f"{p:>10}" for p in PHASES) + "  observed delay starts in")
    for t in a.requests:
        cols = _cells(t)
        out.append(f"{t.request_id:<{w}} " + " ".join(f"{c:>10}" for c in cols) + "  "
                   f"{PHASE_LABEL[t.delay_phase] if t.delay_phase else '(none observed)'}")
    out.append("(* exceeds threshold, ~ joined by inference, ! sources disagree, "
               "skipped = phase not performed, - = not recorded, + = combined span, e.g. dns+tcp or dns+wait)")
    repeated = failures.groups(a)
    if repeated:
        out += ["", "== Repeated connection failures =="]
        for g in repeated:
            out += ["  " + failures.sentence(g), "    " + ", ".join(t.request_id for t in g.requests)]
    for t in a.requests:
        out += ["", f"== {t.request_id} ==", f"  Program: {programs.sentence(t)}"]
        for e in t.events:
            off = (e.ts_us - t.first_us) / 1000.0
            flag = " [arrived out of order]" if e.out_of_order else ""
            obs = f" [{e.observer}]" if e.observer != "default" else ""
            out.append(f"  +{off:>8.1f}ms {e.ts}  {e.phase:<8} {e.edge:<7} "
                       f"via {e.join_key:<24} {e.source}{obs}{flag}")
            if e.correlation:
                out.append(f"             join note: {e.correlation}")
        from .schema import COMPOSITES
        covered = {p for n, c in t.composites.items() if c.status == "observed" for p in COMPOSITES[n]}
        for p in PHASES:
            ph = t.phases[p]
            if p in covered and ph.status == "unknown":
                continue
            if ph.status in ("unknown", "ambiguous", "not performed") and not ph.failure:
                out.append(f"  {p}: {ph.status} - {ph.reason}")
                if ph.hint:
                    out.append(f"    how to get this next time: {ph.hint}")
            if ph.failure:
                out.append(f"  {p}: {ph.failure}")
            if ph.pending_ms is not None:
                out.append(f"  {p}: {trouble.pending_text(ph.pending_ms)}")
            if ph.disagreement:
                out.append(f"  {p}: {ph.disagreement}")
        if t.phases["app"].split:
            out.append(f"  network or server: {waiting.headline(t.phases['app'].split)}")
            out += [f"    {n}" for n in waiting.notes(t.phases["app"].split)]
        out += [f"  {x}" for x in trouble.opened_lines(t) + list(filter(None, [trouble.proxy_text(t)]))]
        if trouble.http_error(t):
            out.append("  " + trouble.http_error_text(trouble.http_error(t), t.proxied))
        for name, c in t.composites.items():
            out.append(f"  {name}: {c.display()} from {c.observer}" + (f" - {c.reason}" if c.reason else ""))
            if c.status in ("unknown", "ambiguous") and c.hint:
                out.append(f"    how to get this next time: {c.hint}")
        for p in PHASES:
            ph = t.phases[p]
            for o in ph.others:
                if o.status == "observed" and not ph.disagreement:
                    out.append(f"  {p}: also observed by {o.observer}: {o.duration_ms:.1f} ms (agrees)")
        out.append(f"  Finding: {t.finding}")
    out += ["", "== Not joined (ambiguous) =="]
    if not a.unjoined:
        out.append("  none")
    for u in a.unjoined:
        e = u.evidence
        out.append(f"  {e.ts} {e.phase} {e.edge} host={e.host} {e.source}"
                   + (f" ({lookup_failed(e.failure)})" if e.failure else ""))
        out.append(f"    reason: {u.reason}")
        out.append(f"    how to join it next time: {u.hint}")
        out.append(f"    candidates (hint only, not joined): {', '.join(u.candidates) or 'none'}")
    if a.network:
        out += ["", "== Is the internet itself weak? =="] + ["  " + x for x in _network_lines(a)]
    out += ["", "== Data quality =="]
    out.append(f"  duplicates ignored: {len(a.duplicates)}")
    for d in a.duplicates:
        out.append(f"    {d['source']} duplicates {d['kept']}"
                   + (" (payload differs)" if d["payload_differs"] else "")
                   + (f": {d['detail']}" if d.get("detail") else ""))
    out.append(f"  events that arrived out of order: {a.out_of_order}")
    for c in a.clock_offsets:
        out.append(f"  clock offset: {c['observer']} is {c['median_ms']:+.1f} ms vs {c['reference']} "
                   f"(median of {c['samples']} shared edges, range {c['min_ms']:+.1f}..{c['max_ms']:+.1f} ms); "
                   "durations are measured within one source and are not affected")
    for obs, text in a.caveats:
        out.append(f"  evidence caveat ({obs}): {text}")
    out.append(f"  rejected lines: {len(a.rejects)}")
    for r in a.rejects:
        out.append(f"    {r['source']}: {r['error']}")
    if a.claims:
        out += ["", "== Claims (not evidence) =="]
        for c in a.claims:
            out.append(f"  {c.ts} {c.author}: \"{c.text}\" [{c.source}]")
            out.append(f"    check: {c.assessment}")
    return "\n".join(out) + "\n"


def render_markdown(a: Analysis, title: str = "Incident report") -> str:
    answer = gui.simple_answer(a)
    md = [f"# {title}", "",
          f"Generated by `nir report` from imported evidence only. Scope: `{_scope(a)}`.", "",
          "## The answer", "", f"**{answer['headline']}**", ""] + [f"- {x}" for x in answer["lines"]] + [
          "", "## Where did the delay start?", ""]
    for item in failures.arrange(a):
        if isinstance(item, failures.Group):
            md.append(f"- **Repeated failure**: {failures.sentence(item)} Each one is listed under Evidence: "
                      + ", ".join(t.request_id for t in item.requests) + ".")
        else:
            md.append(f"- **{item.request_id}**: {item.finding}")
    sm = summarize(a)
    md += ["", "Delay starts in: " + ", ".join(f"{PHASE_LABEL.get(k, k)} ({v})" for k, v in
                                              sorted(sm["delay_starts"].items(), key=lambda kv: -kv[1])) + ".",
           "", "## Observed phase durations", "",
           "| request | " + " | ".join(SHORT_LABEL[p] for p in PHASES) + " |",
           "|---|" + "---|" * len(PHASES)]
    for t in a.requests:
        cells = [f"**{c}** (slow)" if c.endswith("*") else c for c in _cells(t)]
        md.append(f"| {t.request_id} | " + " | ".join(cells) + " |")
    md += ["", "Thresholds: " + ", ".join(f"{PHASE_LABEL[p]} > {a.thresholds[p]:.0f} ms"
                                          for p in PHASES) + ". "
           "`unknown` means the evidence needed to measure the phase is missing; "
           "no phase duration is estimated or filled in. `skipped` means a source showed the phase did "
           "not happen (for example a reused connection). `-` means no source records that "
           "optional phase. `~` marks evidence joined by inference, `!` sources that disagree, "
           "`+` a combined span from a source that cannot separate phases (`dns+tcp`, `dns+wait`).", ""]
    splits = [(t.request_id, t.phases["app"].split) for t in a.requests if t.phases["app"].split]
    if splits:
        md += ["## Network or server?", "",
               "How the wait for the first byte divides. An estimate uses the connection's first round trip as the network "
               "travel of the request; if the network became slower later, the server's part looks bigger than it was.", ""]
        md += [f"- **{rid}**: {waiting.headline(s)}" for rid, s in splits] + [""]
    md += ["## Observed delay vs. claimed root cause", "",
           "The durations above are **observations**: they say where time was spent, not why. "
           "No root cause is established by this report.", ""]
    if a.claims:
        md.append("Claims recorded during the incident, checked against the timing evidence:")
        md.append("")
        for c in a.claims:
            md.append(f"- {c.author} at {c.ts}: \"{c.text}\" (`{c.source}`)  ")
            md.append(f"  Check: {c.assessment}")
        md.append("")
    md += ["## Ambiguities", ""]
    if not a.unjoined:
        md.append("None.")
    for u in a.unjoined:
        e = u.evidence
        md.append(f"- `{e.source}` ({e.phase} {e.edge} at {e.ts}, host {e.host}) was **not joined**: "
                  f"{u.reason}" + (f" ({lookup_failed(e.failure)})" if e.failure else "") + ". Candidates by time proximity only: "
                  f"{', '.join(u.candidates) or 'none'}. *How to join it next time:* {u.hint}")
    for t in a.requests:
        for ph in list(t.phases.values()) + list(t.composites.values()):
            if ph.status in ("unknown", "ambiguous") and not ph.failure:
                md.append(f"- {t.request_id} {PHASE_LABEL[ph.phase]} is **{ph.status}**: {ph.reason}."
                          + (f" *How to get this next time:* {ph.hint}" if ph.hint else ""))
            if ph.pending_ms is not None:
                md.append(f"- {t.request_id} {PHASE_LABEL[ph.phase]}: {trouble.pending_text(ph.pending_ms)}.")
            if ph.disagreement:
                md.append(f"- {t.request_id} {PHASE_LABEL[ph.phase]}: {ph.disagreement}.")
            if ph.failure:
                md.append(f"- {t.request_id} {PHASE_LABEL[ph.phase]}: **{ph.failure}** (" + (
                    "the time is a real measurement; " if ph.status == "observed" else "") + "the step did not succeed).")
        md += [f"- {t.request_id}: {x}" for x in trouble.opened_lines(t)]
        if trouble.http_error(t):
            md.append(f"- {t.request_id}: {trouble.http_error_text(trouble.http_error(t), t.proxied)}")
        notes = sorted({e.correlation for e in t.events if e.correlation})
        for n in notes:
            md.append(f"- {t.request_id}: joined by inference: {n}.")
    if a.network:
        md += ["", "## Is the internet itself weak?", ""] + ["- " + x for x in _network_lines(a)]
    md += ["", "## Data quality", "",
           f"- Duplicates ignored: {len(a.duplicates)}"
           + "".join(f" (`{d['source']}` repeats `{d['kept']}`)" for d in a.duplicates),
           f"- Events that arrived out of timestamp order in their source file: {a.out_of_order} "
           "(timelines are always ordered by timestamp)",
           f"- Rejected lines: {len(a.rejects)}"]
    for c in a.clock_offsets:
        md.append(f"- Clock offset: `{c['observer']}` is {c['median_ms']:+.1f} ms relative to "
                  f"`{c['reference']}` (median of {c['samples']} shared edges, range "
                  f"{c['min_ms']:+.1f} to {c['max_ms']:+.1f} ms). Durations are measured within one "
                  "source, so this only affects how rows from different sources interleave.")
    for obs, text in a.caveats:
        md.append(f"- Evidence caveat (`{obs}`): {text}")
    md.append("")
    md += ["## Evidence", ""]
    for t in a.requests:
        md += [f"### {t.request_id}", "", f"Program: {programs.sentence(t)}", "", "| offset | timestamp | event | joined via | source | observer |",
               "|---:|---|---|---|---|---|"]
        for e in t.events:
            off = (e.ts_us - t.first_us) / 1000.0
            ooo = " (out of order)" if e.out_of_order else ""
            md.append(f"| +{off:.1f} ms | {e.ts} | {e.phase} {e.edge} | {e.join_key} | "
                      f"`{e.source}`{ooo} | {e.observer} |")
        md.append("")
    return "\n".join(md)


def render_json(a: Analysis) -> str:
    def ev(e):
        return {"ts": e.ts, "phase": e.phase, "edge": e.edge, "request_id": e.request_id,
                "conn_id": e.conn_id, "host": e.host, "join_key": e.join_key,
                "source": e.source, "out_of_order": e.out_of_order, "observer": e.observer,
                "correlation": e.correlation, "raw": e.raw}
    repeated = [{"kind": g.kind, "host": g.host, "server": g.server, "count": g.count, "first": format_us(g.first_us),
                 "last": format_us(g.last_us), "opened_in_between": g.opened,
                 "request_ids": [t.request_id for t in g.requests]} for g in failures.groups(a)]
    answer = gui.simple_answer(a)
    doc = {
        "answer": {k: answer[k] for k in ("headline", "lines", "phase", "host", "ms", "request")},
        "scope": {"branch": a.branch, "service": a.service, "since": a.since, "until": a.until},
        "thresholds_ms": a.thresholds,
        "requests": [{
            "request_id": t.request_id,
            "finding": t.finding,
            "program": t.program,
            **({} if t.program else {"program_unknown": dict(zip(("reason", "hint"), programs.why(t.program_note)))}),
            "delay_phase": t.delay_phase,
            **({"http_status": end.http_status} if (end := t.phases["transfer"].end) and end.http_status else {}),
            **({"opened": trouble.opened(t)} if trouble.opened(t) else {}),
            "phases": {p: {"status": ph.status, "duration_ms": ph.duration_ms, "slow": ph.slow,
                           "reason": ph.reason, "observer": ph.observer,
                           "inferred": ph.inferred, "disagreement": ph.disagreement,
                           **({"failure": ph.failure} if ph.failure else {}),
                           **({"pending_ms": ph.pending_ms} if ph.pending_ms is not None else {}),
                           **({"hint": ph.hint} if ph.hint else {}),
                           **({"split": waiting.as_json(ph.split)} if ph.split else {}),
                           "others": [{"observer": o.observer, "status": o.status,
                                       "duration_ms": o.duration_ms} for o in ph.others],
                           "start": ph.start.source if ph.start else None,
                           "end": ph.end.source if ph.end else None}
                       for p, ph in t.phases.items()},
            "composites": {n: {"status": c.status, "duration_ms": c.duration_ms, "slow": c.slow,
                               "observer": c.observer, "reason": c.reason,
                               "disagreement": c.disagreement} for n, c in t.composites.items()},
            "events": [ev(e) for e in t.events]} for t in a.requests],
        **({"repeated_failures": repeated} if repeated else {}),
        "unjoined": [{"event": ev(u.evidence), "reason": u.reason, "candidates": u.candidates}
                     for u in a.unjoined],
        "duplicates": a.duplicates,
        "rejects": a.rejects,
        "summary": summarize(a),
        **({"network": _network_json(a.network)} if a.network else {}),
        "out_of_order": a.out_of_order,
        "clock_offsets": a.clock_offsets,
        **({"caveats": [{"observer": o, "text": t} for o, t in a.caveats]} if a.caveats else {}),
        "claims": [{"ts": c.ts, "author": c.author, "text": c.text, "request_id": c.request_id,
                    "asserted_phase": c.asserted_phase, "source": c.source,
                    "assessment": c.assessment} for c in a.claims],
    }
    return json.dumps(doc, indent=2) + "\n"


def render_summary(a: Analysis) -> str:
    s = summarize(a)
    out = [f"Scope: {_scope(a)}", f"Requests: {s['requests']}",
           "Delay starts in: " + (", ".join(f"{PHASE_LABEL.get(k, k)} x{v}" for k, v in
                                            sorted(s["delay_starts"].items(), key=lambda kv: -kv[1])) or "-"),
           "", f"{'phase':<9} {'observed':>8} {'slow':>5} {'skipped':>8} {'unknown':>8} {'ambig':>6} "
               f"{'median':>9} {'p95':>9} {'max':>9}  slowest request"]
    for p, v in s["phases"].items():
        f = lambda x: "-" if x is None else f"{x:.1f}"
        out.append(f"{p:<9} {v['observed']:>8} {v['slow']:>5} {v['not performed']:>8} {v['unknown']:>8} "
                   f"{v['ambiguous']:>6} {f(v['median_ms']):>9} {f(v['p95_ms']):>9} {f(v['max_ms']):>9}  "
                   f"{v['max_request'] or '-'}")
    failed = {p: v["failed"] for p, v in s["phases"].items() if v.get("failed")}
    if failed:
        out.append("failed (reported as errors by the source, still counted as observed): "
                   + ", ".join(f"{p} {n}" for p, n in failed.items()))
    out += ["repeated: " + failures.sentence(g) for g in failures.groups(a)]
    out.append("(milliseconds; statistics use each request's headline value; unknown phases are counted, "
               "never filled in)")
    return "\n".join(out) + "\n"
