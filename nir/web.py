"""Local, offline web viewer: `python3 -m nir --db FILE serve` then open http://127.0.0.1:8765/

Binds to 127.0.0.1 by default and loads no external assets (its own CSS and JavaScript are in
nir/static/). Three things write: the "Add evidence" form (POST /upload), which hands the files to nir.ingest
(same as `nir add`), the example button (POST /example), and POST /delete (nir.saved). POST /check measures the
connection (nir.livecheck) and is the only thing that sends anything to the network. All need a per-run token
embedded in the page and refuse other origins; uploads over --max-upload-mb are refused. Every request must be
addressed to this computer (see _addressed_here), so a web page cannot read incidents through a DNS trick.
"""
from __future__ import annotations

import email.message
import email.parser
import email.policy
import hashlib
import http.client
import ipaddress
import json
import os
import secrets
import shutil
import socket
import sqlite3
import sys
import tempfile
import threading
import urllib.request
import webbrowser
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

from . import brand, compare, examples, failures, gui, i18n, importer, livecheck, netui, report, saved, savedui, store, ui, version, waiting
from .i18n import tr
from .schema import PHASES, lookup_failed
from .timeline import PHASE_LABEL, SHORT_LABEL, analyse, summarize

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
ASSETS = {"/static/app.css": "text/css; charset=utf-8", "/static/app.js": "text/javascript; charset=utf-8",
          "/static/icon.svg": "image/svg+xml"}
EXAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "fixtures", "incident-2026-12-10")
EXAMPLE_SCOPE = {"branch": "branch-north", "service": "payments-api"}

esc = ui.esc


def _scopes(db: str) -> list:
    conn = store.connect(db)
    try:
        return [tuple(r) for r in conn.execute(
            "SELECT branch, service, COUNT(*), MIN(ts), MAX(ts) FROM events "
            "GROUP BY branch, service ORDER BY branch, service")]
    finally:
        conn.close()


def _waterfall(t) -> str:
    """SVG waterfall: one row per (phase, source); unknown phases drawn as dashed outlines."""
    rows = []
    for p in PHASES:
        ph = t.phases[p]
        for r in [ph] + list(ph.others):
            rows.append((p, r))
    for name, c in t.composites.items():
        rows.insert(0, (name, c))
    t0, t1 = t.first_us, max(t.last_us, t.first_us + 1)
    width, left, rowh = 860, 190, 22
    scale = (width - left - 60) / (t1 - t0)
    out = [f'<svg width="{width}" height="{rowh * len(rows) + 24}" role="img" '
           f'class="waterfall" aria-label="waterfall for {esc(t.request_id)}">']
    for i, (p, r) in enumerate(rows):
        y = 4 + i * rowh
        src = r.observer if r.observer and r.observer != "default" else ""
        out.append(f'<text x="0" y="{y + 12}">{esc(SHORT_LABEL.get(p, p.upper()))}'
                   f'<tspan class="t2"> {esc(src[:22])}</tspan></text>')
        if r.status == "observed":
            x = left + (r.start.ts_us - t0) * scale
            w = max(2.0, (r.end.ts_us - r.start.ts_us) * scale)
            out.append(f'<rect x="{x:.1f}" y="{y + 2}" width="{w:.1f}" height="{rowh - 6}" rx="4" '
                       f'class="f-{ui.css(p)}" opacity="{1 if r is t.phases.get(p) or p in t.composites else 0.5}" '
                       f'data-tip="{r.duration_ms:.1f} ms" data-tip2="{esc(PHASE_LABEL[p])} {esc(src)}"></rect>')
            out.append(f'<text x="{x + w + 4:.1f}" y="{y + 12}" class="{"tslow" if r.slow else ""}">'
                       f'{r.duration_ms:.1f} ms</text>')
        else:
            label = {"not performed": "skipped", "not recorded": "not recorded"}.get(r.status, r.status)
            if r.status in ("unknown", "ambiguous"):
                out.append(f'<rect x="{left}" y="{y + 2}" width="{width - left - 60}" height="{rowh - 6}" '
                           f'class="miss"><title>{esc(r.reason)}</title></rect>')
            out.append(f'<text x="{left + 6}" y="{y + 12}">{esc(tr(label))}'
                       f'<tspan class="t2"> {esc((r.reason or "")[:80])}</tspan></text>')
    out.append(f'<text x="{left}" y="{rowh * len(rows) + 20}" class="t2">0 ms</text>')
    out.append(f'<text x="{width - 60}" y="{rowh * len(rows) + 20}" class="t2" text-anchor="end">'
               f'{(t1 - t0) / 1000:.0f} ms</text></svg>')
    return "".join(out)


UPLOAD_KINDS = ("Packet capture (pcap, pcapng), browser HAR, curl output, Sysmon export, k6, blackbox, Zeek logs, "
                "OpenTelemetry traces, a TLS key log, or a .zip of them")


def _upload_form(token: str, branch: str, service: str, scopes=()) -> str:
    branches = "".join(f"<option value='{esc(b)}'>" for b in sorted({sc[0] for sc in scopes}))
    services = "".join(f"<option value='{esc(v)}'>" for v in sorted({sc[1] for sc in scopes}))
    return f"""<form method="post" action="/upload" enctype="multipart/form-data" class="add busy">
      <input type="hidden" name="token" value="{esc(token)}">
      <label class="drop" id="drop">{ui.icon("upload")}<b>{tr('Drop your file here')}</b><span>{tr('or click to choose it')}</span>
        <span class="muted">{tr(UPLOAD_KINDS)}</span>
        <input type="file" name="files" id="files" multiple required>
        <span id="picked" data-label="{esc(tr('Chosen:'))}"></span></label>
      <label>{tr('Where was it recorded? (branch, a place)')}<input name="branch" required value="{esc(branch)}" placeholder="cairo-office" list="branches"></label>
      <label>{tr('Which service was slow?')}<input name="service" required value="{esc(service)}" placeholder="payments-api" list="services"></label>
      <label>{tr('Started at (only for curl or blackbox)')}<input name="started_at" placeholder="2026-12-10T09:00:00+02:00"></label>
      <datalist id="branches">{branches}</datalist><datalist id="services">{services}</datalist>
      <div class="go"><button class="btn">{tr('Find where the delay started')}</button>
      <span class="muted">{tr('Your file stays on this computer.')}</span></div></form>"""


def _welcome(token: str) -> str:
    """First visit: what this is, the drop zone, and an example to try."""
    example = ""
    if os.path.isdir(EXAMPLE):
        example = (f"<form method='post' action='/example' class='busy'><input type='hidden' name='token' value='{esc(token)}'>"
                   f"<p>{tr('No file yet?')} <button class='btn quiet'>{tr('Try the example incident')}</button> "
                   f"<span class='muted'>{tr('It is made-up data that ships with the project.')}</span></p></form>")
    cards = examples.cards(token)
    if cards:
        example = f"<h3>{tr('No file yet? Press the example that sounds like your problem')}</h3>{cards}{example.replace(tr('No file yet?'), tr('Or a whole incident with several requests:'))}"
    panels = [("1. Record", "Save the traffic while the problem happens, for example with Wireshark. "
                            "<a href='/learn#record'>How to record</a>"),
              ("2. Drop", "Drop the file above and say where it was recorded and which service was slow."),
              ("3. Read", "Get one plain sentence, then click any request to see its journey.")]
    return (f"<section class='intro'><h2>{tr('A request was slow. Where did the time go?')}</h2><p class='muted'>"
            + tr("Give {name} a recording of the traffic. It measures each step of every request and shows which one was "
                 "slow, with the exact packet or line that proves it.", name=esc(brand.NAME))
            + f"</p>{_upload_form(token, '', '')}{example}</section><div class='how'>"
            + "".join(f"<div class='panel'><b>{tr(head)}</b>{tr(text)}</div>" for head, text in panels) + "</div>")


def _simple_html(a, qs: str) -> str:
    """The simple view: one plain-English answer, the numbers at a glance, and a clickable chart."""
    ans = gui.simple_answer(a)
    h = [ui.hero(a, ans)]
    if a.requests:
        h.append(ui.tiles(a))
        h.append(ui.explorer(a, ans["request"]))
    h.append(netui.recording(a.network))
    h.append("<p class='muted'>" + tr("Measured times from your evidence; anything estimated says so. {name} does not guess a cause.",
                                      name=esc(brand.NAME))
             + f" <a href='/?{esc(qs)}&amp;view=details'>{tr('More details')}</a> · "
               f"<a href='/report.md?{esc(qs)}'>{tr('Report')}</a></p>")
    return "".join(h)


RECORD = [   # (title, what it is good for, HTML of the steps, warning)
    ("Packet capture", "Best choice: it sees the wire itself. Wireshark 5 or newer also writes down which program sent each packet.",
     "<ol><li>Open Wireshark and double-click the network you use (Wi-Fi or Ethernet).</li><li>Repeat the slow action.</li>"
     "<li>Press the red square, then File, Save As, and save a .pcapng file.</li></ol>",
     "A capture can contain private traffic. Record only networks you are allowed to, and do not share the file."),
    ("curl", "Good for testing one address.",
     "<p><code>curl -s -o out.txt -w \"%{json}\" https://example.com/ &gt; probe.json</code></p>",
     "In a .bat file write %%{json}. Fill in \"Started at\" when you add the file."),
    ("Browser HAR", "Good for a web page.",
     "<p>Developer tools (F12), Network, reload the page, then export as HAR.</p>",
     "Checked with HAR files written by Playwright with Chrome and by mitmproxy. A HAR can contain cookies: do not "
     "share it."),
]


def page_learn() -> str:
    h = [f"<section><h2>{tr('The five steps of a request')}</h2><p class='muted'>"
         + tr("Opening a page looks like one action, but the computer does these steps in order. A delay in any of them "
              "feels the same to you.") + "</p><div class='learn'>"]
    for p in PHASES:
        meaning = gui.plain(p)[1]
        h.append(f"<div class='p-{p}'><h3>{ui.icon(p)}<span>{ui.step_name(p)}</span></h3><p class='muted'>{esc(tr(PHASE_LABEL[p]))}</p>"
                 f"<p>{esc(meaning)}</p>{ui.who(p)}</div>")
    h.append(f"</div></section><section><h2>{tr('What the marks mean')}</h2>" + _marks_html() + "</section>")
    h.append(f"<section id='record'><h2>{tr('How to record a file')}</h2><div class='learn'>" + "".join(
        f"<div><h3>{tr(title)}</h3><p>{tr(good)}</p>{tr(how)}<p class='muted'>{tr(warn)}</p></div>"
        for title, good, how, warn in RECORD) + "</div></section>")
    return _wrap("".join(h))


def _marks_html() -> str:
    return "<dl class='marks'>" + "".join(f"<dt>{esc(tr(m))}</dt><dd>{esc(tr(txt))}</dd>" for m, txt in gui.MARKS) + "</dl>"


def _head(*names) -> str:
    return "<tr>" + "".join(f"<th>{esc(tr(n))}</th>" for n in names) + "</tr>"


def _shown(cell: str) -> str:
    """A result cell in the reader's language: words are translated, numbers stay as they are."""
    return tr(cell) if cell.isalpha() and cell != "FAIL" else cell


def _each(a, h: list, one, before: str = "", after: str = "") -> None:
    """Call one(t), which appends to h, for every request. Repeated failures to one server fold into a single
    line that opens; `before` and `after` wrap that line. A fold with nothing in it is left out."""
    for item in failures.arrange(a):
        if not isinstance(item, failures.Group):
            one(item)
            continue
        at = len(h)
        for t in item.requests:
            one(t)
        if len(h) > at:
            h.insert(at, f"{before}<details class='same'><summary>{esc(failures.sentence(item))}</summary>")
            h.append(f"</details>{after}")


def _explained_html(a) -> str:
    """Details view: every phase in plain words with the file and line (and packet) behind it."""
    h = ["<section><h2>" + tr("Each request, step by step") + "</h2>"]
    def one(t):
        h.append(f"<details class='req' {'open' if t is a.requests[0] else ''}><summary>{esc(t.request_id)}</summary>{ui.program(t)}"
                 f"<div class='tablewrap'><table>{_head('step', 'result', 'what it means', 'where the number came from')}")
        for p in PHASES:
            ph = t.phases[p]
            name, meaning = gui.plain(p)
            res = esc(_shown(ph.display()))
            if ph.split:
                meaning += " " + waiting.headline(ph.split)
            if ph.status == "observed":
                src = (f"{tr('start:')} <code>{esc(ph.start.ref)}</code> {esc(ph.start.detail or '')}<br>"
                       f"{tr('end:')} <code>{esc(ph.end.ref)}</code> {esc(ph.end.detail or '')}")
            else:
                src = esc(ph.failure or ph.reason or "") + (f"<br><span class='muted'>{tr('How to get this next time:')} {esc(ph.hint)}</span>"
                                              if ph.hint and not ph.failure else "")
            cls = "slowv" if ph.slow or ph.failure else ("unknownv" if ph.status in ("unknown", "ambiguous") else "")
            h.append(f"<tr><td>{esc(name)}<br><span class='muted'>{esc(tr(PHASE_LABEL[p]))}</span></td>"
                     f"<td class='{cls}'>{res}</td><td>{esc(meaning)}</td><td>{src}</td></tr>")
        h.append("</table></div></details>")
    _each(a, h, one)
    h.append(f"</section><section><h2>{tr('What the marks mean')}</h2>" + _marks_html() + "<p class='muted'>"
             + tr("Every number is the time between two moments in your evidence; the file and line (and packet frame "
                  "number for captures) of both moments are shown above.") + "</p></section>")
    return "".join(h)


def page_upload_result(items, branch: str, service: str, db: str = "") -> str:
    rows = []
    for it in items:
        if it.error:
            status = f"<span class='err'>{esc(it.error)}</span>"
        elif it.kind in ("keylog", "sidecar", "ignored"):
            status = f"<span class='muted'>{esc(it.note)}</span>"
        else:
            status = ("<span class='ok'>" + tr("{events} events, {claims} claims", events=it.events, claims=it.claims) + "</span>, "
                      + tr("{duplicates} duplicates ignored, {rejects} rejected", duplicates=it.duplicates,
                           rejects=it.rejects) + (f"<br><span class='muted'>{esc(it.note)}</span>" if it.note else ""))
            for m in it.reject_messages[:20]:
                status += f"<br><span class='err'>{tr('rejected')} {esc(m)}</span>"
        rows.append(f"<tr><td><code>{esc(it.name)}</code></td><td>{esc(it.kind or '?')}</td><td>{status}</td></tr>")
    qs = urlencode({"branch": branch, "service": service})
    answer = ""
    if db and any(not it.error for it in items):
        try:
            with closing(store.connect(db)) as conn:
                answer = _simple_html(analyse(conn, branch, service, keep_raw=False), qs)
        except ValueError as exc:
            answer = f"<section class='amb'>{tr('Could not analyse:')} {esc(exc)}</section>"
    ok = sum(1 for it in items if not it.error)
    return _wrap(answer + f"<section><details {'open' if not answer or any(it.error or it.kind == 'pcap' and not it.events for it in items) else ''}><summary>"
                 + tr("Files read: {ok} of {n}", ok=ok, n=len(items))
                 + f"</summary><div class='tablewrap'><table>{_head('file', 'detected as', 'result')}"
                 f"{''.join(rows)}</table></div></details><p><a href='/?{esc(qs)}'>"
                 + tr("Open {scope}", scope=f"{esc(branch)} / {esc(service)}")
                 + f"</a> · <a href='/'>{tr('Add another file')}</a></p></section>")


def page_index(db: str, q: dict, token: str = "") -> str:
    scopes = _scopes(db)
    if not scopes:
        return _wrap(_welcome(token) if token else
                     "<section>" + tr("No events imported yet. Run <code>nir --db FILE add ...</code>.") + "</section>")
    branch = q.get("branch") or scopes[0][0]
    service = q.get("service") or scopes[0][1]
    since, until = q.get("since", ""), q.get("until", "")
    opts = "".join(
        f'<option value="{esc(json.dumps([b, s]))}" {"selected" if (b, s) == (branch, service) else ""}>'
        f'{esc(b)} / {esc(s)} · {esc(lo[:16].replace("T", " "))}</option>'
        for b, s, n, lo, hi in scopes)
    if (branch, service) not in {(sc[0], sc[1]) for sc in scopes}:
        opts = f'<option value="{esc(json.dumps([branch, service]))}" selected>{esc(branch)} / {esc(service)} ({tr("nothing recorded")})</option>' + opts
    times = f"""<details {"open" if since or until else ""}><summary>{tr('Only a time window')}</summary><div class="scope">
      <label>{tr('From')}<input name="since" value="{esc(since)}" placeholder="2026-12-10T08:55:00Z"></label>
      <label>{tr('Until')}<input name="until" value="{esc(until)}" placeholder="2026-12-10T09:10:00Z"></label>
      <button class="btn quiet">{tr('Apply')}</button></div></details>"""
    view = "<input type='hidden' name='view' value='details'>" if q.get("view") == "details" else ""
    body = [f"""<section class="picker"><form method="get" action="/" class="scope">
      <label>{tr('Incident (place / service)')}<select id="scope">{opts}</select></label>
      <input type="hidden" name="branch" value="{esc(branch)}"><input type="hidden" name="service" value="{esc(service)}">{view}
      {times}</form>""",
            f"<details class='adder'><summary>{tr('Add another file')}</summary>{_upload_form(token, branch, service, scopes)}"
            f"<p><a href='/examples'>{tr('Or open a ready example')}</a></p></details>"
            if token else "", "</section>"]
    try:
        with closing(store.connect(db)) as conn:
            a = analyse(conn, branch, service, since or None, until or None, keep_raw=False)
    except ValueError as exc:
        body.append(f"<section class='amb'>{tr('Bad input:')} {esc(exc)}</section>")
        return _wrap("".join(body))
    qs = urlencode({k: v for k, v in (("branch", branch), ("service", service), ("since", since),
                                     ("until", until)) if v})
    details = q.get("view") == "details"
    body.append(f"<nav class='tabs' aria-label='{esc(tr('View'))}'><a href='/?{esc(qs)}' class='{'' if details else 'on'}'>"
                f"{tr('Simple')}</a><a href='/?{esc(qs)}&amp;view=details' class='{'on' if details else ''}'>{tr('More details')}</a>"
                f"<span class='right'><button type='button' id='print'>{tr('Print or save as PDF')}</button> · <a href='/report.md?{esc(qs)}'>{tr('Report')}</a> · <a href='/api/timeline?{esc(qs)}'>JSON</a>"
                "</span></nav>")
    if details:
        body.append(_explained_html(a) if a.requests else "")
        body.append(_analysis_html(a, qs))
    else:
        body.append(_simple_html(a, qs))
    return _wrap("".join(body))


def _analysis_html(a, qs: str) -> str:
    h = [f"<section><h2>{tr('Where did the delay start?')}</h2>"]
    if not a.requests:
        h.append(f"<p class='muted'>{tr('No requests in this scope.')}</p>")
    _each(a, h, lambda t: h.append(f"<p class='finding'><b>{esc(t.request_id)}</b>: {esc(t.finding)}</p>"))
    h.append(f"<p class='muted'>{tr('Observed durations only; no root cause is claimed.')} "
             f"<a href='/report.md?{qs}'>{tr('Markdown report')}</a> · <a href='/api/timeline?{qs}'>JSON</a></p></section>")
    sm = summarize(a)
    h.append(f"<section><h2>{tr('Across all requests')}</h2><p>{tr('Delay starts in:')} " + esc(", ".join(
        f"{tr(PHASE_LABEL.get(k, k))} ({v})" for k, v in sorted(sm["delay_starts"].items(), key=lambda kv: -kv[1])))
        + "</p><div class='tablewrap'><table>" + _head("phase", "observed", "slow", "skipped", "unknown", "ambiguous",
                                                       "median ms", "p95 ms", "max ms", "slowest"))
    for p, v in sm["phases"].items():
        f = lambda x: "-" if x is None else f"{x:.1f}"
        h.append(f"<tr><td>{esc(p)}</td><td>{v['observed']}</td><td class='{'slowv' if v['slow'] else ''}'>{v['slow']}</td>"
                 f"<td>{v['not performed']}</td><td class='{'unknownv' if v['unknown'] else ''}'>{v['unknown']}</td>"
                 f"<td>{v['ambiguous']}</td><td>{f(v['median_ms'])}</td><td>{f(v['p95_ms'])}</td>"
                 f"<td>{f(v['max_ms'])}</td><td>{esc(v['max_request'] or '-')}</td></tr>")
    h.append("</table></div></section>")
    h.append(f"<section><h2>{tr('Phase durations')}</h2><div class='tablewrap'><table><tr><th>{tr('request')}</th>"
             + "".join(f"<th>{esc(SHORT_LABEL[p])}</th>" for p in PHASES) + f"<th>{tr('delay starts in')}</th></tr>")
    for t in a.requests:
        cells = []
        for p, txt in zip(PHASES, report._cells(t)):
            ph = t.phases[p]
            cls = "slowv" if txt.endswith("*") else ("unknownv" if txt in ("unknown", "ambiguous") or ph.failure else "")
            tip = ph.failure or ph.reason or ph.disagreement or (f"{tr('source:')} {ph.observer}" if ph.observer else "")
            if ph.hint:
                tip += f" | {tr('How to get this next time:')} {ph.hint}"
            cells.append(f"<td class='{cls}' title='{esc(tip)}'>{esc(_shown(txt))}</td>")
        h.append(f"<tr><td>{esc(t.request_id)}</td>{''.join(cells)}"
                 f"<td>{esc(tr(PHASE_LABEL[t.delay_phase])) if t.delay_phase else '<span class=muted>' + tr('none observed') + '</span>'}</td></tr>")
    h.append("</table></div><p class='legend'>" + "".join(
        f"<span><i class='sw b-{p}'></i>{esc(tr(PHASE_LABEL[p]))} <bdi>&gt; {a.thresholds[p]:.0f} ms</bdi></span>"
        for p in PHASES) + "</p><p class='muted'>" + tr(
        "~ joined by inference · ! sources disagree · skipped = phase did not happen · - = no source records it · "
        "unknown = evidence missing (never estimated)") + "</p></section>")
    def evidence(t):
        rows = tr("{n} evidence rows", n=len(t.events))
        h.append(f"<section><h2>{esc(t.request_id)}</h2><div class='wf'>{_waterfall(t)}</div>"
                 f"<details><summary>{rows}</summary><div class='tablewrap'><table>"
                 + _head("offset", "timestamp", "event", "source", "joined via", "detail"))
        for e in t.events:
            off = (e.ts_us - t.first_us) / 1000
            h.append(f"<tr><td><bdi>+{off:.1f} ms</bdi></td><td><code>{esc(e.ts)}</code></td><td>{esc(e.phase)} {esc(e.edge)}</td>"
                     f"<td><code>{esc(e.source)}</code> <span class='tag'>{esc(e.observer)}</span>"
                     f"{' <span class=amb>' + tr('out of order') + '</span>' if e.out_of_order else ''}</td>"
                     f"<td>{esc(e.join_key)}{'<br><span class=muted>' + esc(e.correlation) + '</span>' if e.correlation else ''}</td>"
                     f"<td>{esc(e.detail)}</td></tr>")
        h.append("</table></div></details></section>")
    _each(a, h, evidence, "<section>", "</section>")
    h.append(f"<section><h2>{tr('Ambiguities and data quality')}</h2><ul>")
    for u in a.unjoined:
        e = u.evidence
        failed = f" ({esc(lookup_failed(e.failure))})" if e.failure else ""
        h.append(f"<li><b>{tr('Not joined')}</b>: <code>{esc(e.source)}</code> {esc(e.phase)} {esc(e.edge)} "
                 f"<bdi>{esc(e.ts)}</bdi>: {esc(u.reason)}{failed}. "
                 + tr("Candidates (hint only): {requests}.", requests=esc(", ".join(u.candidates) or tr("none")))
                 + f" <span class='muted'>{tr('How to join it next time:')} {esc(u.hint)}</span></li>")
    def unclear(t):
        for ph in list(t.phases.values()) + list(t.composites.values()):
            if ph.status in ("unknown", "ambiguous") and ph.hint:
                h.append("<li><b>" + tr("{request}: {phase} is {status}", request=esc(t.request_id),
                                        phase=esc(tr(PHASE_LABEL[ph.phase])), status=esc(tr(ph.status)))
                         + f"</b>: {esc(ph.reason)}. <span class='muted'>{tr('How to get this next time:')} "
                           f"{esc(ph.hint)}</span></li>")
    _each(a, h, unclear, "<li>", "</li>")
    for d in a.duplicates:
        h.append("<li>" + tr("Duplicate ignored: {source} repeats {kept}", source=f"<code>{esc(d['source'])}</code>",
                             kept=f"<code>{esc(d['kept'])}</code>")
                 + (f" ({esc(d['detail'])})" if d.get("detail") else "") + "</li>")
    for c in a.clock_offsets:
        h.append("<li>" + tr("Clock offset: {observer} is {ms} vs {reference} ({n} shared edges). Durations are unaffected.",
                             observer=esc(c["observer"]), ms=f"{c['median_ms']:+.1f} ms", reference=esc(c["reference"]),
                             n=c["samples"]) + "</li>")
    for obs, text in a.caveats:
        h.append(f"<li><b>{tr('Evidence caveat')}</b> ({esc(obs)}): {esc(text)}</li>")
    h.append(f"<li>{tr('Events that arrived out of order:')} {a.out_of_order}</li>"
             f"<li>{tr('Rejected lines:')} {len(a.rejects)}</li></ul></section>")
    if a.claims:
        h.append(f"<section><h2>{tr('Claims (not evidence)')}</h2><ul>")
        for c in a.claims:
            h.append(f"<li><b>{esc(c.author)}</b> <bdi>{esc(c.ts)}</bdi>: “{esc(c.text)}”<br>"
                     f"<span class='muted'>{esc(c.assessment)}</span></li>")
        h.append("</ul></section>")
    return "".join(h)


def _side_options(days: list, chosen) -> str:
    out = []
    for d in days:
        out.append(f"<option value='{esc(json.dumps(d[:3]))}' {'selected' if tuple(d[:3]) == chosen else ''}>"
                   f"{esc(d[2])} · {esc(d[0])} / {esc(d[1])}</option>")
    return "".join(out)


def _side(text: str | None, days: list) -> tuple | None:
    """The (branch, service, day) a compare box sent; ValueError for anything not in the list."""
    if not text:
        return None
    for d in days:
        if text == json.dumps(d[:3]):
            return tuple(d[:3])
    raise ValueError("unknown day to compare")


def page_compare(db: str, q: dict) -> str:
    """Two days side by side: the median time of every step, and which step grew most."""
    with closing(store.connect(db)) as conn:
        days = compare.days(conn)
        good, slow = _side(q.get("good"), days), _side(q.get("slow"), days)
        if len(days) > 1:
            first_good, first_slow = compare.suggest(days, slow)
            good, slow = good or first_good, slow or first_slow
        intro = (f"<section class='picker'><h2>{tr('Compare a good day with a slow one')}</h2><p class='muted'>"
                 + tr("If the same step was fast on the good day, you know what changed. Days are counted in UTC.") + "</p>")
        if len(days) < 2:
            return _wrap(intro + "<p>" + tr("You need recordings from two different days. Add the second one, then come "
                                            "back here.") + f"</p><p><a class='btn' href='/'>{tr('Add another file')}</a></p></section>")
        form = (f"<form method='get' action='/compare' class='scope two-days'>"
                f"<label>{tr('Good day')}<select name='good'>{_side_options(days, good)}</select></label>"
                f"<label>{tr('Slow day')}<select name='slow'>{_side_options(days, slow)}</select></label>"
                f"<button class='btn'>{tr('Compare')}</button></form></section>")
        if good == slow:
            return _wrap(intro + form + f"<section class='amb'>{tr('Choose two different days.')}</section>")
        return _wrap(intro + form + ui.comparison(compare.compare(conn, good, slow)))


def _wrap(body: str) -> str:
    name, tag = esc(brand.NAME), esc(tr(brand.TAGLINE))
    stripe = "".join(f"<i class='b-{p}'></i>" for p in PHASES)
    lang, other = i18n.current(), "en" if i18n.current() == "ar" else "ar"
    theme = esc(tr("Switch light or dark colours"))
    return (f"<!doctype html><html lang='{lang}' dir='{i18n.direction()}'><head><meta charset='utf-8'>"
            f"<title>{name}: {tag.lower()}</title><meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<link rel='icon' type='image/svg+xml' href='/static/icon.svg'><link rel='stylesheet' href='/static/app.css'><script src='/static/app.js'></script></head><body>"
            f"<header class='top'><div class='in'><a class='home' href='/'>{ui.LOGO}<div><h1>{name}</h1><small>{tag}</small>"
            f"</div></a><nav><a href='/'>{tr('Incidents')}</a><a href='/compare'>{tr('Compare')}</a>"
            f"<a href='/check'>{tr('Check internet')}</a><a href='/data'>{tr('Saved data')}</a><a href='/learn'>{tr('Learn')}</a>"
            f"<a id='lang' lang='{other}' href='{esc(i18n.switch_url(other))}'>{i18n.LANGUAGES[other]}</a>"
            f"<button type='button' id='theme' aria-label='{theme}' title='{theme}'>{ui.icon('theme')}"
            f"</button></nav></div></header><div class='stripe' aria-hidden='true'>{stripe}</div><main>{body}</main>"
            "<footer>" + tr("{name} runs only on this computer. Nothing you add is sent to the internet. Only the button \"Check my "
                            "internet now\" contacts other addresses, when you press it.", name=name)
            + f"<br>{tr('Version')} <bdi>{esc(version.LABEL)}</bdi></footer><div id='busy' role='status' hidden><div><div class='arc'>{stripe}</div>"
            f"<h2>{tr('Measuring every step')}</h2><p>{tr('Large captures can take a few minutes. Keep this page open.')}"
            "</p></div></div></body></html>")


def page_message(title: str, text: str) -> str:
    return _wrap(f"<section><h2>{esc(title)}</h2><p>{esc(text)}</p><p><a class='btn' href='/'>{tr('Back')}</a></p></section>")


def read_multipart(ctype: str, stream, length: int, folder: str) -> tuple[dict, list]:
    """Read a multipart/form-data body of `length` bytes. Files go straight to `folder`, a piece at
    a time, so a capture of a gigabyte is never held in memory. Returns (fields, [(filename, path)])."""
    from .ingest import safe_name
    head = email.message.Message()
    head["Content-Type"] = ctype
    boundary = head.get_param("boundary")
    if head.get_content_type() != "multipart/form-data" or not boundary:
        raise ValueError("expected multipart/form-data")
    mark = b"\r\n--" + str(boundary).encode("latin-1")
    buf, left = b"\r\n", length     # the first boundary has no line end before it

    def more() -> None:
        nonlocal buf, left
        data = stream.read(min(left, 1 << 20))
        if not data:
            raise ValueError("the upload stopped before its end")
        buf, left = buf + data, left - len(data)

    def until(end: bytes, write) -> None:
        """Pass everything before `end` to `write`, and drop `end`."""
        nonlocal buf
        while (at := buf.find(end)) < 0:
            keep = len(end) - 1
            write(buf[:-keep])
            buf = buf[-keep:]
            more()
        write(buf[:at])
        buf = buf[at + len(end):]

    fields, files = {}, []
    until(mark, lambda data: None)
    while True:
        while len(buf) < 2:
            more()
        if buf[:2] == b"--":
            while left:      # what follows the last boundary is not used
                buf = b""
                more()
            return fields, files
        raw: list = []
        until(b"\r\n\r\n", raw.append)
        part = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(b"".join(raw).lstrip(b"\r\n") + b"\r\n\r\n")
        name, filename = part.get_param("name", header="content-disposition"), part.get_filename()
        if filename:
            path = os.path.join(folder, f"{len(files)}-{safe_name(filename)}")
            with open(path, "wb") as fh:
                until(mark, fh.write)
            files.append((filename, path))
        else:
            value: list = []
            until(mark, value.append)
            if name and filename is None:
                fields[name] = b"".join(value).decode("utf-8", "replace").strip()


# Pages with a language switch; ?lang= only redirects inside this list.
PAGES = ("/", "/learn", "/compare", "/check", "/data", "/examples")


def _addressed_here(host: str | None, bound: str = "") -> bool:
    """True if the Host header names this computer: an IP address, localhost, or the name given with --host.

    A web site can point its own name at 127.0.0.1 (DNS rebinding); the browser then treats this viewer as part
    of that site and lets it read every page. Such a request still carries the site's name, so it is refused."""
    if not host:   # not a browser: they always send it
        return True
    name = (urlparse("//" + host).hostname or "").rstrip(".")
    try:
        ipaddress.ip_address(name.partition("%")[0])
        return True
    except ValueError:
        return name in {"localhost", bound.lower(), *([] if bound in ("", "127.0.0.1", "::1", "localhost") else [socket.gethostname().lower()])}


def make_handler(db: str, token: str = "", max_upload: int = 2 << 30, host: str = ""):
    checking = threading.Lock()   # two checks at once would disturb each other's times

    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, ctype, body: str):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; "
                             "script-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _no_database(self, exc):
            return self._refuse(500, tr("The saved data could not be read"), tr(
                "The file {file} is damaged, locked by another program, or not a {name} database: {error}. Close other copies of "
                "{name} and try again, or start with another file.", file=os.path.abspath(db), name=brand.NAME, error=exc))

        def _refuse(self, code, title, text):
            return self._send(code, "text/html; charset=utf-8", page_message(title, text))

        def _switch(self, lang, path, q):
            """Remember the language in a cookie, then show the same page without ?lang= in its address."""
            self.send_response(303)
            self.send_header("Location", path + ("?" + urlencode(q) if q else ""))
            self.send_header("Set-Cookie", f"nir_lang={lang}; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _read_language(self, path="/", q=None):
            i18n.use(i18n.choose(self.headers.get("Cookie"), self.headers.get("Accept-Language")), path, q)

        def _elsewhere(self) -> bool:
            """Refuse a request that was sent to another name than this computer's."""
            try:
                if _addressed_here(self.headers.get("Host"), host):
                    return False
            except ValueError:   # not a readable host at all
                pass
            self.close_connection = True
            self._send(421, "text/plain; charset=utf-8", "This viewer answers only on its own address, for example "
                       "http://127.0.0.1:8765/\n")
            return True

        def do_GET(self):
            if self._elsewhere():
                return None
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if q.get("lang") in i18n.LANGUAGES and u.path in PAGES:
                return self._switch(q.pop("lang"), u.path, q)
            self._read_language(u.path if u.path in PAGES else "/", q if u.path in PAGES else {})
            try:
                if u.path == "/":
                    return self._send(200, "text/html; charset=utf-8", page_index(db, q, token))
                if u.path == "/learn":
                    return self._send(200, "text/html; charset=utf-8", page_learn())
                if u.path == "/compare":
                    return self._send(200, "text/html; charset=utf-8", page_compare(db, q))
                if u.path == "/check":
                    return self._send(200, "text/html; charset=utf-8", _wrap(netui.check_page(token)))
                if u.path == "/examples":
                    return self._send(200, "text/html; charset=utf-8", _wrap(examples.page(token)))
                if u.path == "/data":
                    with closing(store.connect(db)) as conn:
                        return self._send(200, "text/html; charset=utf-8", _wrap(savedui.page(conn, db, token)))
                if u.path in ASSETS:
                    with open(os.path.join(STATIC, os.path.basename(u.path)), encoding="utf-8") as fh:
                        return self._send(200, ASSETS[u.path], fh.read())
                if u.path in ("/api/timeline", "/report.md"):
                    if not q.get("branch") or not q.get("service"):
                        return self._send(400, "text/plain", "branch and service are required\n")
                    i18n.use("en")   # the report and the JSON are for tools and other people: always English
                    with closing(store.connect(db)) as conn:
                        a = analyse(conn, q["branch"], q["service"], q.get("since"), q.get("until"))
                    if u.path == "/api/timeline":
                        return self._send(200, "application/json", report.render_json(a))
                    return self._send(200, "text/markdown; charset=utf-8", report.render_markdown(a))
                if u.path == "/healthz":
                    return self._send(200, "application/json", json.dumps(
                        {"ok": True, "app": "nir", "version": version.LABEL, "database": _database_id(db)}))
                return self._send(404, "text/plain", "not found\n")
            except ValueError as exc:
                return self._send(400, "text/plain", f"bad request: {exc}\n")
            except sqlite3.Error as exc:
                return self._no_database(exc)

        def do_POST(self):
            if self._elsewhere():
                return None
            u = urlparse(self.path)
            if u.path not in ("/upload", "/example", "/check", "/delete") or not token:
                return self._send(404, "text/plain", "not found\n")
            self._read_language({"/check": "/check", "/delete": "/data"}.get(u.path, "/"))
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc != self.headers.get("Host"):
                return self._refuse(403, tr("Refused"), tr("The request came from another site."))
            try:
                length = int(self.headers.get("Content-Length") or "")
            except ValueError:
                return self._send(411, "text/plain", "Content-Length required\n")
            if length > max_upload:
                if length <= 4 * max_upload:  # drain it so the browser can show the message
                    left = length
                    while left > 0:
                        chunk = self.rfile.read(min(left, 1 << 20))
                        if not chunk:
                            break
                        left -= len(chunk)
                self.close_connection = True
                return self._refuse(413, tr("The file is too large"), tr(
                    "It is {size} and the limit is {limit}. Record a shorter capture, or start the viewer with a higher "
                    "--max-upload-mb.", size=f"{length / (1 << 20):,.0f} MB", limit=f"{max_upload >> 20} MB"))
            if u.path in ("/example", "/check", "/delete"):
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(max(0, min(length, 1 << 16))).decode("latin-1")).items()}
                sent = form.get("token", "")
                if not secrets.compare_digest(sent.encode(), token.encode()):
                    return self._refuse(403, tr("Please try again"), tr("Reload the page and press the button again."))
                if u.path == "/check":
                    if not checking.acquire(blocking=False):
                        return self._refuse(409, tr("Please try again"), tr("A check is already running. Wait until it finishes."))
                    try:
                        result = livecheck.run()
                    finally:
                        checking.release()
                    return self._send(200, "text/html; charset=utf-8", _wrap(netui.check_result(result, token)))
                try:
                    return self._delete(form) if u.path == "/delete" else self._example(form.get("name", ""))
                except sqlite3.Error as exc:
                    return self._no_database(exc)
            tmp = tempfile.mkdtemp(prefix="nir-upload-")
            try:
                return self._add(tmp, length)
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

        def _add(self, tmp: str, length: int):
            try:
                fields, files = read_multipart(self.headers.get("Content-Type", ""), self.rfile, length, tmp)
            except (ValueError, OSError) as exc:
                self.close_connection = True
                return self._refuse(400, tr("The upload could not be read"), str(exc))
            if not secrets.compare_digest(fields.get("token", "").encode(), token.encode()):
                return self._refuse(403, tr("Please try again"), tr("Reload the page and add the file again."))
            branch, service = fields.get("branch", ""), fields.get("service", "")
            if not branch or not service or not files:
                return self._refuse(400, tr("Something is missing"), tr("Choose at least one file, and fill in the place and the service."))
            from . import ingest
            try:
                with closing(store.connect(db)) as conn:
                    items = ingest.add_files(conn, db, files, branch, service, fields.get("started_at") or None, move=True)
            except (ValueError, OSError) as exc:
                return self._refuse(400, tr("The file could not be added"), str(exc))
            except sqlite3.Error as exc:
                return self._no_database(exc)
            return self._send(200, "text/html; charset=utf-8", page_upload_result(items, branch, service, db))

        def _delete(self, form: dict):
            """Without `sure` this only asks; the page with the question holds the button that deletes."""
            with closing(store.connect(db)) as conn:
                if form.get("leftovers"):
                    left = saved.delete_leftovers(conn, db)[1]
                else:
                    question = savedui.confirm(conn, db, token, form.get("branch", ""), form.get("service", ""))
                    if not question:
                        return self._refuse(404, tr("Nothing to delete"), tr("This incident is not saved here any more."))
                    if not form.get("sure"):
                        return self._send(200, "text/html; charset=utf-8", _wrap(question))
                    left = saved.delete(conn, db, form["branch"], form["service"])[2]
                return self._send(200, "text/html; charset=utf-8", _wrap(savedui.result(left) + savedui.page(conn, db, token)))

        def _example(self, name: str):
            """Import made-up data that ships with the source tree, then show it: one ready example, or
            without a name the incident with several requests."""
            one = examples.path(name)
            if name and not one or not os.path.isdir(EXAMPLE):
                return self._refuse(404, tr("No example here"), tr("The example files are only in the project folder."))
            with closing(store.connect(db)) as conn:
                for path in [one] if one else [os.path.join(EXAMPLE, n) for n in sorted(os.listdir(EXAMPLE))]:
                    importer.import_file(conn, path)
            self.send_response(303)
            self.send_header("Location", "/?" + urlencode({"branch": examples.BRANCH, "service": name} if one else EXAMPLE_SCOPE))
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    return Handler


class ViewerServer(ThreadingHTTPServer):
    """Refuses a port that another program is already listening on.

    Python's HTTPServer sets SO_REUSEADDR. On Windows that lets a second program bind the same
    port as a running one, and the browser keeps reaching the old program (seen in the field: an
    unrelated program answered http://127.0.0.1:8765 while nir printed that it was serving).
    SO_EXCLUSIVEADDRUSE makes Windows report the conflict instead.
    """
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _database_id(db: str) -> str:
    """Tells two databases apart without showing anyone on this computer where the file is."""
    return hashlib.sha256(os.path.normcase(os.path.abspath(db)).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def already_open(db: str, port: int = 8765, tries: int = 20) -> tuple:
    """(address, version) of a viewer of the same database that is already running here, or ("", "")."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # never through a proxy
    for p in range(port, port + max(1, tries)):
        try:
            with socket.create_connection(("127.0.0.1", p), timeout=0.5):
                pass
        except OSError:   # a free port: a viewer would have taken it, so there is nothing further up
            break
        try:
            with opener.open(f"http://127.0.0.1:{p}/healthz", timeout=1) as answer:
                about = json.loads(answer.read(4096))
        except (OSError, ValueError, http.client.HTTPException):
            continue
        if isinstance(about, dict) and about.get("app") == "nir" and about.get("database") == _database_id(db):
            return f"http://127.0.0.1:{p}/", str(about.get("version"))
    return "", ""


def bind(db: str, host: str = "127.0.0.1", port: int = 8765, max_upload_mb: int = 200,
         tries: int = 20) -> ViewerServer:
    """Bind the viewer on `port`, or on the next free port up to `tries` ports above it."""
    handler = make_handler(db, secrets.token_urlsafe(16), max_upload_mb << 20, host)
    last = None
    for p in range(port, port + max(1, tries)):
        try:
            return ViewerServer((host, p), handler)
        except OSError as exc:  # port in use (or not allowed): try the next one
            last = exc
            if port == 0:
                break
    raise OSError(f"no free port in {port}-{port + max(1, tries) - 1} on {host}: {last}")


def serve(db: str, host: str = "127.0.0.1", port: int = 8765, max_upload_mb: int = 200,
          open_browser: bool = False, tries: int = 20) -> None:
    if open_browser and port:   # a second double-click on the icon shows the page that is already open
        url, running = already_open(db, port, tries)
        if url and running == version.LABEL:
            print(f"{brand.NAME} is already open on {url}", flush=True)
            webbrowser.open(url)
            return
        if url:
            print(f"An older {brand.NAME} (version {running}) is still running on {url}\n"
                  "Close its window: this new one opens on another address.", file=sys.stderr, flush=True)
    srv = bind(db, host, port, max_upload_mb, tries)
    real = srv.server_address[1]
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '') else host}:{real}/"
    if real != port:
        print(f"Port {port} is already used by another program, so nir uses port {real} instead.",
              file=sys.stderr, flush=True)
    print(f"{brand.NAME} is open on {url}  (database {os.path.abspath(db)}; Ctrl-C to stop)", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
