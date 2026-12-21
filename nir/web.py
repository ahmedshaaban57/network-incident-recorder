"""Local, offline web viewer: `python3 -m nir --db FILE serve` then open http://127.0.0.1:8765/

Binds to 127.0.0.1 by default and loads no external assets (its own CSS and JavaScript are in
nir/static/). Two things write: the "Add evidence" form (POST /upload), which hands the files to
nir.ingest (same as `nir add`), and the example button (POST /example). Both need a per-run token
embedded in the page and refuse other origins; uploads over --max-upload-mb are refused.
"""
from __future__ import annotations

import email.parser
import email.policy
import json
import os
import secrets
import shutil
import socket
import sys
import tempfile
import webbrowser
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

from . import brand, gui, importer, report, store, ui
from .schema import PHASES, lookup_failed
from .timeline import PHASE_LABEL, SHORT_LABEL, analyse, summarize

STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
ASSETS = {"/static/app.css": "text/css; charset=utf-8", "/static/app.js": "text/javascript; charset=utf-8"}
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
            out.append(f'<text x="{left + 6}" y="{y + 12}">{esc(label)}'
                       f'<tspan class="t2"> {esc((r.reason or "")[:80])}</tspan></text>')
    out.append(f'<text x="{left}" y="{rowh * len(rows) + 20}" class="t2">0 ms</text>')
    out.append(f'<text x="{width - 60}" y="{rowh * len(rows) + 20}" class="t2" text-anchor="end">'
               f'{(t1 - t0) / 1000:.0f} ms</text></svg>')
    return "".join(out)


def _upload_form(token: str, branch: str, service: str, scopes=()) -> str:
    branches = "".join(f"<option value='{esc(b)}'>" for b in sorted({sc[0] for sc in scopes}))
    services = "".join(f"<option value='{esc(v)}'>" for v in sorted({sc[1] for sc in scopes}))
    return f"""<form method="post" action="/upload" enctype="multipart/form-data" class="add busy">
      <input type="hidden" name="token" value="{esc(token)}">
      <label class="drop" id="drop">{ui.icon("upload")}<b>Drop your file here</b><span>or click to choose it</span>
        <span class="muted">Packet capture (pcap, pcapng), browser HAR, curl output, Sysmon export, k6, blackbox,
        Zeek logs, OpenTelemetry traces, a TLS key log, or a .zip of them</span>
        <input type="file" name="files" id="files" multiple required>
        <span id="picked"></span></label>
      <label>Where was it recorded? (branch, a place)<input name="branch" required value="{esc(branch)}" placeholder="cairo-office" list="branches"></label>
      <label>Which service was slow?<input name="service" required value="{esc(service)}" placeholder="payments-api" list="services"></label>
      <label>Started at (only for curl or blackbox)<input name="started_at" placeholder="2026-12-10T09:00:00+02:00"></label>
      <datalist id="branches">{branches}</datalist><datalist id="services">{services}</datalist>
      <div class="go"><button class="btn">Find where the delay started</button>
      <span class="muted">Your file stays on this computer.</span></div></form>"""


def _welcome(token: str) -> str:
    """First visit: what this is, the drop zone, and an example to try."""
    example = ""
    if os.path.isdir(EXAMPLE):
        example = (f"<form method='post' action='/example' class='busy'><input type='hidden' name='token' value='{esc(token)}'>"
                   "<p>No file yet? <button class='btn quiet'>Try the example incident</button> "
                   "<span class='muted'>It is made-up data that ships with the project.</span></p></form>")
    return (f"<section class='intro'><h2>A request was slow. Where did the time go?</h2>"
            f"<p class='muted'>Give {esc(brand.NAME)} a recording of the traffic. It measures each step of every request "
            "and shows which one was slow, with the exact packet or line that proves it.</p>"
            f"{_upload_form(token, '', '')}{example}</section>"
            "<div class='how'><div class='panel'><b>1. Record</b>Save the traffic while the problem happens, for example "
            "with Wireshark. <a href='/learn#record'>How to record</a></div><div class='panel'><b>2. Drop</b>Drop the file "
            "above and say where it was recorded and which service was slow.</div><div class='panel'><b>3. Read</b>Get one "
            "plain sentence, then click any request to see its journey.</div></div>")


def _simple_html(a, qs: str) -> str:
    """The simple view: one plain-English answer, the numbers at a glance, and a clickable chart."""
    ans = gui.simple_answer(a)
    h = [ui.hero(a, ans)]
    if a.requests:
        h.append(ui.tiles(a))
        h.append(ui.explorer(a, ans["request"]))
    h.append(f"<p class='muted'>Measured times only, from your evidence; {esc(brand.NAME)} does not guess a cause. "
             f"<a href='/?{esc(qs)}&amp;view=details'>More details</a> · <a href='/report.md?{esc(qs)}'>Report</a></p>")
    return "".join(h)


def page_learn() -> str:
    h = ["<section><h2>The five steps of a request</h2><p class='muted'>Opening a page looks like one action, but the "
         "computer does these steps in order. A delay in any of them feels the same to you.</p><div class='learn'>"]
    for p in PHASES:
        name, meaning = gui.PLAIN[p]
        h.append(f"<div class='p-{p}'><h3>{ui.icon(p)}{esc(name)}</h3><p class='muted'>{esc(PHASE_LABEL[p])}</p>"
                 f"<p>{esc(meaning)}</p></div>")
    h.append("</div></section><section><h2>What the marks mean</h2>" + _marks_html() + "</section>")
    h.append("<section id='record'><h2>How to record a file</h2><div class='learn'>"
             "<div><h3>Packet capture</h3><p>Best choice: it sees the wire itself.</p><ol><li>Open Wireshark and double-click "
             "the network you use (Wi-Fi or Ethernet).</li><li>Repeat the slow action.</li><li>Press the red square, then "
             "File, Save As, and save a .pcapng file.</li></ol><p class='muted'>A capture can contain private traffic. Record only "
             "networks you are allowed to, and do not share the file.</p></div>"
             "<div><h3>curl</h3><p>Good for testing one address.</p><p><code>curl -s -o out.txt -w \"%{json}\" "
             "https://example.com/ &gt; probe.json</code></p><p class='muted'>In a .bat file write %%{json}. Fill in "
             "\"Started at\" when you add the file.</p></div>"
             "<div><h3>Browser HAR</h3><p>Good for a web page.</p><p>Developer tools (F12), Network, reload the page, then "
             "export as HAR.</p><p class='muted'>Checked with HAR files written by Playwright with Chrome and by mitmproxy. "
             "A HAR can contain cookies: do not share it.</p></div></div></section>")
    return _wrap("".join(h))


def _marks_html() -> str:
    return "<dl class='marks'>" + "".join(f"<dt>{esc(m)}</dt><dd>{esc(txt)}</dd>" for m, txt in gui.MARKS) + "</dl>"


def _explained_html(a) -> str:
    """Details view: every phase in plain words with the file and line (and packet) behind it."""
    h = ["<section><h2>Each request, step by step</h2>"]
    for t in a.requests:
        h.append(f"<details class='req' {'open' if t is a.requests[0] else ''}><summary>{esc(t.request_id)}</summary>"
                 "<div class='tablewrap'><table><tr><th>step</th><th>result</th><th>what it means</th>"
                 "<th>where the number came from</th></tr>")
        for p in PHASES:
            ph = t.phases[p]
            name, meaning = gui.PLAIN[p]
            res = esc(ph.display()) if hasattr(ph, "display") else esc(ph.status)
            if ph.status == "observed":
                src = (f"start: <code>{esc(ph.start.ref)}</code> {esc(ph.start.detail or '')}<br>"
                       f"end: <code>{esc(ph.end.ref)}</code> {esc(ph.end.detail or '')}")
            else:
                src = esc(ph.reason or "") + (f"<br><span class='muted'>How to get this next time: {esc(ph.hint)}</span>"
                                              if ph.hint else "")
            cls = "slowv" if ph.slow or ph.failure else ("unknownv" if ph.status in ("unknown", "ambiguous") else "")
            h.append(f"<tr><td>{esc(name)}<br><span class='muted'>{esc(PHASE_LABEL[p])}</span></td>"
                     f"<td class='{cls}'>{res}</td><td>{esc(meaning)}</td><td>{src}</td></tr>")
        h.append("</table></div></details>")
    h.append("</section><section><h2>What the marks mean</h2>" + _marks_html() + "<p class='muted'>Every number is the time between two moments in your evidence; the file and "
             "line (and packet frame number for captures) of both moments are shown above.</p></section>")
    return "".join(h)


def page_upload_result(items, branch: str, service: str, db: str = "") -> str:
    rows = []
    for it in items:
        if it.error:
            status = f"<span class='err'>{esc(it.error)}</span>"
        elif it.kind in ("keylog", "sidecar", "ignored"):
            status = f"<span class='muted'>{esc(it.note)}</span>"
        else:
            status = (f"<span class='ok'>{it.events} events, {it.claims} claims</span>, {it.duplicates} duplicates "
                      f"ignored, {it.rejects} rejected" + (f"<br><span class='muted'>{esc(it.note)}</span>" if it.note else ""))
            for m in it.reject_messages[:20]:
                status += f"<br><span class='err'>rejected {esc(m)}</span>"
        rows.append(f"<tr><td><code>{esc(it.name)}</code></td><td>{esc(it.kind or '?')}</td><td>{status}</td></tr>")
    qs = urlencode({"branch": branch, "service": service})
    answer = ""
    if db and any(not it.error for it in items):
        try:
            with closing(store.connect(db)) as conn:
                answer = _simple_html(analyse(conn, branch, service), qs)
        except ValueError as exc:
            answer = f"<section class='amb'>Could not analyse: {esc(exc)}</section>"
    ok = sum(1 for it in items if not it.error)
    return _wrap(answer + f"<section><details {'open' if not answer else ''}><summary>Files read: {ok} of {len(items)}"
                 f"</summary><div class='tablewrap'><table><tr><th>file</th><th>detected as</th><th>result</th></tr>"
                 f"{''.join(rows)}</table></div></details><p><a href='/?{esc(qs)}'>Open {esc(branch)} / {esc(service)}</a>"
                 f" · <a href='/'>Add another file</a></p></section>")


def page_index(db: str, q: dict, token: str = "") -> str:
    scopes = _scopes(db)
    if not scopes:
        return _wrap(_welcome(token) if token else
                     "<section>No events imported yet. Run <code>nir --db FILE add ...</code>.</section>")
    branch = q.get("branch") or scopes[0][0]
    service = q.get("service") or scopes[0][1]
    since, until = q.get("since", ""), q.get("until", "")
    opts = "".join(
        f'<option value="{esc(json.dumps([b, s]))}" {"selected" if (b, s) == (branch, service) else ""}>'
        f'{esc(b)} / {esc(s)} ({n:,} events, {esc(lo[:16].replace("T", " "))})</option>'
        for b, s, n, lo, hi in scopes)
    if (branch, service) not in {(sc[0], sc[1]) for sc in scopes}:
        opts = f'<option value="{esc(json.dumps([branch, service]))}" selected>{esc(branch)} / {esc(service)} (nothing recorded)</option>' + opts
    times = f"""<details {"open" if since or until else ""}><summary>Only a time window</summary><div class="scope">
      <label>From<input name="since" value="{esc(since)}" placeholder="2026-12-10T08:55:00Z"></label>
      <label>Until<input name="until" value="{esc(until)}" placeholder="2026-12-10T09:10:00Z"></label>
      <button class="btn quiet">Apply</button></div></details>"""
    view = "<input type='hidden' name='view' value='details'>" if q.get("view") == "details" else ""
    body = [f"""<section class="picker"><form method="get" action="/" class="scope">
      <label>Incident (place / service)<select id="scope">{opts}</select></label>
      <input type="hidden" name="branch" value="{esc(branch)}"><input type="hidden" name="service" value="{esc(service)}">{view}
      {times}</form>""",
            f"<details class='adder'><summary>Add another file</summary>{_upload_form(token, branch, service, scopes)}</details>"
            if token else "", "</section>"]
    try:
        with closing(store.connect(db)) as conn:
            a = analyse(conn, branch, service, since or None, until or None)
    except ValueError as exc:
        body.append(f"<section class='amb'>Bad input: {esc(exc)}</section>")
        return _wrap("".join(body))
    qs = urlencode({k: v for k, v in (("branch", branch), ("service", service), ("since", since),
                                     ("until", until)) if v})
    details = q.get("view") == "details"
    body.append(f"<nav class='tabs' aria-label='View'><a href='/?{esc(qs)}' class='{'' if details else 'on'}'>"
                f"Simple</a><a href='/?{esc(qs)}&amp;view=details' class='{'on' if details else ''}'>More details</a>"
                f"<span class='right'><a href='/report.md?{esc(qs)}'>Report</a> · <a href='/api/timeline?{esc(qs)}'>JSON</a>"
                "</span></nav>")
    if details:
        body.append(_explained_html(a) if a.requests else "")
        body.append(_analysis_html(a, qs))
    else:
        body.append(_simple_html(a, qs))
    return _wrap("".join(body))


def _analysis_html(a, qs: str) -> str:
    h = ["<section><h2>Where did the delay start?</h2>"]
    if not a.requests:
        h.append("<p class='muted'>No requests in this scope.</p>")
    for t in a.requests:
        h.append(f"<p class='finding'><b>{esc(t.request_id)}</b>: {esc(t.finding)}</p>")
    h.append(f"<p class='muted'>Observed durations only; no root cause is claimed. "
             f"<a href='/report.md?{qs}'>Markdown report</a> · <a href='/api/timeline?{qs}'>JSON</a></p></section>")
    sm = summarize(a)
    h.append("<section><h2>Across all requests</h2><p>Delay starts in: " + esc(", ".join(
        f"{PHASE_LABEL.get(k, k)} ({v})" for k, v in sorted(sm["delay_starts"].items(), key=lambda kv: -kv[1])))
        + "</p><div class='tablewrap'><table><tr><th>phase</th><th>observed</th><th>slow</th><th>skipped</th><th>unknown</th>"
        "<th>ambiguous</th><th>median ms</th><th>p95 ms</th><th>max ms</th><th>slowest</th></tr>")
    for p, v in sm["phases"].items():
        f = lambda x: "-" if x is None else f"{x:.1f}"
        h.append(f"<tr><td>{esc(p)}</td><td>{v['observed']}</td><td class='{'slowv' if v['slow'] else ''}'>{v['slow']}</td>"
                 f"<td>{v['not performed']}</td><td class='{'unknownv' if v['unknown'] else ''}'>{v['unknown']}</td>"
                 f"<td>{v['ambiguous']}</td><td>{f(v['median_ms'])}</td><td>{f(v['p95_ms'])}</td>"
                 f"<td>{f(v['max_ms'])}</td><td>{esc(v['max_request'] or '-')}</td></tr>")
    h.append("</table></div></section>")
    h.append("<section><h2>Phase durations</h2><div class='tablewrap'><table><tr><th>request</th>"
             + "".join(f"<th>{esc(SHORT_LABEL[p])}</th>" for p in PHASES) + "<th>delay starts in</th></tr>")
    for t in a.requests:
        cells = []
        for p, txt in zip(PHASES, report._cells(t)):
            ph = t.phases[p]
            cls = "slowv" if txt.endswith("*") else ("unknownv" if txt in ("unknown", "ambiguous") or ph.failure else "")
            tip = ph.failure or ph.reason or ph.disagreement or (f"source: {ph.observer}" if ph.observer else "")
            if ph.hint:
                tip += f" | How to get this next time: {ph.hint}"
            cells.append(f"<td class='{cls}' title='{esc(tip)}'>{esc(txt)}</td>")
        h.append(f"<tr><td>{esc(t.request_id)}</td>{''.join(cells)}"
                 f"<td>{esc(PHASE_LABEL[t.delay_phase]) if t.delay_phase else '<span class=muted>none observed</span>'}</td></tr>")
    h.append("</table></div><p class='legend'>" + "".join(
        f"<span><i class='sw b-{p}'></i>{esc(PHASE_LABEL[p])} &gt; {a.thresholds[p]:.0f} ms</span>"
        for p in PHASES) + "</p><p class='muted'>~ joined by inference · ! sources disagree · skipped = phase did not happen · "
        "- = no source records it · unknown = evidence missing (never estimated)</p></section>")
    for t in a.requests:
        h.append(f"<section><h2>{esc(t.request_id)}</h2><div class='wf'>{_waterfall(t)}</div>"
                 f"<details><summary>{len(t.events)} evidence rows</summary><div class='tablewrap'><table>"
                 "<tr><th>offset</th><th>timestamp</th><th>event</th><th>source</th><th>joined via</th><th>detail</th></tr>")
        for e in t.events:
            off = (e.ts_us - t.first_us) / 1000
            h.append(f"<tr><td>+{off:.1f} ms</td><td><code>{esc(e.ts)}</code></td><td>{esc(e.phase)} {esc(e.edge)}</td>"
                     f"<td><code>{esc(e.source)}</code> <span class='tag'>{esc(e.observer)}</span>"
                     f"{' <span class=amb>out of order</span>' if e.out_of_order else ''}</td>"
                     f"<td>{esc(e.join_key)}{'<br><span class=muted>' + esc(e.correlation) + '</span>' if e.correlation else ''}</td>"
                     f"<td>{esc(e.detail)}</td></tr>")
        h.append("</table></div></details></section>")
    h.append("<section><h2>Ambiguities and data quality</h2><ul>")
    for u in a.unjoined:
        h.append(f"<li><b>Not joined</b>: <code>{esc(u.evidence.source)}</code> {esc(u.evidence.phase)} "
                 f"{esc(u.evidence.edge)} at {esc(u.evidence.ts)}: {esc(u.reason)}"
                 f"{' (' + esc(lookup_failed(u.evidence.failure)) + ')' if u.evidence.failure else ''}. Candidates (hint only): "
                 f"{esc(', '.join(u.candidates) or 'none')}. <span class='muted'>How to join it next time: "
                 f"{esc(u.hint)}</span></li>")
    for t in a.requests:
        for ph in list(t.phases.values()) + list(t.composites.values()):
            if ph.status in ("unknown", "ambiguous") and ph.hint:
                h.append(f"<li><b>{esc(t.request_id)} {esc(PHASE_LABEL[ph.phase])} is {esc(ph.status)}</b>: "
                         f"{esc(ph.reason)}. <span class='muted'>How to get this next time: {esc(ph.hint)}</span></li>")
    for d in a.duplicates:
        h.append(f"<li>Duplicate ignored: <code>{esc(d['source'])}</code> repeats <code>{esc(d['kept'])}</code>"
                 f"{' — ' + esc(d['detail']) if d.get('detail') else ''}</li>")
    for c in a.clock_offsets:
        h.append(f"<li>Clock offset: {esc(c['observer'])} is {c['median_ms']:+.1f} ms vs {esc(c['reference'])} "
                 f"({c['samples']} shared edges). Durations are unaffected.</li>")
    for obs, text in a.caveats:
        h.append(f"<li><b>Evidence caveat</b> ({esc(obs)}): {esc(text)}</li>")
    h.append(f"<li>Events that arrived out of order: {a.out_of_order}</li>"
             f"<li>Rejected lines: {len(a.rejects)}</li></ul></section>")
    if a.claims:
        h.append("<section><h2>Claims (not evidence)</h2><ul>")
        for c in a.claims:
            h.append(f"<li><b>{esc(c.author)}</b> at {esc(c.ts)}: “{esc(c.text)}”<br>"
                     f"<span class='muted'>{esc(c.assessment)}</span></li>")
        h.append("</ul></section>")
    return "".join(h)


def _wrap(body: str) -> str:
    name, tag = esc(brand.NAME), esc(brand.TAGLINE)
    stripe = "".join(f"<i class='b-{p}'></i>" for p in PHASES)
    return (f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>{name}: {tag.lower()}</title>"
            "<meta name='viewport' content='width=device-width,initial-scale=1'>"
            "<link rel='stylesheet' href='/static/app.css'><script src='/static/app.js'></script></head><body>"
            f"<header class='top'><div class='in'><a class='home' href='/'>{ui.LOGO}<div><h1>{name}</h1><small>{tag}</small>"
            f"</div></a><nav><a href='/'>Incidents</a><a href='/learn'>Learn</a>"
            f"<button type='button' id='theme' aria-label='Switch light or dark colours' title='Light or dark'>{ui.icon('theme')}"
            f"</button></nav></div></header><div class='stripe' aria-hidden='true'>{stripe}</div><main>{body}</main>"
            f"<footer>{name} runs only on this computer. Nothing you add is sent to the internet.</footer>"
            f"<div id='busy' role='status' hidden><div><div class='arc'>{stripe}</div><h2>Measuring every step</h2>"
            "<p>Large captures can take a few minutes. Keep this page open.</p></div></div></body></html>")


def page_message(title: str, text: str) -> str:
    return _wrap(f"<section><h2>{esc(title)}</h2><p>{esc(text)}</p><p><a class='btn' href='/'>Back</a></p></section>")


def parse_multipart(ctype: str, body: bytes) -> tuple[dict, list]:
    """Return (fields, files) from a multipart/form-data body; files are (filename, bytes)."""
    msg = email.parser.BytesParser(policy=email.policy.HTTP).parsebytes(
        b"Content-Type: " + ctype.encode("latin-1") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    if not msg.is_multipart():
        raise ValueError("expected multipart/form-data")
    fields, files = {}, []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        filename = part.get_filename()
        data = part.get_payload(decode=True) or b""
        if filename is not None:
            if filename:
                files.append((filename, data))
        elif name:
            fields[name] = data.decode("utf-8", "replace").strip()
    return fields, files


def make_handler(db: str, token: str = "", max_upload: int = 200 << 20):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code, ctype, body: str):
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; "
                             "script-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _refuse(self, code, title, text):
            return self._send(code, "text/html; charset=utf-8", page_message(title, text))

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if u.path == "/":
                    return self._send(200, "text/html; charset=utf-8", page_index(db, q, token))
                if u.path == "/learn":
                    return self._send(200, "text/html; charset=utf-8", page_learn())
                if u.path in ASSETS:
                    with open(os.path.join(STATIC, os.path.basename(u.path)), encoding="utf-8") as fh:
                        return self._send(200, ASSETS[u.path], fh.read())
                if u.path in ("/api/timeline", "/report.md"):
                    if not q.get("branch") or not q.get("service"):
                        return self._send(400, "text/plain", "branch and service are required\n")
                    with closing(store.connect(db)) as conn:
                        a = analyse(conn, q["branch"], q["service"], q.get("since"), q.get("until"))
                    if u.path == "/api/timeline":
                        return self._send(200, "application/json", report.render_json(a))
                    return self._send(200, "text/markdown; charset=utf-8", report.render_markdown(a))
                if u.path == "/healthz":
                    return self._send(200, "application/json", json.dumps({"ok": True, "app": "nir"}))
                return self._send(404, "text/plain", "not found\n")
            except ValueError as exc:
                return self._send(400, "text/plain", f"bad request: {exc}\n")

        def do_POST(self):
            u = urlparse(self.path)
            if u.path not in ("/upload", "/example") or not token:
                return self._send(404, "text/plain", "not found\n")
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc != self.headers.get("Host"):
                return self._refuse(403, "Refused", "The request came from another site.")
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
                return self._refuse(413, "The file is too large",
                                    f"It is {length / (1 << 20):,.0f} MB and the limit is {max_upload >> 20} MB. Record a "
                                    "shorter capture, or start the viewer with a higher --max-upload-mb.")
            body = self.rfile.read(length)
            if u.path == "/example":
                sent = parse_qs(body.decode("latin-1")).get("token", [""])[0]
                if not secrets.compare_digest(sent.encode(), token.encode()):
                    return self._refuse(403, "Please try again", "Reload the page and press the button again.")
                return self._example()
            try:
                fields, files = parse_multipart(self.headers.get("Content-Type", ""), body)
            except ValueError as exc:
                return self._refuse(400, "The upload could not be read", str(exc))
            if not secrets.compare_digest(fields.get("token", "").encode(), token.encode()):
                return self._refuse(403, "Please try again", "Reload the page and add the file again.")
            branch, service = fields.get("branch", ""), fields.get("service", "")
            if not branch or not service or not files:
                return self._refuse(400, "Something is missing", "Choose at least one file, and fill in the place and the service.")
            from . import ingest
            tmp = tempfile.mkdtemp(prefix="nir-upload-")
            try:
                paths = []
                for i, (name, data) in enumerate(files):
                    p = os.path.join(tmp, f"{i}-{ingest.safe_name(name)}")
                    with open(p, "wb") as fh:
                        fh.write(data)
                    paths.append((name, p))
                with closing(store.connect(db)) as conn:
                    items = ingest.add_files(conn, db, paths, branch, service, fields.get("started_at") or None)
            except (ValueError, OSError) as exc:
                return self._refuse(400, "The file could not be added", str(exc))
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            return self._send(200, "text/html; charset=utf-8", page_upload_result(items, branch, service, db))

        def _example(self):
            """Import the synthetic incident that ships with the source tree, then show it."""
            if not os.path.isdir(EXAMPLE):
                return self._refuse(404, "No example here", "The example files are only in the project folder.")
            with closing(store.connect(db)) as conn:
                for name in sorted(os.listdir(EXAMPLE)):
                    importer.import_file(conn, os.path.join(EXAMPLE, name))
            self.send_response(303)
            self.send_header("Location", "/?" + urlencode(EXAMPLE_SCOPE))
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    return Handler


class ViewerServer(ThreadingHTTPServer):
    """Refuses a port that another program is already listening on.

    Python's HTTPServer sets SO_REUSEADDR. On Windows that lets a second program bind the same
    port as a running one, and the browser keeps reaching the old program (seen in the field: an
    unrelated "dir3" tool answered http://127.0.0.1:8765 while nir printed that it was serving).
    SO_EXCLUSIVEADDRUSE makes Windows report the conflict instead.
    """
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def bind(db: str, host: str = "127.0.0.1", port: int = 8765, max_upload_mb: int = 200,
         tries: int = 20) -> ViewerServer:
    """Bind the viewer on `port`, or on the next free port up to `tries` ports above it."""
    handler = make_handler(db, secrets.token_urlsafe(16), max_upload_mb << 20)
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
