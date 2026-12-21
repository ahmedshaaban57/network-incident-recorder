"""Local, offline web viewer: `python3 -m nir --db FILE serve` then open http://127.0.0.1:8765/

Binds to 127.0.0.1 by default and loads no external assets. The only thing that writes is the
"Add evidence" form (POST /upload): it needs a per-run token embedded in the page, refuses other
origins and bodies over --max-upload-mb, and hands the files to nir.ingest (same as `nir add`).
"""
from __future__ import annotations

import email.parser
import email.policy
import html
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

from . import gui, report, store
from .schema import PHASES, lookup_failed
from .timeline import PHASE_LABEL, SHORT_LABEL, analyse, summarize

COLORS = {"dns": "#4c78a8", "tcp": "#59a14f", "tls": "#b07aa1", "app": "#e15759", "transfer": "#f28e2b",
          "dns+tcp": "#3f8f8a"}

CSS = """
body{font:14px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;margin:0;color:#1d2330;background:#f6f7f9}
header{background:#1d2330;color:#fff;padding:12px 24px}header h1{font-size:18px;margin:0}
header p{margin:2px 0 0;color:#aeb6c4;font-size:13px}
main{padding:16px 24px;max-width:1200px}
form{display:flex;gap:8px;flex-wrap:wrap;align-items:end;background:#fff;padding:12px;border:1px solid #dde1e7;border-radius:6px}
label{display:flex;flex-direction:column;font-size:12px;color:#555}
input,select{font:inherit;padding:4px 6px;border:1px solid #c5cbd4;border-radius:4px}
button{font:inherit;padding:5px 14px;border:0;border-radius:4px;background:#2f6fde;color:#fff;cursor:pointer}
section{background:#fff;border:1px solid #dde1e7;border-radius:6px;padding:12px 16px;margin-top:14px}
h2{font-size:16px;margin:0 0 8px}h3{font-size:14px;margin:12px 0 4px}
table{border-collapse:collapse;width:100%}td,th{padding:4px 8px;border-bottom:1px solid #eceef2;text-align:left;vertical-align:top}
th{font-size:12px;color:#555;font-weight:600}
.slow{color:#b3261e;font-weight:700}.unknown{color:#8a5a00;font-weight:600}.amb{color:#8a5a00}
.muted{color:#6b7280}.tag{display:inline-block;padding:0 6px;border-radius:9px;background:#eef1f6;font-size:12px}
.finding{margin:4px 0}.legend span{margin-right:12px;font-size:12px}
.sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px;vertical-align:middle}
code{font:12px ui-monospace,Menlo,Consolas,monospace;background:#f1f3f6;padding:0 3px;border-radius:3px}
details summary{cursor:pointer;color:#2f6fde}
.drop{flex:1 1 100%;border:2px dashed #9aa6b8;border-radius:6px;padding:18px;text-align:center;color:#555;background:#fafbfc}
.drop input{border:0;margin-top:6px}.ok{color:#1d7a35}.err{color:#b3261e;font-weight:600}
.drop.over{border-color:#2f6fde;background:#eef4ff}
.answer{font-size:20px;font-weight:650;margin:2px 0 8px}.answer.ok{color:#1d7a35}
.tabs a{display:inline-block;padding:6px 14px;margin-right:6px;border-radius:5px 5px 0 0;background:#e6e9ef;color:#1d2330;text-decoration:none}
.tabs a.on{background:#fff;border:1px solid #dde1e7;border-bottom-color:#fff;font-weight:600}
dl.marks dt{font-weight:700;float:left;width:90px;clear:left}dl.marks dd{margin:0 0 6px 100px}
"""


def esc(x) -> str:
    return html.escape("" if x is None else str(x))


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
    width, left, rowh = 760, 170, 18
    scale = (width - left - 60) / (t1 - t0)
    out = [f'<svg width="{width}" height="{rowh * len(rows) + 24}" role="img" '
           f'aria-label="waterfall for {esc(t.request_id)}" style="font:11px system-ui">']
    for i, (p, r) in enumerate(rows):
        y = 4 + i * rowh
        src = r.observer if r.observer and r.observer != "default" else ""
        out.append(f'<text x="0" y="{y + 12}" fill="#333">{esc(SHORT_LABEL.get(p, p.upper()))}'
                   f'<tspan fill="#888"> {esc(src[:22])}</tspan></text>')
        if r.status == "observed":
            x = left + (r.start.ts_us - t0) * scale
            w = max(2.0, (r.end.ts_us - r.start.ts_us) * scale)
            out.append(f'<rect x="{x:.1f}" y="{y + 2}" width="{w:.1f}" height="{rowh - 6}" rx="2" '
                       f'fill="{COLORS[p]}" opacity="{0.95 if r is t.phases[p] else 0.45}">'
                       f'<title>{esc(PHASE_LABEL[p])}: {r.duration_ms:.1f} ms ({esc(src)})</title></rect>')
            out.append(f'<text x="{x + w + 4:.1f}" y="{y + 12}" fill="{"#b3261e" if r.slow else "#333"}">'
                       f'{r.duration_ms:.1f} ms</text>')
        else:
            label = {"not performed": "skipped", "not recorded": "not recorded"}.get(r.status, r.status)
            if r.status in ("unknown", "ambiguous"):
                out.append(f'<rect x="{left}" y="{y + 2}" width="{width - left - 60}" height="{rowh - 6}" '
                           f'fill="none" stroke="#c98a00" stroke-dasharray="4 3"><title>{esc(r.reason)}</title></rect>')
            out.append(f'<text x="{left + 6}" y="{y + 12}" fill="#8a5a00">{esc(label)}'
                       f'<tspan fill="#888"> {esc((r.reason or "")[:80])}</tspan></text>')
    out.append(f'<text x="{left}" y="{rowh * len(rows) + 20}" fill="#888">0 ms</text>')
    out.append(f'<text x="{width - 60}" y="{rowh * len(rows) + 20}" fill="#888" text-anchor="end">'
               f'{(t1 - t0) / 1000:.0f} ms</text></svg>')
    return "".join(out)


def _upload_form(token: str, branch: str, service: str, scopes=()) -> str:
    branches = "".join(f"<option value='{esc(b)}'>" for b in sorted({sc[0] for sc in scopes}))
    services = "".join(f"<option value='{esc(v)}'>" for v in sorted({sc[1] for sc in scopes}))
    return f"""<form method="post" action="/upload" enctype="multipart/form-data" id="addform">
      <input type="hidden" name="token" value="{esc(token)}">
      <label class="drop" id="drop"><b>1. Drop your file here</b> or click to choose it<br>
        <span class="muted">packet capture (pcap/pcapng), browser HAR, curl output, Sysmon export, k6, blackbox,
        Zeek logs, OpenTelemetry traces, a TLS key log, or a .zip of them</span>
        <input type="file" name="files" id="files" multiple required>
        <span id="picked" class="muted"></span></label>
      <label>2. Branch (site)<input name="branch" required value="{esc(branch)}" placeholder="cairo-office" list="branches"></label>
      <label>3. Service<input name="service" required value="{esc(service)}" placeholder="payments-api" list="services"></label>
      <label>Started at (curl/blackbox only)<input name="started_at" placeholder="2026-12-10T09:00:00+02:00"></label>
      <datalist id="branches">{branches}</datalist><datalist id="services">{services}</datalist>
      <button>Find where the delay started</button></form>
      <script>
      (function(){{var d=document.getElementById('drop'),f=document.getElementById('files'),p=document.getElementById('picked');
      function show(){{p.textContent=f.files.length?' Chosen: '+Array.prototype.map.call(f.files,function(x){{return x.name}}).join(', '):'';}}
      ['dragenter','dragover'].forEach(function(e){{d.addEventListener(e,function(ev){{ev.preventDefault();d.classList.add('over');}});}});
      ['dragleave','drop'].forEach(function(e){{d.addEventListener(e,function(ev){{ev.preventDefault();d.classList.remove('over');}});}});
      d.addEventListener('drop',function(ev){{if(ev.dataTransfer&&ev.dataTransfer.files.length){{f.files=ev.dataTransfer.files;show();}}}});
      f.addEventListener('change',show);}})();
      </script>"""


def _simple_html(a, qs: str) -> str:
    """The simple view: one plain-English answer and the slowest connections."""
    ans = gui.simple_answer(a)
    cls = "answer" + ("" if ans["phase"] and any(t.phases[p].slow for t in a.requests for p in PHASES) else " ok")
    h = [f"<section><h2>Answer</h2><p class='{cls}'>{esc(ans['headline'])}</p>"]
    h += [f"<p>{esc(line)}</p>" for line in ans["lines"]]
    rows = gui.slowest_connections(a)
    if rows:
        h.append("<h3>Slowest connections</h3><table><tr><th>request</th><th>server</th><th>total measured</th>"
                 "<th>biggest step</th></tr>")
        for r in rows:
            big = (f"{esc(gui.PLAIN.get(r['biggest'], (r['biggest'],))[0])}: {gui._ms(r['biggest_ms'])}"
                   if r["biggest"] else "<span class='unknown'>nothing could be timed</span>")
            tot = gui._ms(r["total_ms"]) if r["total_ms"] is not None else "unknown"
            h.append(f"<tr><td>{esc(r['request'])}</td><td>{esc(r['host'] or '-')}</td><td>{tot}</td><td>{big}</td></tr>")
        h.append("</table>")
    if a.requests:
        h.append("<details><summary>Where the delay started, request by request</summary><ul>"
                 + "".join(f"<li><b>{esc(t.request_id)}</b>: {esc(t.finding)}</li>" for t in a.requests)
                 + "</ul></details>")
    h.append(f"<p class='muted'>Measured times only, from your evidence; NIR does not guess a cause. "
             f"<a href='/?{esc(qs)}&amp;view=details'>More details</a> · <a href='/report.md?{esc(qs)}'>Report</a></p></section>")
    return "".join(h)


def _explained_html(a) -> str:
    """Details view: every phase in plain words with the file and line (and packet) behind it."""
    h = ["<section><h2>Each request, step by step</h2>"]
    for t in a.requests:
        h.append(f"<h3>{esc(t.request_id)}</h3><table><tr><th>step</th><th>result</th><th>what it means</th>"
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
            cls = "slow" if ph.slow else ("unknown" if ph.status in ("unknown", "ambiguous") else "")
            h.append(f"<tr><td>{esc(name)}<br><span class='muted'>{esc(PHASE_LABEL[p])}</span></td>"
                     f"<td class='{cls}'>{res}</td><td>{esc(meaning)}</td><td>{src}</td></tr>")
        h.append("</table>")
    h.append("</section><section><h2>What the marks mean</h2><dl class='marks'>")
    h += [f"<dt>{esc(m)}</dt><dd>{esc(txt)}</dd>" for m, txt in gui.MARKS]
    h.append("</dl><p class='muted'>Every number is the time between two moments in your evidence; the file and "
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
                 f"</summary><table><tr><th>file</th><th>detected as</th><th>result</th></tr>"
                 f"{''.join(rows)}</table></details><p><a href='/?{esc(qs)}'>Open {esc(branch)} / {esc(service)}</a>"
                 f" · <a href='/'>Add another file</a></p></section>")


def page_index(db: str, q: dict, token: str = "") -> str:
    scopes = _scopes(db)
    branch = q.get("branch") or (scopes[0][0] if scopes else "")
    service = q.get("service") or (scopes[0][1] if scopes else "")
    since, until = q.get("since", ""), q.get("until", "")
    opts = "".join(
        f'<option value="{esc(b)}|{esc(s)}" {"selected" if (b, s) == (branch, service) else ""}>'
        f'{esc(b)} / {esc(s)} ({n} events, {esc(lo[:19])} .. {esc(hi[:19])})</option>'
        for b, s, n, lo, hi in scopes)
    body = [f"""<form method="get" action="/" onsubmit="var v=this.scope.value.split('|');
      this.branch.value=v[0];this.service.value=v[1];">
      <label>Branch / service<select name="scope">{opts}</select></label>
      <input type="hidden" name="branch"><input type="hidden" name="service">
      <label>Since (ISO, with zone)<input name="since" value="{esc(since)}" placeholder="2026-12-10T08:55:00Z"></label>
      <label>Until<input name="until" value="{esc(until)}" placeholder="2026-12-10T09:10:00Z"></label>
      <button>Show timeline</button></form>"""]
    if token:
        body.append(_upload_form(token, branch, service, scopes))
    if not scopes:
        body.append("<section>No events imported yet. Add evidence with the form above, or run "
                    "<code>nir --db FILE add ...</code>.</section>")
        return _wrap("".join(body))
    try:
        with closing(store.connect(db)) as conn:
            a = analyse(conn, branch, service, since or None, until or None)
    except ValueError as exc:
        body.append(f"<section class='amb'>Bad input: {esc(exc)}</section>")
        return _wrap("".join(body))
    qs = urlencode({k: v for k, v in (("branch", branch), ("service", service), ("since", since),
                                     ("until", until)) if v})
    details = q.get("view") == "details"
    body.append(f"<p class='tabs' style='margin:14px 0 0'><a href='/?{esc(qs)}' class='{'' if details else 'on'}'>"
                f"Simple</a><a href='/?{esc(qs)}&amp;view=details' class='{'on' if details else ''}'>More details</a></p>")
    if details:
        body.append(_explained_html(a))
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
        + "</p><table><tr><th>phase</th><th>observed</th><th>slow</th><th>skipped</th><th>unknown</th>"
        "<th>ambiguous</th><th>median ms</th><th>p95 ms</th><th>max ms</th><th>slowest</th></tr>")
    for p, v in sm["phases"].items():
        f = lambda x: "-" if x is None else f"{x:.1f}"
        h.append(f"<tr><td>{esc(p)}</td><td>{v['observed']}</td><td class='{'slow' if v['slow'] else ''}'>{v['slow']}</td>"
                 f"<td>{v['not performed']}</td><td class='{'unknown' if v['unknown'] else ''}'>{v['unknown']}</td>"
                 f"<td>{v['ambiguous']}</td><td>{f(v['median_ms'])}</td><td>{f(v['p95_ms'])}</td>"
                 f"<td>{f(v['max_ms'])}</td><td>{esc(v['max_request'] or '-')}</td></tr>")
    h.append("</table></section>")
    h.append("<section><h2>Phase durations</h2><table><tr><th>request</th>"
             + "".join(f"<th>{esc(SHORT_LABEL[p])}</th>" for p in PHASES) + "<th>delay starts in</th></tr>")
    for t in a.requests:
        cells = []
        for p, txt in zip(PHASES, report._cells(t)):
            ph = t.phases[p]
            cls = "slow" if txt.endswith("*") else ("unknown" if txt in ("unknown", "ambiguous") or ph.failure else "")
            tip = ph.failure or ph.reason or ph.disagreement or (f"source: {ph.observer}" if ph.observer else "")
            if ph.hint:
                tip += f" | How to get this next time: {ph.hint}"
            cells.append(f"<td class='{cls}' title='{esc(tip)}'>{esc(txt)}</td>")
        h.append(f"<tr><td>{esc(t.request_id)}</td>{''.join(cells)}"
                 f"<td>{esc(PHASE_LABEL[t.delay_phase]) if t.delay_phase else '<span class=muted>none observed</span>'}</td></tr>")
    h.append("</table><p class='legend muted'>" + "".join(
        f"<span><i class='sw' style='background:{COLORS[p]}'></i>{esc(PHASE_LABEL[p])} &gt; {a.thresholds[p]:.0f} ms</span>"
        for p in PHASES) + "<br>~ joined by inference · ! sources disagree · skipped = phase did not happen · "
        "- = no source records it · unknown = evidence missing (never estimated)</p></section>")
    for t in a.requests:
        h.append(f"<section><h2>{esc(t.request_id)}</h2>{_waterfall(t)}"
                 f"<details><summary>{len(t.events)} evidence rows</summary><table>"
                 "<tr><th>offset</th><th>timestamp</th><th>event</th><th>source</th><th>joined via</th><th>detail</th></tr>")
        for e in t.events:
            off = (e.ts_us - t.first_us) / 1000
            h.append(f"<tr><td>+{off:.1f} ms</td><td><code>{esc(e.ts)}</code></td><td>{esc(e.phase)} {esc(e.edge)}</td>"
                     f"<td><code>{esc(e.source)}</code> <span class='tag'>{esc(e.observer)}</span>"
                     f"{' <span class=amb>out of order</span>' if e.out_of_order else ''}</td>"
                     f"<td>{esc(e.join_key)}{'<br><span class=muted>' + esc(e.correlation) + '</span>' if e.correlation else ''}</td>"
                     f"<td>{esc(e.detail)}</td></tr>")
        h.append("</table></details></section>")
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
    return (f"<!doctype html><html lang='en'><meta charset='utf-8'><title>Network incident recorder</title>"
            f"<style>{CSS}</style><header><h1>Network incident recorder</h1>"
            f"<p>Where did the delay start? Offline, evidence-first timelines.</p></header><main>{body}</main></html>")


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
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src 'unsafe-inline'; form-action 'self'")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if u.path == "/":
                    return self._send(200, "text/html; charset=utf-8", page_index(db, q, token))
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
            if u.path != "/upload" or not token:
                return self._send(404, "text/plain", "not found\n")
            origin = self.headers.get("Origin")
            if origin and urlparse(origin).netloc != self.headers.get("Host"):
                return self._send(403, "text/plain", "upload refused: request came from another site\n")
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
                return self._send(413, "text/plain",
                                  f"upload too large ({length} bytes; limit {max_upload} bytes, see --max-upload-mb)\n")
            body = self.rfile.read(length)
            try:
                fields, files = parse_multipart(self.headers.get("Content-Type", ""), body)
            except ValueError as exc:
                return self._send(400, "text/plain", f"bad upload: {exc}\n")
            if not secrets.compare_digest(fields.get("token", ""), token):
                return self._send(403, "text/plain", "upload refused: reload the page and try again\n")
            branch, service = fields.get("branch", ""), fields.get("service", "")
            if not branch or not service or not files:
                return self._send(400, "text/plain", "branch, service and at least one file are required\n")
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
                return self._send(400, "text/plain", f"upload failed: {exc}\n")
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
            return self._send(200, "text/html; charset=utf-8", page_upload_result(items, branch, service, db))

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
    print(f"nir dashboard on {url}  (database {os.path.abspath(db)}; Ctrl-C to stop)", flush=True)
    if open_browser:
        webbrowser.open(url)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
