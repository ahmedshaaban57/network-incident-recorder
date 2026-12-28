"""Building blocks of the viewer's simple view: icons, stat tiles, the request chart and the
step-by-step journey. Everything returns HTML text built from a timeline.Analysis; nir/web.py puts
the pieces on a page. Colours and behaviour live in nir/static/app.css and app.js.
"""
from __future__ import annotations

import html
import os

from . import failures, gui, programs, trouble, waiting
from .compare import CHANGED_MS, CHANGED_REL, FEW
from .hints import _SPARE
from .i18n import tr
from .schema import COMPOSITES, PHASES, format_us

MAX_LISTED = 500   # connections listed inside one repeated failure; the details view has all
MAX_CHART = 60   # requests drawn in the simple view (the slowest ones); the details view has all

_ICON = {   # 24x24 line icons, drawn for this project
    "dns": '<circle cx="10.5" cy="10.5" r="6"/><path d="M15 15l5.5 5.5M8 10.5h5M10.5 8v5"/>',
    "tcp": '<path d="M9 7H7a5 5 0 000 10h2M15 7h2a5 5 0 010 10h-2M8.5 12h7"/>',
    "tls": '<rect x="5" y="10.5" width="14" height="9.5" rx="2.5"/><path d="M8.5 10.5V8a3.5 3.5 0 017 0v2.5M12 14v2.5"/>',
    "app": '<rect x="4" y="4.5" width="16" height="6.5" rx="2"/><rect x="4" y="13" width="16" height="6.5" rx="2"/>'
           '<path d="M7.5 7.8h.01M7.5 16.3h.01M11 7.8h5.5M11 16.3h5.5"/>',
    "transfer": '<path d="M12 4v11M7.5 10.8L12 15.3l4.5-4.5M5 19.5h14"/>',
    "combo": '<circle cx="9" cy="12" r="5.5"/><circle cx="15" cy="12" r="5.5"/>',
    "upload": '<path d="M12 16V5M7.5 9.2L12 4.7l4.5 4.5M4.5 15.5v2a2.5 2.5 0 002.5 2.5h10a2.5 2.5 0 002.5-2.5v-2"/>',
    "check": '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    "slow": '<circle cx="12" cy="13" r="7.5"/><path d="M12 9v4l2.5 2M9.5 3h5"/>',
    "unknown": '<path d="M9 9.2a3 3 0 115 2.2c-1 .9-2 1.4-2 2.8M12 17.8h.01"/>',
    "skip": '<path d="M6 6.5l6 5.5-6 5.5zM13 6.5l6 5.5-6 5.5z"/>',
    "fail": '<path d="M12 4l9 15.5H3zM12 10v4M12 16.8h.01"/>',
    "theme": '<path d="M20 14.5A8.5 8.5 0 119.5 4a7 7 0 0010.5 10.5z"/>',
    "file": '<path d="M7 3.5h7l4 4V20a.5.5 0 01-.5.5h-10A.5.5 0 017 20zM14 3.5v4h4"/>',
}


def icon(name: str) -> str:
    return (f'<svg class="i" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">{_ICON[name]}</svg>')


# An S made of network nodes: green, orange where the packet slows, one red node where it stalls, then green again. static/icon.svg is the same mark
# without lane marks, for the browser tab. Colours are in app.css.
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "logo.svg"), encoding="utf-8") as _fh:
    LOGO = _fh.read().strip()


def esc(x) -> str:
    return html.escape("" if x is None else str(x))


def css(phase: str) -> str:
    """CSS class suffix of a phase; the two composites share one colour."""
    return phase if phase in PHASES else "combo"


steps = gui.steps


STATE = {   # state -> (icon, short words)
    "failed": ("fail", "Failed"), "slow": ("slow", "Slow"), "ok": ("check", "Fine"),
    "waiting": ("slow", "No answer yet"), "unknown": ("unknown", "Unknown"), "ambiguous": ("unknown", "Unclear"),
    "skipped": ("skip", "Did not happen"), "none": ("unknown", "Not recorded"),
}


def state(ph) -> str:
    if ph.failure:
        return "failed"
    if (ph.pending_ms or 0) > ph.threshold_ms:
        return "waiting"
    if ph.status == "observed":
        return "slow" if ph.slow else "ok"
    return {"not performed": "skipped", "not recorded": "none"}.get(ph.status, ph.status)


def _src(e) -> str:
    """Short citation: the file's own name and line, the packet if there is one, the full path on hover."""
    return f"<code title='{esc(e.ref)}'>{esc(e.ref.replace(chr(92), '/').rsplit('/', 1)[-1])}</code> {esc(e.detail or '')}"


def _plain(p: str) -> tuple:
    return gui.plain(p)


def step_name(p: str) -> str:
    """The step's name as HTML: in Arabic the English name leads and the Arabic one stands below it."""
    english, local = gui.names(p)
    return f"<bdi>{esc(english)}</bdi>" + (f"<small>{esc(local)}</small>" if local else "")


def skipped_because(ph) -> tuple:
    """(short label, explanation) for a step that did not happen, from what the evidence says."""
    text = (ph.reason or "").lower()
    if "never opened" in text:
        return tr("Not reached"), tr("The connection never opened, so this request did not get this far.")
    if "proxy looks" in text:
        return tr("Done by the proxy"), tr("The proxy looks the name up, not this computer, so this recording cannot show that time.")
    if "reused" in text:
        return tr("Already open"), tr("An earlier request had already opened this connection, so the computer did not have to "
                                      "do this step again. Nothing is missing.")
    if "cleartext" in text or "plain http" in text or "no tls" in text:
        return tr("Not encrypted"), tr(
            "This request used http://, not https://, so nothing was encrypted and there is no time to show. The step itself "
            "matters: on real websites (https) it protects your data, and it can be the slow one.")
    if "no tcp" in text:
        return tr("Part of the next step"), tr(
            "HTTP/3 connects and secures in one go, so the time is counted under \"Securing the connection\".")
    return tr("Did not happen"), tr("The evidence says this step did not happen for this request, for example because the "
                                    "computer still remembered the server's address.")


def who(p: str) -> str:
    """One line on who does this step, so the reader knows whom to ask."""
    return f"<p class='who-does'><b>{tr('Who does it:')}</b> {esc(tr(gui.WHO[p]))}</p>" if p in gui.WHO else ""


def hero(a, ans: dict) -> str:
    slow = ans["slow"]
    failed = any(ph.failure for t in a.requests for ph in t.phases.values())
    kind = "none" if ans["phase"] is None else "slow" if slow else "failed" if failed or ans.get("failed") or ans.get("error") else "clue" if ans.get("clue") else "ok"
    big = ""
    if ans.get("error"):
        big = f"<div class='big'><b>{esc(ans['error'])}</b><span>{tr('error code of the answer')}</span></div>"
    elif ans["ms"] is not None:
        label = tr("slowest step") if slow else tr("waited, without a result") if ans.get("failed") else \
            tr("longest silence") if ans.get("clue") else tr("longest step")
        big = f"<div class='big'><b>{esc(gui._ms(ans['ms']))}</b><span>{label}</span></div>"
    mark = icon(css(ans["phase"])) if ans["phase"] else icon("unknown")
    lines = "".join(f"<p>{esc(line)}</p>" for line in ans["lines"])
    return (f"<section class='hero {kind} p-{css(ans['phase']) if ans['phase'] else 'none'}'>"
            f"<div class='badge'>{mark}</div><div class='say'><h2 class='kicker'>{tr('Answer')}</h2>"
            f"<p class='answer'>{esc(ans['headline'])}</p>{lines}</div>{big}</section>")


def tiles(a) -> str:
    slow = sum(1 for t in a.requests if not t.idle and any(ph.slow for _, ph in steps(t)))
    unknown = sum(1 for t in a.requests if not t.idle for _, ph in steps(t) if ph.status in ("unknown", "ambiguous") and not ph.failure)
    failed = sum(1 for t in a.requests for ph in t.phases.values() if ph.failure)
    cells = [(tr("Requests checked"), len(a.requests), "", "file"),
             (tr("Requests with a slow step"), slow, "slow" if slow else "ok", "slow" if slow else "check"),
             (tr("Failed steps"), failed, "failed" if failed else "ok", "fail" if failed else "check"),
             (tr("Steps the evidence cannot show"), unknown, "unknown" if unknown else "ok",
              "unknown" if unknown else "check")]
    return ("<div class='tiles'>" + "".join(
        f"<div class='tile {k}'><span class='ti'>{icon(ic)}</span><b>{v:,}</b><span>{esc(lab)}</span></div>"
        for lab, v, k, ic in cells) + "</div>")


def _nice_ticks(top_ms: float) -> list:
    step = 1.0
    while top_ms / step > 5:
        for m in (2, 2.5, 2):
            step *= m
            if top_ms / step <= 5:
                break
    n = int(top_ms / step)
    return [i * step for i in range(n + 1)]


def legend(a) -> str:
    used = {css(p) for t in a.requests for p, ph in steps(t) if ph.status == "observed"}
    names = [(p, gui.names(p)[0]) for p in PHASES] + [("combo", tr("Two steps measured together"))]
    return ("<p class='legend'>" + "".join(f"<span><i class='sw b-{k}'></i>{esc(n)}</span>"
                                            for k, n in names if k in used) + "</p>")


def explorer(a, answer_request: str | None) -> str:
    """The request chart (one bar per request, slowest first) and the journey of the chosen one."""
    rows = []
    group_of = {id(t): g for g in failures.groups(a) for t in g.requests}
    longest: dict = {}   # id(group) -> its row, drawn from the longest of its connections
    for order, t in enumerate(a.requests):
        obs = [(p, ph) for p, ph in steps(t) if ph.status == "observed"]
        t0 = min((ph.start.ts_us for _, ph in obs), default=0)
        span = (max(ph.end.ts_us for _, ph in obs) - t0) / 1000 if obs else 0.0
        g = group_of.get(id(t))
        row = (sum(ph.duration_ms for _, ph in obs), order, t, obs, t0, span, g)
        if g is None:
            rows.append(row)
        elif id(g) not in longest or row[0] > longest[id(g)][0]:
            first = longest[id(g)][1] if id(g) in longest else order   # in time order it stands at its first connection
            longest[id(g)] = (row[0], first, *row[2:])
    rows += longest.values()
    rows.sort(key=lambda r: (-r[0], r[1]))
    rows = rows[:MAX_CHART] + [r for r in rows[MAX_CHART:] if r[6]]   # a repeated failure is never left out
    drawn = sum(r[6].count if r[6] else 1 for r in rows)
    top = max((r[5] for r in rows), default=0) or 1.0
    ticks = _nice_ticks(top)
    chosen = next((i for i, r in enumerate(rows) if answer_request in
                   ([t.request_id for t in r[6].requests] if r[6] else [r[2].request_id])), 0)
    h = [f"<section class='explore'><h2>{tr('Slowest connections')}</h2><p class='muted'>"
         + tr("Each bar is one request, from its first measured moment to its last. Click a request to see its journey.")
         + (" " + tr("A server that failed again and again has one line, marked with how many times. Its bar is the longest "
                     "of them.") if group_of else "") + "</p>"]
    slows_of = [{p for t in (r[6].requests if r[6] else [r[2]]) for p, ph in steps(t) if ph.slow} for r in rows]
    slow_in = [p for p in list(PHASES) + list(COMPOSITES) if any(p in s for s in slows_of)]
    if len(rows) > 1:
        search = esc(tr("Search request, server or program"))
        h.append(f"<div class='filters'><input type='search' id='q' placeholder='{search}' aria-label='{search}'>"
                 f"<div class='chips' role='group' aria-label='{esc(tr('Show requests that were slow in'))}'>"
                 f"<button type='button' class='chip on' data-slow=''>{tr('All')}</button>" + "".join(
                     f"<button type='button' class='chip' data-slow='{esc(p)}'><i class='sw b-{css(p)}'></i>"
                     f"{esc(tr('Slow: {step}', step=gui.names(p)[0] if gui.names(p)[1] else gui.names(p)[0].lower()))}</button>" for p in slow_in) + "</div>"
                 f"<label class='sort'>{tr('Order')} <select id='sort'><option value='slow'>{tr('Slowest first')}</option>"
                 f"<option value='time'>{tr('As they happened')}</option></select></label></div>")
    h.append(legend(a))
    h.append("<div class='chart'><div class='axis' aria-hidden='true'><span></span><div class='plot'>" + "".join(
        f"<span class='tick' style='left:{x / top * 100:.2f}%'>{x:,.0f}{' ms' if x == 0 else ''}</span>" for x in ticks)
        + "</div><span></span></div><div id='rows'>")
    for i, (total, order, t, obs, t0, span, g) in enumerate(rows):
        host = gui._host(t, max(obs, key=lambda o: o[1].duration_ms)[0] if obs else "app") or "-"
        bars = "".join(
            f"<i class='bar b-{css(p)}' style='left:{(ph.start.ts_us - t0) / 1000 / top * 100:.3f}%;"
            f"width:{ph.duration_ms / top * 100:.3f}%' data-tip='{esc(gui._ms(ph.duration_ms))}' "
            f"data-tip2='{esc(_plain(p)[0])}{esc(' ' + tr('(slow)')) if ph.slow else ''}'></i>" for p, ph in obs)
        named = [x.program for x in (g.requests if g else [t]) if x.program]
        prog = programs.short(", ".join(named)) if named else ""
        text = tr("nothing could be timed") if not obs else gui._ms(total)
        slows = " ".join(p for p, _ in steps(t) if p in slows_of[i]) if g is None else " ".join(sorted(slows_of[i]))
        name, small, find, summed = t.request_id, host, t.request_id + " " + host, esc(text)
        if g:
            name, small = failures.where(g), failures.what(g)
            find = " ".join([g.host, g.server] + [x.request_id for x in g.requests])
            summed = f"<span class='times'>&times;{g.count:,}</span>"
        h.append(f"<button type='button' class='row{' on' if i == chosen else ''}' data-i='{i}' data-order='{order}' "
                 f"data-total='{total:.3f}' data-slow='{esc(slows)}' data-find='{esc((find + ' ' + prog).lower())}' "
                 f"aria-pressed='{'true' if i == chosen else 'false'}'>"
                 f"<span class='who'><b>{esc(name)}</b><small>{esc(small)}</small>"
                 f"{f'<small>{esc(prog)}</small>' if prog else ''}</span>"
                 f"<span class='plot'>{bars}</span><span class='sum'>{summed}</span></button>")
    h.append(f"</div><p id='nomatch' class='muted' hidden>{tr('No request matches this filter.')}</p></div>")
    if len(a.requests) > drawn:
        h.append("<p class='muted'>" + tr("Showing the {shown} slowest of {total} requests. \"More details\" lists all "
                                          "of them.", shown=f"{drawn:,}", total=f"{len(a.requests):,}") + "</p>")
    for i, r in enumerate(rows):
        h.append(journey(r[2], i, i == chosen, r[6]))
    h.append("</section>")
    return "".join(h)


def program(t) -> str:
    """Which program made the request, or why that is unknown and how to get it next time."""
    if t.program:
        return f"<p class='program'><b>{tr('Program:')}</b> <bdi>{esc(t.program)}</bdi></p>"
    reason, hint = programs.why(t.program_note)
    return (f"<details class='program'><summary><b>{tr('Program: unknown')}</b></summary><p>{esc(reason)}</p>"
            f"<p class='tip'><b>{tr('To know the program next time:')}</b> {esc(hint)}</p></details>")


def repeated(g) -> str:
    """A failure that happened again and again: when, how often, and every single connection."""
    first, last = failures.times(g)
    span = g.last_us - g.first_us
    h = [f"<h3><bdi>{esc(failures.where(g))}</bdi></h3><p class='verdict bad'>{icon('fail')}<b>{esc(failures.what(g))}</b></p>"
         f"<div class='facts'><div><b>{esc(first)}</b><span>{tr('first time (UTC)')}</span></div>"
         f"<div><b>{esc(last)}</b><span>{tr('last time (UTC)')}</span></div></div>"]
    if span:
        marks: dict = {}   # one mark per half percent of the width, so thousands stay readable
        for t in g.requests:
            marks.setdefault(round((failures.started(t) - g.first_us) / span * 200), []).append(t)
        h.append(f"<div class='when' role='img' aria-label='{esc(tr('When each one happened'))}'>" + "".join(
            f"<i style='left:{at / 2:.1f}%' data-tip='{esc(format_us(failures.started(ts[0]))[11:-1])}' "
            f"data-tip2='{esc(tr('{n} here', n=len(ts)))}'></i>" for at, ts in marks.items()) + "</div>")
    if g.opened:
        h.append(f"<p>{esc(failures.some_opened(g))}</p>")
    h.append(f"<details class='all'><summary>{tr('Show every one of them')}</summary><div class='tablewrap'><table><tr>"
             + "".join(f"<th>{x}</th>" for x in (tr("time (UTC)"), tr("request"), tr("result"), tr("where the number came from")))
             + "</tr>")
    for t in g.requests[:MAX_LISTED]:
        ph = t.phases[g.phase]
        h.append(f"<tr><td><bdi>{esc(format_us(ph.start.ts_us).replace('T', ' ')[:-1])}</bdi></td><td>{esc(t.request_id)}</td>"
                 f"<td>{esc(ph.failure)}</td><td>{_src(ph.start)}{'<br>' + _src(ph.end) if ph.end else ''}</td></tr>")
    h.append("</table></div>")
    if g.count > MAX_LISTED:
        h.append("<p class='muted'>" + tr("Showing the first {shown} of {total}. \"More details\" lists all of them.",
                                          shown=MAX_LISTED, total=f"{g.count:,}") + "</p>")
    return "".join(h) + f"</details><p class='muted'>{tr('Below is the longest of them, step by step.')}</p>"


def journey(t, i: int, shown: bool, group=None) -> str:
    """The steps of one request in order; clicking a step explains it and cites its evidence."""
    items = steps(t)
    pick = next((k for k, (p, ph) in enumerate(items) if p == t.delay_phase or ph.failure or state(ph) == "waiting"), None)
    if pick is None:
        pick = max(range(len(items)), key=lambda k: items[k][1].duration_ms or 0)
    unused = f"<p class='tip'>{esc(tr(_SPARE))}</p>" if t.idle and not trouble.opened(t) else ""
    code = trouble.http_error(t)
    told = "".join(f"<p class='tip'>{esc(x)}</p>" for x in trouble.opened_lines(t) + ([trouble.http_error_text(code, t.proxied)] if code else []))
    h = [f"<div class='journey' id='j{i}' {'' if shown else 'hidden'}>{repeated(group) if group else ''}<h3>{tr('The journey of')} "
         f"<bdi class='rid'>{esc(t.request_id)}</bdi></h3>{unused}{told}{program(t)}<div class='steps' role='tablist'>"]
    for k, (p, ph) in enumerate(items):
        st = state(ph)
        ic, words = STATE[st]
        words = skipped_because(ph)[0] if st == "skipped" else tr(words)
        val = esc(gui._ms(ph.duration_ms)) if ph.status == "observed" else \
            f"<bdi>&ge; {esc(gui._ms(ph.pending_ms))}</bdi>" if st == "waiting" else "&ndash;"
        h.append(f"<button type='button' role='tab' id='t{i}-{k}' aria-controls='s{i}-{k}' "
                 f"aria-selected='{'true' if k == pick else 'false'}' class='step {st} p-{css(p)}'>"
                 f"<span class='dot'>{icon(css(p))}</span><b>{step_name(p)}</b><span class='val'>{val}</span>"
                 f"<span class='state'>{icon(ic)}{words}</span></button>")
    h.append("</div>")
    for k, (p, ph) in enumerate(items):
        h.append(f"<div class='why p-{css(p)}' role='tabpanel' id='s{i}-{k}' aria-labelledby='t{i}-{k}' "
                 f"{'' if k == pick else 'hidden'}>")
        if state(ph) == "skipped":
            h.append(f"<p><b>{esc(skipped_because(ph)[1])}</b></p>")
        h.append(f"<p>{esc(_plain(p)[1])}</p>" + who(p) if p != "app" or not t.proxied else f"<p>{esc(trouble.proxy_text(t))}</p>")
        if ph.status == "observed":
            h.append("<p>" + tr("<b>{ms}</b>, and the limit for this step is {limit}.", ms=esc(gui._ms(ph.duration_ms)),
                                limit=esc(gui._ms(ph.threshold_ms)))
                     + (f" <b>{esc(ph.failure[:1].upper() + ph.failure[1:])}.</b>" if ph.failure else "") + "</p><p class='src'>"
                     + tr("Where the number came from: {start} to {end}", start=_src(ph.start), end=_src(ph.end)) + "</p>")
            h.append(network_or_server(ph.split))
            if ph.inferred:
                h.append("<p class='muted'>" + tr("Joined to this request by name and order, not by an ID (marked ~).")
                         + "</p>")
        elif ph.failure:
            h.append(f"<p><b>{esc(ph.failure)}.</b></p><p class='src'>{_src(ph.start)}</p>")
        elif state(ph) == "waiting":
            h.append(f"<p><b>{esc(trouble.pending_text(ph.pending_ms))}.</b></p><p class='src'>{_src(ph.start)}</p>")
        elif ph.reason:
            h.append(f"<p{' class=src' if state(ph) == 'skipped' else ''}>{esc(ph.reason)}.</p>")
        if ph.failure and p != "tcp" or state(ph) == "waiting":
            h.append("".join(f"<p>{esc(x)}</p>" for x in trouble.meaning(p, ph)))
        if ph.hint and not ph.failure:
            h.append(f"<p class='tip'><b>{tr('To get this number next time:')}</b> {esc(ph.hint)}</p>")
        h.append("</div>")
    h.append(f"<details class='finding'><summary>{tr('Where the delay started, in full')}</summary>"
             f"<p>{esc(t.finding)}</p></details></div>")
    return "".join(h)


def network_or_server(s) -> str:
    """The wait divided into network travel and the server's own work (waiting.Split), or why it is not."""
    if s is None:
        return ""
    h = [f"<div class='split'><h4>{tr('Was it the network or the server?')}</h4>"]
    if s.status in ("measured", "estimate"):
        first = "travel" if s.status == "estimate" else "outside"
        low, either = (x / (s.total_ms or 1) * 100 for x in (s.travel_ms, s.travel_max_ms - s.travel_ms))
        h.append(f"<div class='parts' aria-hidden='true'><i class='b-tcp' style='width:{low:.1f}%'></i>"
                 + (f"<i class='either' style='width:{either:.1f}%'></i>" if either else "")
                 + "<i class='b-app'></i></div><div class='part-names'>")
        for name, color, value in ((first, "tcp", waiting.travel_text(s)), ("server", "app", waiting.server_text(s))):
            english = waiting.PARTS[name]
            local = "" if tr(english) == english else f"<small>{esc(tr(english))}</small>"
            h.append(f"<div><i class='sw b-{color}'></i><bdi>{esc(english)}</bdi>{local}<b>{esc(value)}</b></div>")
        if either:
            h.append(f"<div><i class='sw either'></i><small>{tr('one or the other')}</small></div>")
        h.append("</div>")
    h.append(f"<p>{esc(waiting.headline(s))}</p>")
    notes = "".join(f"<p class='{'tip' if s.status == 'unknown' else 'src'}'>{esc(n)}</p>" for n in waiting.notes(s))
    if notes and s.status == "estimate":
        notes = f"<details><summary>{tr('How we know, and what could be wrong')}</summary>{notes}</details>"
    h.append(notes)
    return "".join(h) + "</div>"


def comparison(c) -> str:
    """Two days side by side (compare.Comparison): the answer, then two bars for every step."""
    both = [s for s in c.steps if s.diff_ms is not None]
    if c.grew:
        kind, mark, name = "slow", icon(css(c.grew.phase)), _plain(c.grew.phase)[0]
        head = tr("The step that grew most is \"{step}\": from {good} to {slow}.", step=name,
                  good=gui._ms(c.grew.good_ms), slow=gui._ms(c.grew.slow_ms))
        big = f"<div class='big'><b>+{esc(gui._ms(c.grew.diff_ms))}</b><span>{tr('slower than the good day')}</span></div>"
    elif both:
        kind, mark, big = "ok", icon("check"), ""
        head = tr("No step was clearly slower than on the good day.")
    else:
        kind, mark, big = "none", icon("unknown"), ""
        head = tr("No step was measured on both days, so they cannot be compared.")
    lines = [tr("These are medians (the middle value), over {good} requests on the good day and {slow} on the slow day.",
                good=c.good_requests, slow=c.slow_requests)]
    if both and min(min(len(s.good), len(s.slow)) for s in both) < FEW:
        lines.append(tr("Some steps were measured only a few times, so the difference may be chance."))
    if c.good[:2] != c.slow[:2]:
        lines.append(tr("The two days are from different places or services, so other things may differ too."))
    lines.append(tr("This shows what changed, not why it changed."))
    h = [f"<section class='hero {kind} p-{css(c.grew.phase) if c.grew else 'none'}'><div class='badge'>{mark}</div>"
         f"<div class='say'><h2 class='kicker'>{tr('Answer')}</h2><p class='answer'>{esc(head)}</p>"
         + "".join(f"<p>{esc(x)}</p>" for x in lines) + f"</div>{big}</section>"]
    top = max((x for s in c.steps for x in (s.good_ms, s.slow_ms) if x is not None), default=0) or 1.0
    h.append(f"<section class='compare'><h2>{tr('Every step on both days')}</h2><p class='legend'>"
             f"<span><i class='sw b-good'></i>{tr('Good day')} <bdi>{esc(c.good[2])}</bdi></span>"
             f"<span><i class='sw b-slow'></i>{tr('Slow day')} <bdi>{esc(c.slow[2])}</bdi></span></p>")
    words = {"slower": ("slow", tr("Slower")), "faster": ("check", tr("Faster")), "same": ("check", tr("About the same")),
             "one side": ("unknown", tr("Measured on one day only"))}
    for s in c.steps:
        ic, word = words[s.change]
        h.append(f"<div class='pair {s.change.replace(' ', '-')}'><div class='what'>{icon(css(s.phase))}"
                 f"<b>{step_name(s.phase)}</b><span class='state'>{icon(ic)}{word}</span></div><div class='two'>")
        for side, ms, values in (("good", s.good_ms, s.good), ("slow", s.slow_ms, s.slow)):
            day = tr("Good day") if side == "good" else tr("Slow day")
            if ms is None:
                h.append(f"<div class='line'><span class='none'>{tr('not measured')}</span></div>")
                continue
            tip = tr("{day}, {n} measured", day=day, n=len(values))
            h.append(f"<div class='line' data-tip='{esc(gui._ms(ms))}' data-tip2='{esc(tip)}'>"
                     f"<i class='b-{side}' style='width:{ms / top * 80:.2f}%'></i><span>{esc(gui._ms(ms))}</span></div>")
        h.append("</div></div>")
    h.append("<p class='muted'>" + tr("A step counts as slower or faster when its median moved by at least {ms} and "
                                      "{percent}.", ms=f"{CHANGED_MS:.0f} ms", percent=f"{CHANGED_REL:.0%}") + "</p></section>")
    return "".join(h)
