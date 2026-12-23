"""The viewer's two answers about the internet connection itself: one read from a recording
(network.Network) and one measured now (livecheck.Check). They are kept apart on purpose: a check
made now says nothing about the day the recording was made."""
from __future__ import annotations

from datetime import datetime

from .gui import _ms
from .i18n import tr
from .livecheck import INTERVAL_S, OUTSIDE, ROUNDS, Check, beyond_bad, router_bad
from .network import SLOW_TRIP_MS, Network
from .ui import esc, icon


def _percent(x: float) -> str:
    return f"{x:.0%}" if x >= 0.1 or x == 0 else f"{x:.1%}"


def _names(servers: list, n: int = 3) -> str:
    return tr(", ").join(s.name or s.address for s in servers[:n]) + (f" +{len(servers) - n}" if len(servers) > n else "")


def _button(token: str) -> str:
    if not token:
        return ""
    return (f"<form method='post' action='/check' class='busy' data-busy='{esc(tr('Testing the connection'))}' "
            f"data-busy2='{esc(tr('This takes about 15 seconds.'))}'>"
            f"<input type='hidden' name='token' value='{esc(token)}'><button class='btn'>{tr('Check my internet now')}</button></form>")


def words(net: Network) -> tuple:
    """(icon, colour, headline, supporting sentences) of the answer drawn from a recording."""
    lines = []
    n = len([s for s in net.servers if s.trip_min is not None])
    if net.verdict == "weak":
        mark, kind = "fail", "bad"
        head = tr("The internet connection itself looks weak in this recording, not one server.")
        if "trips" in net.problems:
            lines.append(tr("All {n} outside servers were slow to reach: even the fastest round trip took {ms}. If all of them "
                            "are in far countries, that can be normal.", n=n, ms=_ms(net.best_trip)))
        if "loss" in net.problems:
            lines.append(tr("{percent} of the data was lost and had to be sent again, and it happened with many servers.",
                            percent=_percent(net.loss)))
        if "swing" in net.problems:
            lines.append(tr("The time to reach the same server kept jumping, which is what a busy line looks like."))
        if net.router and net.router[1] < 30:
            lines.append(tr("A DNS server inside your own network ({address}) answered in {ms}, so the way to it was quick "
                            "at least once.", address=net.router[0], ms=_ms(net.router[1])))
        lines.append(tr("All traffic shares the first part of the way: Wi-Fi or cable, then the router, then the internet "
                        "provider. A recording cannot tell which of them it was; the check below can, if the problem is "
                        "still there."))
    elif net.verdict == "server":
        mark, kind = "check", "good"
        head = tr("The internet connection itself looks fine. The trouble is only with: {servers}.",
                  servers=_names(net.odd_servers))
        lines.append(tr("Other servers answered quickly over the same line at the same time, so the slow part is that server "
                        "or the way to it."))
    elif net.verdict in ("fine", "trips-fine"):
        mark, kind = "check", "good"
        head = tr("The internet connection itself looks fine in this recording.")
        if net.verdict == "trips-fine":
            lines.append(tr("There was too little traffic to also judge lost data."))
    elif net.verdict == "local":
        mark, kind = "unknown", "none"
        head = tr("This recording cannot tell: every server in it is on this computer or inside its own network.")
    else:
        mark, kind = "unknown", "none"
        head = tr("This recording cannot tell: it reaches too few outside servers.")
        lines.append(tr("Next time, open a few different websites while you record."))
    return mark, kind, head, lines


def facts(net: Network) -> list:
    """(number, what it is) pairs behind the answer."""
    out = []
    if net.best_trip is not None:
        out.append((_ms(net.best_trip), tr("fastest round trip to a server")))
    if net.segments:
        out.append((_percent(net.loss), tr("of the data was sent again (healthy: under 1%)")))
    if net.servers and net.peak_mbps:
        out.append((f"{net.peak_mbps:,.1f} Mbit/s", tr("in the fastest second: your line can do at least this")))
    return out


def recording(net: Network | None) -> str:
    """The section of the simple view; nothing when the evidence holds no capture."""
    if net is None:
        return ""
    mark, kind, head, lines = words(net)
    h = [f"<section class='network {kind}'><h2>{tr('Is the internet itself weak?')}</h2><p class='verdict'>{icon(mark)}"
         f"<b>{esc(head)}</b></p>" + "".join(f"<p>{esc(x)}</p>" for x in lines)]
    if facts(net):
        h.append("<div class='facts'>" + "".join(f"<div><b>{esc(v)}</b><span>{esc(w)}</span></div>" for v, w in facts(net))
                 + "</div>")
    if net.servers:
        rows = "".join(
            f"<tr><td><bdi>{esc(s.name or s.address)}</bdi></td>"
            f"<td class='{'slowv' if s.far else ''}'>{esc(_ms(s.trip_min)) if s.trip_min is not None else '-'}</td>"
            f"<td>{esc(_ms(s.trip_median)) if s.trip_median is not None else '-'}</td>"
            f"<td class='{'slowv' if s.lossy else ''}'>{s.resent:,} / {s.segments:,}</td></tr>" for s in net.servers[:30])
        h.append(f"<details><summary>{tr('Every server')}</summary><div class='tablewrap'><table><tr><th>{tr('server')}</th>"
                 f"<th>{tr('fastest round trip')}</th><th>{tr('typical round trip')}</th><th>{tr('data sent again')}</th></tr>{rows}"
                 "</table></div><p class='muted'>" + tr(
                     "Slow to reach means over {ms}. Lost data is counted for TCP; HTTP/3 hides it.", ms=_ms(SLOW_TRIP_MS))
                 + "</p></details>")
    h.append(f"<p><a href='/check'>{tr('Check my internet now')}</a> <span class='muted'>"
             + tr("It tells the router from the internet provider.") + "</span></p></section>")
    return "".join(h)


def check_page(token: str) -> str:
    """What the button does and whom it contacts, before anything is sent."""
    others = tr(", ").join(f"{a} ({n})" for a, n in OUTSIDE)
    return (f"<section class='intro'><h2>{tr('Is it the router or the internet provider?')}</h2><p>"
            + tr("Press the button while the internet feels slow. {seconds} seconds later you know which part is slow. No "
                 "commands, no administrator rights.", seconds=round(ROUNDS * INTERVAL_S + 3))
            + f"</p>{_button(token)}<p class='muted'>" + tr(
                "It sends small ping messages to your router and to {others}. Nothing about you or your files is sent, and "
                "nothing is sent before you press.", others=others) + "</p></section>")


VERDICTS = {   # verdict -> (kind, icon, headline, what to do)
    "fine": ("good", "check", "Your internet connection is fine right now.",
             "If one website is still slow, the reason is most likely that website. If the slowness comes and goes, run this "
             "again while it is slow."),
    "router": ("bad", "fail", "The problem is between this computer and the router.",
               "That is the Wi-Fi, the cable, or the router itself, not the internet provider. Move closer to the router or use "
               "a cable, then run this again. If it is still slow with a cable, restart the router."),
    "beyond": ("bad", "fail", "Your router is fine. The slow part is beyond it.",
               "That usually means the internet provider's line. Run it again at another time, and stop big downloads first: a "
               "full line looks the same. If it stays like this, show the provider these numbers."),
    "both": ("bad", "fail", "Both parts are slow: the way to the router, and the way beyond it.",
             "Start with the near part: move closer to the router or use a cable, then run this again to see what is left."),
    "no-internet": ("bad", "fail", "Your router answers, but nothing beyond it does.",
                    "The internet line looks down. If websites still open, a firewall is blocking this test and it cannot tell."),
    "unclear": ("none", "unknown", "Something is slow, but it cannot tell which part.",
                "Your router does not answer tests, so its part cannot be measured alone. Use a cable instead of Wi-Fi and run "
                "this again: if it becomes fast, it was the Wi-Fi."),
    "offline": ("none", "unknown", "Nothing answered, not even the router.",
                "Check that Wi-Fi or the cable is connected. If websites still open, a firewall is blocking this test and it "
                "cannot tell."),
}


def check_result(c: Check, token: str) -> str:
    kind, mark, head, todo = VERDICTS[c.verdict]
    h = [f"<section class='network {kind}'><h2>{tr('Your connection right now')}</h2><p class='verdict'>{icon(mark)}<b>{tr(head)}</b></p>"
         f"<p>{tr(todo)}</p>"]
    if c.route.vpn:
        h.append("<p class='tip'>" + tr("A VPN is on. Everything beyond the router passes through it, so it may be the slow part: "
                                        "turn it off and run this again.") + "</p>")
    rows = []
    for t in ([c.router] if c.router else []) + c.outside:
        if t.router:
            name = tr("Your router (over Wi-Fi)") if c.route.kind == "wifi" else tr("Your router")
            bad = router_bad(t)
        else:
            name, bad = t.name, not t.silent and beyond_bad(t, c.router)
        value = esc(tr("no answer")) if t.silent else esc(_ms(t.typical))
        slow = "-" if t.silent else esc(_ms(t.slow_tenth))
        cls = "unknownv" if t.silent else "slowv" if bad else ""
        rows.append(f"<tr><td>{esc(name)} <bdi class='muted'>{esc(t.address)}</bdi></td><td class='{cls}'>{value}</td>"
                    f"<td>{slow}</td><td>{t.lost} / {len(t.times)}</td></tr>")
    h.append(f"<div class='tablewrap'><table><tr><th>{tr('who was asked')}</th><th>{tr('typical answer time')}</th>"
             f"<th>{tr('slowest tenth')}</th><th>{tr('no answer')}</th></tr>{''.join(rows)}</table></div>")
    when = datetime.fromtimestamp(c.at).strftime("%Y-%m-%d %H:%M")
    h.append("<p class='muted'>" + tr("Measured at {when}. It describes your connection at that moment, not on the day of a "
                                      "recording. The times to outside servers include the way to the router.", when=when)
             + f"</p>{_button(token)}</section>")
    return "".join(h)
