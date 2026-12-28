"""Steps that went wrong, in plain words: refused, never answered, cut off, stopped, still waiting.

The converters store a failure as one fixed English sentence in the evidence (nir/schema.py writes them).
This module reads those sentences back and says them in the reader's language, for one step (text) and as
the answer to the whole incident (answer).
"""
from __future__ import annotations

import re

from .i18n import tr
from .schema import connection_refused

_NO_REPLY = re.compile(r"no reply to (\d+) attempts in (\d+) ms")
_UNREACHABLE = re.compile(r"unreachable \((\w+)\), told by (\S+)")
_CUT = re.compile(r"(reset|closed) by the (server|client) after (\d+) ms with no answer")
_ALERT = re.compile(r"TLS alert (\w+) from the (server|client) after (\d+) ms")

CERTIFICATE = ("bad_certificate", "unsupported_certificate", "certificate_revoked", "certificate_expired",
               "certificate_unknown", "unknown_ca")
SETTINGS = ("handshake_failure", "protocol_version", "insufficient_security", "no_application_protocol")


# phase -> what "no reply" means there
NO_REPLY = {"tcp": "no reply: the computer tried {n} times over {ms} and nothing answered",
            "dns": "no reply: the computer asked {n} times over {ms} and the DNS server never answered",
            "tls": "no reply: the computer tried HTTP/3 {n} times over {ms} and nothing answered"}
# schema.UNREACHABLE -> what the device on the way said
NO_WAY = {"network": "no way there: {who} answered that it knows no way to that network",
          "host": "no way there: {who} answered that this address cannot be reached",
          "port": "no way there: {who} answered that no service is listening on that port",
          "filtered": "not allowed: {who} answered that a rule blocks this connection"}


def ms_text(ms: float) -> str:
    return f"{ms:.1f} ms" if ms < 10 else f"{ms:,.0f} ms"


def kind(res) -> str:
    """What went wrong in a timeline.PhaseResult: refused, silent, unreachable, cut, alert, lookup, or ""."""
    end, start = (e.failure if e is not None else None for e in (res.end, res.start))
    if end:
        return "refused" if end == connection_refused() else "lookup"
    for name, pattern in (("silent", _NO_REPLY), ("unreachable", _UNREACHABLE), ("cut", _CUT), ("alert", _ALERT)):
        if start and pattern.fullmatch(start):
            return name
    return "other" if start else ""


def lasted_ms(res) -> float:
    """How long the reader provably waited for a step that went wrong, or that was not over yet."""
    if res.status == "observed":
        return res.duration_ms
    if res.pending_ms is not None:
        return res.pending_ms
    text = res.start.failure if res.start is not None else None
    for pattern, group in ((_NO_REPLY, 2), (_CUT, 3), (_ALERT, 3)):
        m = pattern.fullmatch(text or "")
        if m:
            return float(m[group])
    return 0.0


def text(phase: str, res) -> str:
    """The failure of one step as part of a sentence, in the reader's language; "" when nothing failed."""
    what = kind(res)
    if not what:
        return ""
    if what == "refused":
        return tr("the server refused the connection after {ms}", ms=ms_text(res.duration_ms or 0))
    if what == "lookup":
        if res.status != "observed":
            return tr("lookup failed: {rcode}", rcode=res.end.failure)
        return tr("lookup failed: {rcode} after {ms}", rcode=res.end.failure, ms=ms_text(res.duration_ms))
    stored = res.start.failure
    if what == "silent":
        m = _NO_REPLY.fullmatch(stored)
        return tr(NO_REPLY.get(phase, NO_REPLY["tcp"]), n=m[1], ms=f"{int(m[2]):,} ms")
    if what == "unreachable":
        m = _UNREACHABLE.fullmatch(stored)
        return tr(NO_WAY.get(m[1], NO_WAY["host"]), who=m[2])
    if what == "cut":
        m = _CUT.fullmatch(stored)
        return tr("the server ended the connection after {ms}, without an answer" if m[2] == "server" else
                  "the client (the side that asked) ended the connection after {ms}, before any answer came", ms=ms_text(float(m[3])))
    if what == "alert":
        m = _ALERT.fullmatch(stored)
        return tr("the server stopped the handshake after {ms} with the message {alert}" if m[2] == "server" else
                  "the client (the side that asked) stopped the handshake after {ms} with the message {alert}", ms=ms_text(float(m[3])), alert=m[1])
    return stored


def pending_text(ms: float) -> str:
    return tr("still waiting when the recording ended, after at least {ms}", ms=ms_text(ms))


def meaning(phase: str, res) -> list:
    """What a step that went wrong usually means, and what to check first."""
    what = kind(res)
    if phase == "dns":
        if what == "lookup":
            rcode = res.end.failure
            if rcode == "NXDOMAIN":
                return [tr("In plain words: the DNS server answered that this name does not exist, so the computer never got an "
                           "address to connect to."),
                        tr("Check first: is the name spelled right? A name used only inside a company is found only on its own "
                           "network or VPN.")]
            return [tr("In plain words: the DNS server answered, but with an error ({rcode}) instead of an address. The fault is at "
                       "the DNS server or behind it, not at the website.", rcode=rcode),
                    tr("Check first: do other names work? Then try another DNS server.")]
        if what == "unreachable":
            return [tr("In plain words: the question to the DNS server could not be delivered, so no name can be turned into an address."),
                    tr("Check first: is the DNS server's address in the network settings right, and is that server on?")]
        return [tr("In plain words: the computer asked for the address and got no reply at all. Without the address, nothing else "
                   "can start."),
                tr("Check first: the DNS server's address in the network settings, then the connection to the router.")]
    if what == "unreachable":
        return [tr("In plain words: a device on the way answered in the server's place, so this is not a slow server. The server's "
                   "own program was never asked."),
                tr("Check first: the address, the VPN, and the rules of the firewall or router named above.")]
    if what == "alert":
        m = _ALERT.fullmatch(res.start.failure)
        if m[1] in CERTIFICATE:
            return [tr("In plain words: one side did not accept the other side's certificate (its identity card), so no encrypted "
                       "connection was made and no request was sent."),
                    tr("Check first: is the certificate expired or made for another name, and is this computer's date right?")]
        if m[1] in SETTINGS:
            return [tr("In plain words: the two sides found no encryption settings that both accept, so no request was sent."),
                    tr("Check first: is one side very old? Update the program, or allow a newer TLS version on the server.")]
        return [tr("In plain words: the encrypted connection was stopped before it was ready, so no request was sent."),
                tr("Check first: the server's own log at this moment.")]
    if res.pending_ms is not None:
        return [tr("In plain words: the question was sent and the answer had not started yet. The real wait is longer than this "
                   "number, but the recording cannot show how long."),
                tr("Next time, keep recording until the page opens or shows an error.")]
    if phase == "tls":
        if what == "silent":
            return [tr("In plain words: HTTP/3 uses UDP, and nothing came back. Many firewalls block it. A browser then tries again "
                       "the older way, over TCP."),
                    tr("Check first: did the same page open a moment later over TCP? Then only the first try was lost.")]
        return [tr("In plain words: the connection opened, but it ended while the two sides were still agreeing on encryption, so no "
                   "request was sent. A firewall that blocks this site can look exactly like this."),
                tr("Check first: does the same site open from another network, for example a phone's?")]
    if res.start is not None and " by the client " in (res.start.failure or ""):
        return [tr("In plain words: the program stopped waiting. Usually its own time limit ran out, or someone closed the page. The "
                   "server had not answered yet."),
                tr("Check first: the server's own log at this moment: did the request arrive, and what was it doing?")]
    return [tr("In plain words: the server took the request and then ended the connection without a word. Usually its program "
               "crashed or restarted, or a proxy or firewall in between gave up waiting."),
            tr("Check first: the server's own log at this moment.")]


def opened(t) -> dict | None:
    """The `opened` field (schema 1.10) of a connection that shows no readable request."""
    end = t.phases["tcp"].end
    return end.opened if end is not None else None


def opened_lines(t) -> list:
    """Plain words for a connection that opened and shows no readable request; [] for everything else."""
    o = opened(t)
    if not o:
        return []
    if o["traffic"] == "none":
        out = [tr("This connection opened, but nothing was sent on it.")]
        if "ended_by" in o:
            out.append(tr("The server ended it after {ms}." if o["ended_by"] == "server" else "The client (the side that asked) ended it after {ms}.",
                          ms=ms_text(o["ended_ms"])))
        return [" ".join(out)]
    out = [tr("This connection does not speak HTTP or HTTPS (it can be a database, SSH or mail), so only the connection itself "
              "was timed.")]
    if "wait_ms" in o:
        out.append(tr("A clue, not a measurement: after the connection opened, or after something the client sent, the "
                      "longest silence before the server sent anything was {ms} ({frames}). It is the server's delay only if the server owed an answer.",
                      ms=ms_text(o["wait_ms"]), frames=o["wait_from"]))
    return out


def proxy_text(t) -> str:
    """Whose time the wait of a CONNECT request is; "" for every other request."""
    if not t.proxied:
        return ""
    host = next((e.host for e in t.events if e.host), "") or tr("the server")
    return tr("This was the proxy's answer, not the server's. Before a proxy answers, it finds {host} and connects to it, so "
              "the delay is at the proxy or on its way to {host}.", host=host)


def http_error(t) -> str:
    """The status code of an answer that is an error (400 or higher), or ""."""
    end = t.phases["transfer"].end
    code = end.http_status if end is not None else None
    return code if code and code.isdigit() and 400 <= int(code) <= 599 else ""


def http_error_text(code: str, proxied: bool) -> str:
    if proxied:
        return tr("The proxy answered with the error {code}, so the way to the server was not opened.", code=code)
    if code.startswith("5"):
        return tr("The server answered with the error {code}: it had a problem of its own.", code=code)
    return tr("The server answered with the error {code}: it did not accept this request.", code=code)
