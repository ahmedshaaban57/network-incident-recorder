"""Plain-English "how to get this number next time" for every reason a phase can be unknown,
ambiguous or not recorded.

REASONS holds every reason template the timeline can emit for those statuses; the timeline builds
its reason strings from it, so a new reason has to be registered here, and
tests/test_hints.py fails until it has a hint in HINTS. The hint says what evidence is missing,
never what the number would have been.
"""
from __future__ import annotations

from .brand import NAME
from .i18n import tr

# Markers the pcap converter writes into `correlation`, used to pick a more specific hint.
HTTPS_NO_KEYS = "not decrypted (no TLS key log)"
KEYS_ELSEWHERE = "not decrypted (the TLS key log has no keys for it)"
KEYS_UNREAD = "not decrypted (although the TLS key log has its keys)"
SPARE = "was decrypted and carried no request"
NOT_HTTP = "this connection does not speak HTTP or TLS"
UNUSED = "this connection opened and stayed unused"
PROXY = "this request asked a proxy to open the way"
QUIC_MARK = "HTTP/3 on QUIC connection"

REASONS = {
    "skipped_with_edges": "marked skipped ({skips}) but also has edges ({edges})",
    "multiple_edges": "{n_start} distinct start and {n_end} distinct end events ({refs}); refusing to pick one",
    "missing_edge": "no {phase} {missing} event",
    "end_before_start": "end ({end}) precedes start ({start})",
    "capture_gap": "capture incomplete: {gaps}",
    "no_events": "no {phase} events at all",
    "sources_contradict": "sources contradict: {detail}",
    "unjoined_shared": "conn_id {conn} is shared by several requests (connection reuse); cannot tell which one",
    "unjoined_unbound": "conn_id {conn} is not bound to any request_id",
    "unjoined_no_id": "event carries no request_id or conn_id",
}


def reason(key: str, **kw) -> str:
    return tr(REASONS[key], **{k: tr(v) if k in ("phase", "missing") else v for k, v in kw.items()})


_NEED_BODY = ("for HTTPS, record with SSLKEYLOGFILE set in the client and pass the file with --tls-keylog")
_HTTPS = ("The traffic is HTTPS and the capture has no session keys: record again with SSLKEYLOGFILE set "
          "in the client and pass the file with --tls-keylog.")
_QUIC = ("This connection is HTTP/3 and the capture has no session keys: record again with SSLKEYLOGFILE set "
         "in the browser, and add that file together with the capture. App-side events (OpenTelemetry spans, "
         "server logs) also give this number.")

_ELSEWHERE = ("The key file has no keys for this connection: it was probably opened by another program or browser window, or "
              "before the keys were being saved. Close that window, then open the page only in the window that saves the keys.")
_UNREAD = ("The key file has the keys for this connection, but the request could not be read: some packets are probably "
           "missing from the capture. Record again, and start the recording before you open the page.")

_SPARE = ("No request was sent on this connection during the recording, so there is nothing to measure: browsers often "
          "open a spare connection and never use it. Look at the other requests to the same site.")

_OTHER = ("This connection does not use HTTP or HTTPS (for example a database, SSH or mail), so {name} cannot tell where one "
          "request ends and the next begins. The program's or the server's own log can give this number.").replace("{name}", NAME)
_UNUSED = ("Nothing was sent on this connection while it was recorded, so there is no request to measure. Programs often open a "
           "spare connection. If the program should have used it, look at the program.")

_COMPOSITE = ("This tool times DNS together with another step and one of its two moments is missing: re-export "
              "the tool's full output for this request, or add a packet capture to time DNS and TCP separately.")

HINTS = {
    "skipped_with_edges": "One source says this phase did not happen and also timed it: fix the source so a "
                          "reused connection is not timed again, or import only one of the files.",
    "multiple_edges": "More than one start or end was recorded: give every request its own request_id at the "
                      "source, or import one source per request so edges are not mixed.",
    "end_before_start": "The end is earlier than the start: synchronise the clocks (NTP) of the machines involved, "
                        "or take both edges from the same source.",
    "capture_gap": "Packets were missing from the capture: record again on a less busy host, with a larger "
                   "capture buffer and no capture filter.",
    "sources_contradict": "Two sources disagree on whether this phase happened: check that both files describe "
                          "the same request and time window.",
    "unjoined_shared": "Send a unique request_id (for example an X-Request-ID header) with every request so "
                       "events on a reused connection can be told apart.",
    "unjoined_unbound": "Record at least one event that carries both the request_id and this conn_id.",
    "unjoined_no_id": "Add a request_id or conn_id to this source's events, or capture the DNS packets "
                      "instead (resolver logs usually carry neither).",
    # no events of a phase at all
    "no_events": {
        "dns+tcp": _COMPOSITE,
        "dns+wait": _COMPOSITE,
        "dns": "Start the capture before the client looks the name up, or also import a client or resolver "
               "source that records the lookup (curl --write-out, a resolver log).",
        "tcp": "Start the capture before the client connects so the SYN and SYN-ACK are recorded, or import a "
               "client source (curl, HAR) that times the connection.",
        "tls": "No source saw a TLS handshake: for HTTPS, start the capture before the connection opens; for "
               "plain HTTP nothing is missing.",
        "app": "Import a source that sees requests and responses: a capture of the HTTP traffic (" + _NEED_BODY +
               "), a proxy HAR, curl --write-out output or server events.",
        "transfer": "No source marks when the response finished: a capture of the HTTP traffic (" + _NEED_BODY +
                    "), a HAR or curl output provides it.",
    },
    # one edge of a phase is missing, keyed by (phase, edge); "start or end" uses the start's hint
    "missing_edge": {
        # composite spans: one tool timed two phases together (found by the hard tests, bug H1)
        ("dns+tcp", "start"): _COMPOSITE,
        ("dns+tcp", "end"): _COMPOSITE,
        ("dns+wait", "start"): _COMPOSITE,
        ("dns+wait", "end"): _COMPOSITE,
        ("dns", "start"): "Start the capture before the client sends the DNS query, or import the resolver or "
                          "client log that records when the lookup began.",
        ("dns", "end"): "No DNS answer was seen: capture on the path to the resolver, or import its log, and "
                        "check whether the lookup timed out.",
        ("tcp", "start"): "The capture began after the connection opened (no SYN): start it before the client "
                          "connects.",
        ("tcp", "end"): "No SYN-ACK was seen: the server may not have answered, or the capture missed it; "
                        "capture both directions of the path.",
        ("tls", "start"): "The capture missed the ClientHello: start it before the TLS connection opens.",
        ("tls", "end"): "The end of the TLS handshake is not visible: keep capturing until the handshake "
                        "finishes (for QUIC, until the client's first 1-RTT packet).",
        ("app", "start"): "The request was not seen: capture on the client's side of the connection or import "
                          "the client's own timings.",
        ("app", "end"): "No response data followed the request: keep capturing until the response arrives (" +
                        _NEED_BODY + ").",
        ("transfer", "start"): "The first response byte was not seen: keep capturing until the response arrives (" +
                               _NEED_BODY + ").",
        ("transfer", "end"): "The end of the response was not seen: keep capturing until it completes, the capture "
                             "may have been cut off (" + _NEED_BODY + ").",
    },
}


def hint_for(phase: str, keys: list, events: list, missing: str = "") -> str:
    """The hint for a phase result: `keys` are the REASONS keys behind its reason, `events` the
    request's evidence (used to tell an undecryptable HTTPS or QUIC connection from a gap)."""
    notes = " ".join(e.correlation or "" for e in events)
    out = []
    for key in keys:
        h = HINTS[key]
        if key in ("no_events", "missing_edge") and phase in ("app", "transfer"):
            known = next((text for mark, text in ((SPARE, _SPARE), (UNUSED, _UNUSED), (NOT_HTTP, _OTHER), (KEYS_ELSEWHERE, _ELSEWHERE), (KEYS_UNREAD, _UNREAD), (QUIC_MARK, _QUIC),
                                                  (HTTPS_NO_KEYS, _HTTPS)) if mark in notes), None)
            if known:
                out.append(tr(known))
                continue
        if key == "no_events":
            h = h[phase]
        elif key == "missing_edge":
            h = h[(phase, missing.split(" or ")[0])]
        h = tr(h)
        if h not in out:
            out.append(h)
    return " ".join(out)
