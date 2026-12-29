"""Split "Waiting for the server" into network travel and the server's own work.

The wait (request sent -> first byte of the answer) always holds one trip to the server and back.
No client-side recording times that trip on its own, so there are three honest answers:

  measured   the server also timed itself (an OpenTelemetry SERVER span): the rest is outside it.
  estimate   the connection's own first round trip (schema field `trip`) stands in for the trip of
             this request, and what is left goes to the server. The trip may have changed since, so
             this is never shown as a measurement.
  unknown    with the reason: no usable round trip, or something in the wait that is neither
             travel nor work, such as a packet that had to be sent again.

What the estimate cannot see, and the pages say so: a trip that became slower after the connection
opened, and a lost answer whose first copy never reached the recording, both land in the server's
part. Behind a CDN or proxy, the trip is the trip to that machine.
"""
from __future__ import annotations

from dataclasses import dataclass

from .i18n import tr

NOISE_MS, NOISE_REL = 1.0, 0.10   # below this the difference between wait and trip says nothing
MOSTLY = 2 / 3                    # share of the wait from which one side is named
OLD_S = 10                        # say how old the trip is from here on
SHORT_MS = 2.0                    # a wait this short is not worth dividing
NEAR_MS = 1.0                     # a trip this short never left the building

PARTS = {"travel": "Network travel", "outside": "Outside the server's program", "server": "The server's own work"}

# schema `trip.unknown` key, or a key of this module -> (why there is no split, what to do next time)
REASONS = {
    "no_setup": ("the recording does not show this connection being opened, so the length of a trip to the server is "
                 "not known", "Start the recording before you open the page or the program."),
    "setup_resent": ("a packet was lost while this connection was being opened, so its first round trip holds a waiting "
                     "time and is not the length of a trip", "Record the same request again."),
    "resent": ("a packet was sent again during this wait, so part of the wait is neither travel nor the server's work",
               "Look at the lost packets first, then record the same request again."),
    "slow_setup": ("connecting took a second or longer, so it may hide a lost packet and cannot stand for the length of "
                   "a trip", "Record the same request with Wireshark: the packets show whether one was lost."),
    "proxy": ("this request went through a proxy, so the connection's round trip is the trip to the proxy and not to the "
              "server", "Record at the proxy, or repeat the request without it."),
    "reused": ("an earlier request opened this connection, and this file does not say how long a trip on it takes",
               "Record with Wireshark and start before the connection opens."),
    "mixed": ("this file times the trip to the server together with other work, so the trip alone is not known",
              "Record the same request with Wireshark."),
    "not_recorded": ("the evidence for this request does not say how long a trip to the server takes",
                     "Add a packet capture, a browser HAR or curl output of this request. If this recording was added with "
                     "an older version, add the same file again."),
    "trip_longer": ("the answer came back faster than this connection's first round trip, so that trip cannot stand for "
                    "this request", "Record the same request again, a few times."),
    "server_longer": ("the server says it worked longer than the whole wait lasted, so the two recordings do not fit "
                      "together", "Check that both files describe the same request."),
}


@dataclass(slots=True)
class Split:
    status: str                       # measured | estimate | server only | short | unknown
    total_ms: float
    travel_ms: float | None = None    # the least it can have been, as far as the evidence goes
    travel_max_ms: float | None = None    # the most; equal to travel_ms without a range
    reason_key: str = ""
    trip: dict | None = None          # the round trip behind an estimate (schema 1.9)
    source: str = ""                  # observer that timed the server

    @property
    def server_ms(self) -> float | None:
        """The most the server can have used."""
        return None if self.travel_ms is None else self.total_ms - self.travel_ms

    @property
    def server_min_ms(self) -> float | None:
        return None if self.travel_max_ms is None else self.total_ms - self.travel_max_ms

    @property
    def close(self) -> bool:
        """The whole wait is about one trip: too little is left to give the server a number."""
        return self.status == "estimate" and self.server_ms < _noise(self.trip["ms"])

    @property
    def verdict(self) -> str:
        """"server" or "travel" only if that side has most of the wait at both ends of the range, else "both"."""
        if self.close or self.travel_ms >= MOSTLY * self.total_ms:
            return "travel"
        return "server" if self.server_min_ms >= MOSTLY * self.total_ms else "both"


def _noise(trip_ms: float) -> float:
    return max(NOISE_MS, NOISE_REL * trip_ms)


def _timed_itself(observer: str | None) -> bool:
    return (observer or "").startswith("otel-server:")


def split(app) -> Split | None:
    """The split of a measured `app` PhaseResult, or None when the wait itself has no number."""
    if app.status != "observed":
        return None
    seen = [r for r in [app] + list(app.others) if r.status == "observed"]
    client = next((r for r in seen if not _timed_itself(r.observer)), None)
    server = next((r for r in seen if _timed_itself(r.observer)), None)
    if client is None:
        return Split("server only", app.duration_ms, source=app.observer)
    total = client.duration_ms
    if server is not None:
        if server.duration_ms > total:
            return Split("unknown", total, reason_key="server_longer")
        outside = total - server.duration_ms
        return Split("measured", total, outside, outside, source=server.observer)
    if total < SHORT_MS:
        return Split("short", total)
    trip = client.start.trip
    if not trip:
        return Split("unknown", total, reason_key="not_recorded")
    if "unknown" in trip:
        return Split("unknown", total, reason_key=trip["unknown"])
    if trip["ms"] > total + _noise(trip["ms"]):
        return Split("unknown", total, reason_key="trip_longer", trip=trip)
    # A receipt from the server cannot arrive before one trip has passed, so it is the most the travel
    # can have been. A server may also hold its receipt back for a moment: hence a range.
    ack = min(trip.get("ack_ms", trip["ms"]), total)
    low = min(trip["ms"], ack)
    return Split("estimate", total, low, ack if ack - low >= _noise(low) else low, trip=trip)


def ms(x: float) -> str:
    if x < 0.05:
        return tr("under 0.1 ms")
    return f"{x:.1f} ms" if x < 10 else f"{x:,.0f} ms"


def _about(low: float, high: float) -> str:
    if high < NOISE_MS:
        return tr("less than {ms}", ms=f"{NOISE_MS:.0f} ms")
    if high > low:
        return tr("about {low} to {high}", low=f"{low:,.0f}", high=ms(high))
    return tr("about {ms}", ms=ms(low))


def travel_text(s: Split) -> str:
    return ms(s.travel_ms) if s.status == "measured" else _about(s.travel_ms, s.travel_max_ms)


def server_text(s: Split) -> str:
    if s.status == "measured":
        return ms(s.server_ms)
    return tr("less than {ms}", ms=ms(_noise(s.trip["ms"]))) if s.close else _about(s.server_min_ms, s.server_ms)


def headline(s: Split) -> str:
    """One sentence: how the wait divides, and how sure that is."""
    if s.status == "unknown":
        return tr("Network travel and the server's own work cannot be separated here: {reason}.",
                  reason=tr(REASONS[s.reason_key][0]))
    if s.status == "server only":
        return tr("The server timed this itself, so there is no network travel in it.")
    if s.status == "short":
        return tr("This wait was too short to divide.")
    kw = dict(travel=travel_text(s), server=server_text(s), total=ms(s.total_ms))
    if s.status == "measured":
        return tr("The server timed itself: {server} of these {total} was its own work. The other {travel} passed outside it, "
                  "on the network or in a queue.", **kw)
    return {"server": tr("This points to the server: of these {total}, {travel} was network travel and {server} was left for the "
                         "server's own work (estimate).", **kw),
            "travel": tr("This points to the network or the distance: of these {total}, {travel} was network travel and {server} "
                         "was left for the server's own work (estimate).", **kw),
            "both": tr("This does not clearly point to one side: of these {total}, {travel} was network travel and {server} was left "
                       "for the server's own work (estimate).", **kw)}[s.verdict]


def notes(s: Split) -> list:
    """What the numbers rest on and what could make them wrong, or what to do when there are none."""
    if s.status == "unknown":
        return [tr("To get this number next time:") + " " + tr(REASONS[s.reason_key][1])]
    if s.status != "estimate":
        return []
    t = s.trip
    out = [tr("How we know: the first round trip on this connection took {ms} ({source}). The request and its answer need "
              "about one more, and the rest is given to the server.", ms=ms(t["ms"]), source=t["from"])]
    if "ack_ms" in t:
        out.append(tr("The server's receipt for this request arrived after {ms}, so the travel took no longer than that. "
                      "Servers sometimes send the receipt a little late.", ms=ms(t["ack_ms"])))
    elif t.get("age_s", 0) >= OLD_S:
        out.append(tr("That trip was measured {n} seconds before this request, so it may be out of date.", n=f"{t['age_s']:,.0f}"))
    if t.get("client_leg_ms"):
        out.append(tr("This was not recorded on the computer that asked. The trip between that computer and the recorder, about "
                      "{ms}, is not in these numbers.", ms=ms(t["client_leg_ms"])))
    elif t["ms"] < NEAR_MS:
        out.append(tr("The trip was very short, so whatever answered is this computer or a machine near it. If that is a proxy, "
                      "the way from it to the real server is inside the server's part."))
    out.append(tr("Why it is only an estimate: if the network became slower after that, or an answer was lost and sent again "
                  "without a trace in the recording, the server's part looks bigger than it was. If a CDN or proxy answers for "
                  "the site, the way behind it counts as the server."))
    return out


def as_json(s: Split) -> dict:
    out = {"status": s.status, "total_ms": s.total_ms, "travel_ms": s.travel_ms, "travel_max_ms": s.travel_max_ms,
           "server_ms": s.server_ms, "server_min_ms": s.server_min_ms}
    if s.reason_key:
        out["reason"] = REASONS[s.reason_key][0]
    if s.trip:
        out["trip"] = s.trip
    if s.source:
        out["source"] = s.source
    return out
