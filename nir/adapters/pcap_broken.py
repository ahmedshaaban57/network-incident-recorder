"""What a capture shows about requests that did not work (schema 1.10).

The converter in pcap.py measures steps that finished. This module describes the ones that did not:

  * a name that DNS could not find, or a DNS server that never answered: no connection follows, so there
    is no request to hang the lookup on, and it gets an entry of its own;
  * a device on the way that answered "cannot be reached" (ICMP destination unreachable);
  * a request or a TLS handshake that was cut off before any answer, or was still waiting when the
    recording ended;
  * a connection that opened but shows no request TShark can read: nothing was sent on it, or it is
    another protocol (a database, SSH, mail).

It only says what the packets prove. One unanswered packet proves nothing, a wait that was still going on
is given as "at least", and with a hole in the capture nothing is claimed at all.
"""
from __future__ import annotations

from ..hints import NOT_HTTP, UNUSED
from ..schema import cut_off, lookup_failed, no_reply, tls_alert, unreachable

FIELDS = ["tcp.flags.fin", "tls.alert_message.desc", "icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code"]
FILTER = "icmp.type == 3 || icmpv6.type == 1"
_ICMP = {"0": "network", "1": "host", "2": "host", "3": "port", "5": "host", "6": "network", "7": "host", "9": "filtered",
         "10": "filtered", "11": "network", "12": "host", "13": "filtered"}   # 4 is "packet too big", not a failure
_ICMP6 = {"0": "network", "1": "filtered", "3": "host", "4": "port", "5": "filtered", "6": "filtered"}
# RFC 8446 section 6; close_notify (0) and user_canceled (90) are not failures
ALERTS = {"10": "unexpected_message", "20": "bad_record_mac", "22": "record_overflow", "40": "handshake_failure",
          "42": "bad_certificate", "43": "unsupported_certificate", "44": "certificate_revoked",
          "45": "certificate_expired", "46": "certificate_unknown", "47": "illegal_parameter", "48": "unknown_ca",
          "49": "access_denied", "50": "decode_error", "51": "decrypt_error", "70": "protocol_version",
          "71": "insufficient_security", "80": "internal_error", "86": "inappropriate_fallback",
          "109": "missing_extension", "110": "unsupported_extension", "112": "unrecognized_name",
          "113": "bad_certificate_status_response", "115": "unknown_psk_identity", "116": "certificate_required",
          "120": "no_application_protocol"}
ADDRESS_TYPES = ("1", "28")      # A and AAAA: a program wants to connect. Other types (PTR, SRV, TXT) are not listed.
AGAIN_AFTER_ANSWER_S = 0.1       # a resolver that got an error asks again at once; later it is a new lookup
SOON_S = 10.0                    # a program that asks again this soon is still doing the same thing
AGAIN_AFTER_SILENCE_S = 15.0     # resolvers wait 1 to 10 s before they try again


def _vals(r, key: str) -> list:
    v = r.get(key)
    return [] if v is None else [str(x) for x in v] if isinstance(v, list) else [str(v)]


class Unreachable:
    """The "cannot be reached" answers in a capture. Each quotes the start of the packet it is about, so TShark
    shows the addresses and ports of both; they are taken out of the rows, or they would pass for real packets."""

    def __init__(self, rows: list):
        self.found: dict = {}      # (client, client port, server, server port) -> (frame, what, told by)
        for r in rows:
            v6 = not _vals(r, "icmp.type")
            code = (_vals(r, "icmpv6.code" if v6 else "icmp.code") or [""])[0]
            what = (_ICMP6 if v6 else _ICMP).get(code)
            src, dst = _vals(r, "ip.src") or _vals(r, "ipv6.src"), _vals(r, "ip.dst") or _vals(r, "ipv6.dst")
            sport, dport = (_vals(r, "tcp." + k) or _vals(r, "udp." + k) for k in ("srcport", "dstport"))
            if what and len(src) > 1 and len(dst) > 1 and sport and dport:
                self.found.setdefault((src[-1], sport[-1], dst[-1], dport[-1]), (int(r["frame.number"]), what, src[0]))

    @staticmethod
    def split(rows: list) -> tuple:
        """(rows of real traffic, rows of ICMP answers)"""
        quoted = [r for r in rows if "icmp.type" in r or "icmpv6.type" in r]
        return (rows, []) if not quoted else ([r for r in rows if "icmp.type" not in r and "icmpv6.type" not in r], quoted)

    def of(self, row) -> tuple | None:
        """(frame, what, told by) for the connection or lookup that `row` started."""
        if not self.found:
            return None
        src, dst = _vals(row, "ip.src") or _vals(row, "ipv6.src"), _vals(row, "ip.dst") or _vals(row, "ipv6.dst")
        sport, dport = (_vals(row, "tcp." + k) or _vals(row, "udp." + k) for k in ("srcport", "dstport"))
        return self.found.get((src[-1], sport[-1], dst[-1], dport[-1])) if src and dst and sport and dport else None


def _between(by_frame, a: int, b: int) -> float:
    return (float(by_frame[b]["frame.time_epoch"]) - float(by_frame[a]["frame.time_epoch"])) * 1000


def unanswered(st: dict, by_frame, start: int, last_epoch: float, tls: bool = False) -> dict:
    """Event fields of a request (or, with `tls`, a handshake) in frame `start` that got no answer."""
    if st["synack"] is None or st["gaps"]:   # the other direction may just not have been recorded
        return {}
    if tls:
        alert = next(((n, side, d) for n, side, d in st["alerts"] if n >= start), None)
        if alert:
            n, side, d = alert
            return {"failure": tls_alert("server" if side == "s" else "client", ALERTS[d], _between(by_frame, start, n))}
        if st["tls_sh"] is not None:   # the server did answer; only the end of the handshake is not visible
            return {}
    end = next(((n, side, how) for n, side, how in st["closed"] if n > start), None)
    if end:
        n, side, how = end
        return {"failure": cut_off("server" if side == "s" else "client", how, _between(by_frame, start, n))}
    ms = (last_epoch - float(by_frame[start]["frame.time_epoch"])) * 1000
    return {"pending_ms": round(ms, 3)} if ms > 0 else {}


def opened(st: dict, by_frame) -> tuple:
    """(the `opened` field, correlation text) of a connection that opened and shows no readable request."""
    other = bool(st["client_data"] or st["server_data"])
    out: dict = {"traffic": "other" if other else "none"}
    end = next(iter(st["closed"]), None)
    if end:
        out.update(ended_by="server" if end[1] == "s" else "client", ended_ms=round(_between(by_frame, st["synack"], end[0]), 3))
    if other and st["longest"] and not st["gaps"]:
        ms, a, b = st["longest"]
        out.update(wait_ms=round(ms, 3), wait_from=f"frame {a} to frame {b}")
    return out, (f"{NOT_HTTP}: its requests and answers cannot be told apart, so only the connection itself is timed" if other
                 else f"{UNUSED}: nothing was sent on it in either direction while it was recorded")


def lookups(txs: list, used: set, dead: Unreachable, by_frame) -> list:
    """Lookups that found no address and that no connection followed: [(transactions, failure on, failure)].

    `failure on` is "end" when the DNS server answered with an error and "start" when nothing useful came back.
    Left out, because they prove nothing: a single question without an answer, and a name that was only a
    step on the way to another one (Windows and Linux add the company's domain and try again)."""
    by_name: dict = {}
    for t in sorted(txs, key=lambda t: float(t["qts"])):
        if t["name"] and t["qtype"] in ADDRESS_TYPES:
            by_name.setdefault(t["name"].lower(), []).append(t)
    episodes = []
    for name, ts in by_name.items():
        group: list = []
        for t in ts + [None]:
            if group and (t is None or float(t["qts"]) > max(
                    float(g["ats"]) + AGAIN_AFTER_ANSWER_S if g["ats"] else
                    float(by_frame[g["retrans"][-1]]["frame.time_epoch"] if g["retrans"] else g["qts"]) + AGAIN_AFTER_SILENCE_S
                    for g in group)):
                episodes.append((name, group))
                group = []
            if t is not None:
                group.append(t)
    found = {}      # name -> times at which a lookup of it worked
    for name, group in episodes:
        for t in group:
            if t["ats"] and not t["rcode"]:
                found.setdefault(name, []).append(float(t["qts"]))
    out = []
    for name, group in episodes:
        if any(t["qframe"] in used or (t["ats"] and not t["rcode"]) for t in group):
            continue
        start, end = float(group[0]["qts"]), max(float(t["ats"] or t["qts"]) for t in group)
        near = [other for other, g in episodes if other != name
                and start - 5 <= float(g[0]["qts"]) <= end + 5 and (name.startswith(other + ".") or
                                                                   other.startswith(name + ".") and other in found)]
        if near or any(start < at <= end + SOON_S for at in found.get(name, ())):   # or it worked a moment later
            continue
        answered = [t for t in group if t["ats"]]
        told = next((d for d in (dead.of(by_frame[t["qframe"]]) for t in group) if d), None)
        if answered:
            last = max(answered, key=lambda t: float(t["ats"]))
            out.append((group, "end", last["rcode"]))
            continue
        if told:
            out.append((group, "start", unreachable(told[1], told[2])))
            continue
        tries = max(sum(1 + len(t["retrans"]) for t in group if t["qtype"] == q) for q in {t["qtype"] for t in group})
        last_try = max(float(by_frame[n]["frame.time_epoch"]) for t in group for n in [t["qframe"]] + t["retrans"])
        if tries > 1:
            out.append((group, "start", no_reply(tries, (last_try - start) * 1000)))
    return out


def lookup_events(ev, by_frame, cap: str, group: list, where: str, failure: str) -> list:
    """The events of one failed lookup: dns, and every later step skipped."""
    first = group[0]
    frames = sorted(n for t in group for n in [t["qframe"]] + t["retrans"])
    rid = f"{cap}:dns{first['qframe']}#1"
    common = dict(request_id=rid, host=first["name"], correlation=(
        f"no connection followed the lookup of {first['name']}, so it is listed by itself and named by its first packet"))
    again = f"; asked again in frames {', '.join(map(str, frames[1:]))}" if len(frames) > 1 else ""
    out = [ev(first["qts"], "dns", "start", f"dns-q:{first['qframe']}",
              f"frame {first['qframe']} query {first['name']} to {first['server']}{again}",
              **({"failure": failure} if where == "start" else {}), **common)]
    if where == "end":
        last = max((t for t in group if t["ats"]), key=lambda t: float(t["ats"]))
        ms = (float(last["ats"]) - float(first["qts"])) * 1000
        out.append(ev(last["ats"], "dns", "end", f"dns-r:{last['aframe']}",
                      f"frame {last['aframe']} {lookup_failed(failure, ms)}: answer {first['name']}", failure=failure, **common))
    for phase in ("tcp", "tls", "app", "transfer"):
        out.append(ev(first["qts"], phase, "skipped", f"dns{first['qframe']}:{phase}-unopened",
                      "the connection never opened, because the name gave no address", **common))
    return out
