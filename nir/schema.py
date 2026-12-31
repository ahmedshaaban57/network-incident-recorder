"""Event schema (v1) validation and normalisation.

See docs/SCHEMA.md for the human-readable definition. Every imported line is
validated here; invalid lines are rejected (and recorded) rather than guessed at.
"""
from __future__ import annotations

import hashlib
import re
import json
from datetime import datetime, timezone

PHASES = ("dns", "tcp", "tls", "app", "transfer")
# Core phases must be evidenced for every request; missing evidence makes them "unknown".
# Optional phases (tls, transfer) without any evidence are simply "not recorded".
CORE_PHASES = ("dns", "tcp", "app")
# A composite span for sources that cannot separate DNS from TCP (e.g. mitmproxy's HAR,
# finding M1). Used only when the separate phases are not measured.
COMPOSITES = {"dns+tcp": ("dns", "tcp"),
              # k6 "blocked": DNS plus any wait for a free connection (k6 v2.4.0, see docs/evidence/RESEARCH.md)
              "dns+wait": ("dns",)}
ALL_PHASES = PHASES + tuple(COMPOSITES)
EDGES = ("start", "end", "skipped")
REQUIRED = ("ts", "branch", "service", "phase", "edge")
OPTIONAL = ("event_id", "request_id", "conn_id", "host", "detail", "observer", "correlation")
# Added in schema 1.2 and later: stored in the raw line only (no database column), left out of the
# content hash when absent, so events that do not use them hash exactly as before.
EXTENDED = ("caveat", "gap", "failure", "server", "program", "program_note", "trip", "http_status", "pending_ms", "opened")
_NOT_TEXT = ("trip", "pending_ms", "opened")   # the extended fields that are not plain strings
_TEXT = ("event_id", "request_id", "conn_id", "host", "observer", "correlation") + tuple(k for k in EXTENDED if k not in _NOT_TEXT)
_KNOWN = {*REQUIRED, *OPTIONAL, *EXTENDED, "kind", "schema"}
# Why a source that knows the connection still has no usable round trip (`trip.unknown`, schema 1.9)
TRIP_UNKNOWN = ("no_setup", "setup_resent", "resent", "slow_setup", "proxy", "reused", "mixed")
CLAIM_REQUIRED = ("ts", "branch", "service", "author", "text")
CLAIM_OPTIONAL = ("request_id", "asserted_phase")


def connection_refused() -> str:
    """`failure` of a tcp end edge: the server answered the SYN with RST (schema 1.6)."""
    return "connection refused"


def no_reply(tries: int, ms: float) -> str:
    """`failure` of a tcp start edge: nothing answered (schema 1.6). `ms` is first try to last try, so
    the program waited at least that long."""
    return f"no reply to {tries} attempts in {ms:.0f} ms"


def unreachable(what: str, told_by: str) -> str:
    """`failure` of a tcp or dns start edge: a device on the way answered "cannot be reached" (ICMP, schema 1.10).
    `what` is one of UNREACHABLE."""
    return f"unreachable ({what}), told by {told_by}"


UNREACHABLE = ("network", "host", "port", "filtered")


def cut_off(by: str, how: str, ms: float) -> str:
    """`failure` of an app or tls start edge: the connection ended before any answer (schema 1.10).
    `by` is "server" or "client", `how` is "reset" or "closed"."""
    return f"{how} by the {by} after {ms:.0f} ms with no answer"


def tls_alert(by: str, name: str, ms: float) -> str:
    """`failure` of a tls start edge: one side stopped the handshake and said why (schema 1.10)."""
    return f"TLS alert {name} from the {by} after {ms:.0f} ms"


def lookup_failed(rcode: str, ms: float | None = None) -> str:
    """One wording for a DNS answer that is not NOERROR, shared by the converters and the reports."""
    return f"lookup failed: {rcode}" + ("" if ms is None else f" after {ms:.1f} ms" if ms < 10 else f" after {ms:.0f} ms")


class SchemaError(ValueError):
    pass


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_FRACTION = re.compile(r"\.(\d+)(?=[+-]\d\d:?\d\d$|$)")


def parse_ts(value: str) -> int:
    """Parse an ISO-8601 timestamp that carries a timezone; return epoch microseconds."""
    if not isinstance(value, str):
        raise SchemaError("ts must be an ISO-8601 string")
    # Python 3.10's fromisoformat only takes 3 or 6 fraction digits: pad or cut to 6 first
    # (found by CI on 3.10: "...01.5Z" was rejected there and accepted on 3.11+).
    if len(value) == 27 and value[19] == "." and value[26] == "Z":   # how nir's own converters write it
        text = value[:26] + "+00:00"
    else:
        text = _FRACTION.sub(lambda m: "." + (m.group(1) + "000000")[:6], value.strip().replace("Z", "+00:00").replace("z", "+00:00"))
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise SchemaError(f"unparseable ts {value!r}") from exc
    if dt.tzinfo is None:
        raise SchemaError(f"ts {value!r} has no timezone; refusing to guess")
    delta = dt - _EPOCH
    return (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds


def format_us(us: int) -> str:
    dt = datetime.fromtimestamp(us / 1_000_000, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _check_str(rec: dict, key: str, required: bool) -> None:
    if key not in rec or rec[key] is None:
        if required:
            raise SchemaError(f"missing required field {key!r}")
        return
    if not isinstance(rec[key], str) or not rec[key].strip():
        raise SchemaError(f"field {key!r} must be a non-empty string")


def _check_trip(rec: dict) -> None:
    """`trip` (schema 1.9): the round trip to stand for this request's network travel, or why there is none."""
    trip = rec.get("trip")
    if trip is None:
        return
    if not isinstance(trip, dict) or rec.get("phase") != "app" or rec.get("edge") != "start":
        raise SchemaError("'trip' must be an object on an app start edge")
    if "unknown" in trip:
        if set(trip) != {"unknown"} or trip["unknown"] not in TRIP_UNKNOWN:
            raise SchemaError(f"trip: 'unknown' must stand alone and be one of {TRIP_UNKNOWN}")
        return
    if set(trip) - {"ms", "from", "age_s", "client_leg_ms", "ack_ms"}:
        raise SchemaError("trip: only 'ms', 'from', 'age_s', 'client_leg_ms' and 'ack_ms' are allowed")
    _check_str(trip, "from", True)
    for key in ("ms",) + tuple(k for k in ("age_s", "client_leg_ms", "ack_ms") if k in trip):
        _number(trip, key, "trip: ")


def _check_opened(rec: dict) -> None:
    """`opened` (schema 1.10): what happened on a connection that opened but shows no readable request."""
    o = rec.get("opened")
    if o is None:
        return
    if not isinstance(o, dict) or rec.get("phase") != "tcp" or rec.get("edge") != "end":
        raise SchemaError("'opened' must be an object on a tcp end edge")
    if set(o) - {"traffic", "ended_by", "ended_ms", "wait_ms", "wait_from"} or o.get("traffic") not in ("none", "other"):
        raise SchemaError("opened: 'traffic' must be 'none' or 'other', with 'ended_by', 'ended_ms', 'wait_ms', 'wait_from'")
    if ("ended_by" in o) != ("ended_ms" in o) or o.get("ended_by", "server") not in ("server", "client"):
        raise SchemaError("opened: 'ended_by' (server or client) and 'ended_ms' belong together")
    if ("wait_ms" in o) != ("wait_from" in o):
        raise SchemaError("opened: 'wait_ms' and 'wait_from' belong together")
    if "wait_from" in o:
        _check_str(o, "wait_from", True)
    for key in ("ended_ms", "wait_ms"):
        if key in o:
            _number(o, key, "opened: ")


def normalise_event(rec: dict) -> dict:
    if not isinstance(rec, dict):
        raise SchemaError("record is not a JSON object")
    kind = rec.get("kind", "event")
    if kind != "event":
        raise SchemaError(f"expected kind 'event', got {kind!r}")
    for key in REQUIRED[1:]:
        _check_str(rec, key, True)
    for key in _TEXT:
        if key in rec:
            _check_str(rec, key, False)
    _check_trip(rec)
    _check_opened(rec)
    if rec.get("pending_ms") is not None:
        _number(rec, "pending_ms")
        if rec.get("edge") != "start" or rec.get("phase") not in ("app", "tls"):
            raise SchemaError("'pending_ms' belongs on an app or tls start edge")
    if rec["phase"] not in ALL_PHASES:
        raise SchemaError(f"phase must be one of {ALL_PHASES}, got {rec['phase']!r}")
    if rec["edge"] not in EDGES:
        raise SchemaError(f"edge must be one of {EDGES}, got {rec['edge']!r}")
    unknown = rec.keys() - _KNOWN
    if unknown:
        raise SchemaError(f"unknown fields {sorted(unknown)}")
    out = {k: rec.get(k) for k in REQUIRED + OPTIONAL}
    out.update({k: rec[k] for k in EXTENDED if rec.get(k) is not None})
    out["ts_us"] = parse_ts(rec.get("ts"))
    return out


def normalise_claim(rec: dict) -> dict:
    for key in CLAIM_REQUIRED:
        if key != "ts":
            _check_str(rec, key, True)
    _check_str(rec, "request_id", False)
    if rec.get("asserted_phase") not in (None,) + PHASES:
        raise SchemaError(f"asserted_phase must be one of {PHASES}")
    out = {k: rec.get(k) for k in CLAIM_REQUIRED + CLAIM_OPTIONAL}
    out["ts_us"] = parse_ts(rec.get("ts"))
    return out


_SERVER_NUMBERS = ("connections", "segments", "resent", "received_bytes", "trips", "trip_min_ms", "trip_median_ms")


def _number(rec: dict, key: str, where: str = "") -> None:
    v = rec.get(key)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not 0 <= v < 1e15:
        raise SchemaError(f"{where}{key!r} must be a number that is not negative")


def normalise_network(rec: dict) -> dict:
    """A `network` record (schema 1.5): how the connection to each server behaved in one capture."""
    for key in ("branch", "service", "event_id"):
        _check_str(rec, key, True)
    _number(rec, "seconds")
    _number(rec, "peak_mbps")
    for name, needed in (("servers", ("connections", "segments", "resent", "received_bytes")),
                         ("resolvers", ("answers", "fastest_ms"))):
        items = rec.get(name, [] if name == "resolvers" else None)
        if not isinstance(items, list) or not all(isinstance(s, dict) for s in items):
            raise SchemaError(f"{name!r} must be a list of objects")
        for s in items:
            _check_str(s, "address", True)
            _check_str(s, "name", False)
            if not isinstance(s.get("local"), bool):
                raise SchemaError("'local' must be true or false")
            for key in needed + tuple(k for k in _SERVER_NUMBERS if k in s and k not in needed):
                _number(s, key, f"{name}: ")
            if name == "servers" and s.get("trips") and not ("trip_min_ms" in s and "trip_median_ms" in s):
                raise SchemaError("a server with 'trips' needs 'trip_min_ms' and 'trip_median_ms'")
    return {k: rec[k] for k in ("branch", "service", "event_id", "ts")} | {"ts_us": parse_ts(rec.get("ts"))}


_sorted_json = json.JSONEncoder(sort_keys=True).encode


def content_hash(ev: dict) -> str:
    """Hash of the semantic content of an event (time normalised to microseconds)."""
    payload = {k: ev.get(k) for k in REQUIRED + OPTIONAL if k not in ("ts", "event_id")}
    payload.update({k: ev[k] for k in EXTENDED if ev.get(k) is not None})
    payload["ts_us"] = ev["ts_us"]
    return hashlib.sha256(_sorted_json(payload).encode()).hexdigest()


def dedupe_key(ev: dict, content: str) -> str:
    """Events with a source event_id are deduplicated on it; otherwise on content."""
    if ev.get("event_id"):
        return "id:" + ev["event_id"]
    return "content:" + content
