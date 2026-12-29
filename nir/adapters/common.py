"""Helpers shared by the converters that turn upstream outputs into schema-v1 events."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from decimal import Decimal

from ..schema import parse_ts


def iso_from_epoch(epoch: str | float | Decimal) -> str:
    """Epoch seconds (string keeps full precision) -> ISO-8601 UTC with microseconds."""
    d = Decimal(str(epoch))
    secs = int(d)
    micros = int(((d - secs) * 1_000_000).to_integral_value())
    if micros == 1_000_000:
        secs, micros = secs + 1, 0
    dt = datetime.fromtimestamp(secs, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{micros:06d}Z"


def epoch_of(started_at) -> Decimal:
    """What the user or a sidecar gives as a start (epoch seconds, or an ISO date with its zone) as epoch seconds."""
    s = str(started_at).strip()
    if s.replace(".", "", 1).isdigit():
        return Decimal(s)
    return Decimal(parse_ts(s)) / 1_000_000


def write_jsonl(events: list, out, header: list[str] | None = None, base: dict | None = None) -> None:
    """One JSON object per line. `base` holds the fields that every event has in common."""
    base = base or {}
    for line in header or []:
        out.write("# " + line + "\n")
    for ev in events:
        out.write(json.dumps({k: v for k, v in {**base, **ev}.items() if v is not None}) + "\n")


def connect_trip(ms: float, source: str) -> dict:
    """Schema 1.9 `trip` from a program's own connect time. Systems send a lost SYN again after one
    second at the earliest, so a longer connect may hide a loss and is not used as a trip."""
    return {"unknown": "slow_setup"} if ms >= 1000 else {"ms": round(ms, 3), "from": source}
