"""Convert a pcap/pcapng into schema-v1 events, using TShark (run as a separate program).

What is measured, per HTTP/1.x request found in the capture:
  dns       first query -> answer, for the lookup that preceded this request's connection.
            An answer whose response code is not NOERROR (SERVFAIL, NXDOMAIN, ...) is still a
            measured time, but the end edge carries `failure` and the detail says "lookup failed".
            Retransmitted queries are emitted as duplicates of the start edge: finding T1.
  tcp       client SYN -> server SYN-ACK; "skipped" when the request reused a connection (C1).
            A retransmitted SYN does not restart the clock; the detail names the frames.
  tls       ClientHello -> the frame that completes the handshake for the client: the later of
            the client's and the server's ChangeCipherSpec/Finished flights (TLS 1.3: the client's
            Finished; full TLS 1.2: the server's Finished). "skipped" for cleartext streams and
            for later requests on a reused TLS connection.
            HTTPS payload is only readable with the session keys (SSLKEYLOGFILE, `--tls-keylog`).
            Without them a TLS stream yields TCP, TLS and (via SNI) DNS only: app and transfer
            stay unknown, because TLS 1.3 session tickets sent after the handshake look exactly
            like response data on the wire (finding L1).
  app       request frame -> first response payload byte (time to first byte, T2/C3)
  transfer  first response payload byte -> frame that completes the response
            (for both, segments TShark flags as retransmitted inside the phase are counted in the
            detail; durations are never adjusted)
  A phase whose frame range holds a segment TShark flags as lost (the capture missed it) carries
  the optional `gap` attribute (schema 1.3) on its edges; the timeline then reports that phase
  ambiguous instead of observed.

What is measured per QUIC connection (HTTP/3; findings Q1-Q4):
  tcp       "skipped": there is no TCP; QUIC runs over UDP and sets the connection up inside its
            own handshake, without a separate round trip (Q3)
  tls       the QUIC handshake, which is a TLS 1.3 handshake carried in QUIC packets: the client's
            first Initial packet -> the client's Finished. With a TLS key log TShark decrypts the
            Handshake packets and the Finished is read directly. Without keys the Finished is the
            client's last Handshake packet sent before its first 1-RTT (short header) packet (Q1).
            A resent ClientHello (lost Initial), a Retry and 0-RTT data are noted, the clock is not
            restarted (Q4).
  dns       joined by SNI and order, exactly as for TCP (inferred, marked)
  app, transfer  not measured: requests, responses and session tickets are all inside encrypted
            1-RTT packets, so nothing on the wire tells a response byte from anything else (Q2)

Correlation:
  * request_id comes from a single, unambiguous X-Request-ID header. Several distinct values
    (curl applies every -H to every URL: finding C2) do not pick one; the request is then
    named by its position on its TCP stream and the ambiguity is recorded in `correlation`.
    The same value on several exchanges (finding B3) keeps the id on the earliest one only.
  * TCP and HTTP evidence is joined exactly, by TCP stream.
  * DNS has no identifier on the wire. A lookup is joined to a request only when its name
    equals the Host header and it is the only lookup of that name between the previous
    connection to that host and this connection's SYN. Such joins carry a `correlation` note
    and are shown as inferred. Anything else is emitted without request_id (reported unjoined).
"""
from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import subprocess
import sys
from array import array

from ..hints import HTTPS_NO_KEYS, QUIC_MARK
from ..importer import file_sha256
from ..schema import lookup_failed
from .common import iso_from_epoch

FIELDS = [
    "frame.number", "frame.time_epoch",
    "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack", "tcp.len",
    "udp.srcport", "udp.dstport",
    "dns.id", "dns.flags.response", "dns.qry.name", "dns.qry.type",
    "dns.retransmission", "dns.retransmit_request_in", "dns.response_to", "dns.time",
    "http.request", "http.response", "http.host", "http.request.method", "http.request.uri",
    "http.request.line", "http.response.code", "http.request_in",
    "tls.handshake.type", "tls.record.content_type", "tls.record.opaque_type",
    "tls.handshake.extensions.supported_version", "tls.handshake.extensions_server_name",
    "quic.connection.number", "quic.header_form", "quic.long.packet_type",
    "quic.long.packet_type_v2", "quic.version", "quic.crypto.offset",
    "tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
    "tcp.analysis.spurious_retransmission",
    "tcp.analysis.lost_segment", "tcp.analysis.ack_lost_segment",
    "dns.flags.rcode",
]
# RFC 1035 / 6895 response codes; anything else is shown as "RCODE n"
RCODES = {"0": "NOERROR", "1": "FORMERR", "2": "SERVFAIL", "3": "NXDOMAIN", "4": "NOTIMP", "5": "REFUSED"}
GAPS = ("tcp.analysis.lost_segment", "tcp.analysis.ack_lost_segment")
RETRANSMISSION = ("tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
                  "tcp.analysis.spurious_retransmission")
QUIC_V2 = "0x6b3343cf"
# Long-header packet types (RFC 9000 17.2; RFC 9369 3.2 renumbers them for QUIC v2)
_LONG_TYPES = {"v1": {"0": "initial", "1": "0rtt", "2": "handshake", "3": "retry"},
               "v2": {"1": "initial", "2": "0rtt", "3": "handshake", "0": "retry"}}


class PcapError(RuntimeError):
    pass


class _Row:
    """One packet's fields, read like a dict. Rows with the same fields share one name -> position
    table and keep only a tuple of values: a dict per packet took most of NIR's memory on a big
    capture (hard-test bug B1)."""
    __slots__ = ("shape", "values")

    def __init__(self, shape: dict, values: tuple):
        self.shape, self.values = shape, values

    def __contains__(self, key) -> bool:
        return key in self.shape

    def __getitem__(self, key):
        return self.values[self.shape[key]]

    def get(self, key, default=None):
        i = self.shape.get(key)
        return default if i is None else self.values[i]


class _ByFrame:
    """Frame number -> row, by binary search in the rows themselves (no second table)."""

    def __init__(self, rows: list):
        self.numbers = array("Q", (int(r["frame.number"]) for r in rows))
        self.rows = rows
        if any(a > b for a, b in zip(self.numbers, self.numbers[1:])):
            self.rows = sorted(rows, key=lambda r: int(r["frame.number"]))
            self.numbers = array("Q", sorted(self.numbers))

    def __getitem__(self, n: int):
        i = bisect.bisect_left(self.numbers, n)
        if i == len(self.numbers) or self.numbers[i] != n:
            raise KeyError(n)
        return self.rows[i]


def _true(v) -> bool:
    return v is not None and str(v).lower() in ("true", "1")


def _vals(r: dict, key: str) -> list:
    v = r.get(key)
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, list) else [str(v)]


def _request_ids(lines) -> set:
    """X-Request-ID values; without one, the trace id of a W3C traceparent header (OpenTelemetry)."""
    xr = {l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("x-request-id:")}
    if xr:
        return xr
    out = set()
    for l in lines:
        if l.lower().startswith("traceparent:"):
            parts = l.split(":", 1)[1].strip().split("-")
            if len(parts) >= 4 and len(parts[1]) == 32:
                out.add(parts[1].lower())
    return out


# Pure TCP ACKs carry nothing NIR measures (no payload, no SYN/FIN/RST, no TShark analysis flag);
# leaving them out halves the rows of a big capture (hard-test bug B1, memory).
DISPLAY_FILTER = ("dns || quic || (tcp && (tcp.len > 0 || tcp.flags.syn == 1 || tcp.flags.fin == 1 "
                  "|| tcp.flags.reset == 1 || tcp.analysis.flags || http || tls))")

_FRAME_TEXT = re.compile(r"\b(frames?) (\d+(?:(?:, |-)\d+)*)")


def _map_frames(text, back: dict):
    """Rewrite "frame 12", "frames 3, 7" and "frames 3-9" with the original file's numbers."""
    if not text or not back:
        return text

    def one(m):
        nums = re.split(r"(, |-)", m.group(2))
        return m.group(1) + " " + "".join(str(back.get(int(x), x)) if x.isdigit() else x for x in nums)
    return _FRAME_TEXT.sub(one, text)


def _refuse_text(path: str) -> None:
    """Stop early on a JSON or XML file given as a capture. TShark 4.6 can read JSON files itself and
    took more than 15 s on a deeply nested one in the fuzz tests; a capture never starts like this."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(256).lstrip(b"\xef\xbb\xbf \t\r\n")
    except OSError:
        return  # TShark gives the clear message for a missing or unreadable file
    if head[:1] in (b"[", b"{"):
        raise PcapError(f"{os.path.basename(path)} is a JSON text file, not a packet capture; "
                        "for a HAR file use 'har', for OpenTelemetry 'otel', for a Sysmon export 'sysmon'")
    if head[:1] == b"<":
        raise PcapError(f"{os.path.basename(path)} is an XML or HTML text file, not a packet capture; "
                        "for a Sysmon XML export use 'sysmon'")


def run_tshark(path: str, tshark: str | None = None, keylog: str | None = None,
               warnings: list | None = None, notes: list | None = None,
               frame_map: dict | None = None) -> list[dict]:
    """Rows for every dns/tcp/quic packet, in time order.

    TShark's TCP and DNS analysis follow the order of the file. A capture whose packets are not in
    time order (merged captures, some capture cards) gave fewer or different numbers (hard-test bug
    O1). Such a file is read through a copy sorted by time with `reordercap` (part of every TShark
    install); frame numbers are mapped back to the original file, and a note says so."""
    tshark = tshark or os.environ.get("NIR_TSHARK") or shutil.which("tshark")
    if not tshark:
        raise PcapError("tshark not found; install Wireshark's tshark 4.x or set NIR_TSHARK")
    _refuse_text(path)
    rows = _tshark_rows(path, tshark, keylog, warnings)
    if not _out_of_order(rows):
        return rows
    reordercap = os.environ.get("NIR_REORDERCAP") or _sibling(tshark, "reordercap") or shutil.which("reordercap")
    if not reordercap:
        if notes is not None:
            notes.append("packets are not in time order and reordercap was not found, so some phases may be "
                         "ambiguous or missing; install Wireshark's reordercap to fix this")
        return rows
    import tempfile
    with tempfile.TemporaryDirectory(prefix="nir-reorder-") as tmp:
        fixed = os.path.join(tmp, "sorted" + os.path.splitext(path)[1])
        proc = subprocess.run([reordercap, path, fixed], capture_output=True, text=True)
        if proc.returncode != 0 or not os.path.exists(fixed):
            if notes is not None:
                notes.append(f"packets are not in time order and reordercap failed ({proc.stderr.strip()[:200]}); "
                             "some phases may be ambiguous or missing")
            return rows
        back = _sorted_to_original(tshark, path)
        rows = _tshark_rows(fixed, tshark, keylog, None)
    # Rows keep the sorted copy's numbering (the analysis needs time order); convert() maps every
    # "frame N" it writes back to the original file through `frame_map`.
    if frame_map is not None:
        frame_map.update(back)
    if notes is not None:
        notes.append("packets were not in time order; NIR read a copy sorted by time (reordercap) and frame "
                     "numbers refer to the original file")
    return rows


def _sibling(tshark: str, name: str) -> str | None:
    """reordercap next to the given tshark (Windows installs are not on PATH)."""
    folder = os.path.dirname(tshark)
    for cand in (name, name + ".exe"):
        p = os.path.join(folder, cand)
        if folder and os.path.isfile(p):
            return p
    return None


def _out_of_order(rows: list) -> bool:
    last = None
    for r in rows:
        try:
            t = float(r["frame.time_epoch"])
        except (KeyError, TypeError, ValueError):
            continue
        if last is not None and t < last:
            return True
        last = t
    return False


def _sorted_to_original(tshark: str, path: str) -> dict:
    """Frame number in the time-sorted copy -> frame number in the original (stable sort, as reordercap)."""
    proc = subprocess.run([tshark, "-n", "-r", path, "-T", "fields", "-e", "frame.number", "-e", "frame.time_epoch"],
                          capture_output=True, text=True)
    frames = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[0].isdigit():
            try:
                frames.append((float(parts[1]), int(parts[0])))
            except ValueError:
                pass
    frames.sort(key=lambda x: x[0])
    return {i: n for i, (_, n) in enumerate(frames, 1)}


def _tshark_rows(path: str, tshark: str, keylog: str | None = None,
                 warnings: list | None = None) -> list[dict]:
    """Rows for every dns/tcp/quic packet in file order. A capture cut short (TShark exits non-zero, saying the
    file was cut short or is damaged, but prints valid JSON on stdout) still returns the packets read, and the reason is appended to `warnings`;
    any other non-zero exit raises PcapError."""
    cmd = [tshark, "-n", "-2", "-r", path, "-Y", DISPLAY_FILTER, "-T", "json"]
    if keylog:
        if not os.path.isfile(keylog):
            raise PcapError(f"TLS key log not found: {keylog}")
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    for f in FIELDS:
        cmd += ["-e", f]
    # TShark's JSON goes to a temporary file and is read one packet at a time: a 427 MB capture
    # needed 7.9 GiB when the whole output was held in memory (hard-test bug B1).
    import tempfile
    with tempfile.TemporaryDirectory(prefix="nir-tshark-") as tmp:
        out = os.path.join(tmp, "tshark.json")
        returncode, stderr = _run_to_file(cmd, out)
        damaged = returncode not in (0, 1) and ("cut short" in stderr or "appears to be damaged" in stderr)
        if returncode != 0 and not damaged:
            raise PcapError(f"tshark failed ({returncode}): {stderr.strip()[-500:]}")
        rows, complete = [], os.path.getsize(out) == 0 and returncode == 0   # no packets: empty output
        shared: dict = {}
        shapes: dict = {}
        with open(out, encoding="utf-8", errors="replace") as fh:
            for pkt in _iter_json_array(fh):
                if pkt is _END:
                    complete = True
                    break
                layers = pkt["_source"]["layers"]
                # Share the field names and short values between rows: each packet is decoded on
                # its own, so without this every row held its own copies (B1, memory).
                values = []
                for k, v in layers.items():
                    v = v if k == "http.request.line" else (v[0] if len(v) == 1 else v)
                    if isinstance(v, str) and len(v) <= 24:
                        v = shared.setdefault(v, v)
                    values.append(v)
                names = tuple(layers)
                shape = shapes.get(names)
                if shape is None:
                    shape = shapes[names] = {sys.intern(k): i for i, k in enumerate(names)}
                rows.append(_Row(shape, tuple(values)))
    # The exit status for a damaged file differs between TShark versions (2 in 4.2, 14 in newer
    # releases, found by CI), so the message decides; 1 is a usage error and always fails.
    if not complete:
        raise PcapError(f"tshark failed ({returncode}): output is not complete JSON; {stderr.strip()[-300:]}")
    if damaged and warnings is not None:
        msg = next((l for l in stderr.splitlines() if l.startswith("tshark:")), stderr.strip())
        warnings.append(msg[msg.find("appears to"):].rstrip(".") if "appears to" in msg else msg)
    rows.sort(key=lambda r: int(r["frame.number"]))
    return rows


def _run_to_file(cmd: list, out: str) -> tuple[int, str]:
    """Run TShark with stdout written to `out`; return (exit status, stderr text)."""
    with open(out, "wb") as fh:
        proc = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE)
    return proc.returncode, proc.stderr.decode("utf-8", "replace")


_END = object()


def _iter_json_array(fh, chunk: int = 1 << 20):
    """Yield the elements of the JSON array in `fh` one by one, then _END if the array is closed.
    Only one element (plus a read chunk) is in memory at a time."""
    dec = json.JSONDecoder()
    buf, pos, eof, started = "", 0, False, False

    def more() -> bool:
        nonlocal buf, pos, eof
        data = fh.read(chunk)
        if not data:
            eof = True
            return False
        buf, pos = buf[pos:] + data, 0
        return True

    while True:
        while pos < len(buf) and buf[pos] in " \t\r\n,":
            pos += 1
        if pos >= len(buf):
            if eof or not more():
                return
            continue
        if not started:
            if buf[pos] != "[":
                return
            started, pos = True, pos + 1
            continue
        if buf[pos] == "]":
            yield _END
            return
        try:
            obj, end = dec.raw_decode(buf, pos)
        except ValueError:
            if eof or not more():
                return
            continue
        pos = end
        yield obj


def tshark_version(tshark: str | None = None) -> str:
    tshark = tshark or os.environ.get("NIR_TSHARK") or shutil.which("tshark")
    out = subprocess.run([tshark, "--version"], capture_output=True, text=True).stdout
    return out.splitlines()[0] if out else "unknown"


def _tls_handshake(st: dict) -> int | None:
    """Frame that completes the TLS handshake for the client, or None if it is not visible."""
    sh = st["tls_sh"]
    if sh is None:
        return None
    c = next((n for n, side, ct in st["tls_recs"] if side == "c" and n >= sh and "20" in ct), None)
    s = next((n for n, side, ct in st["tls_recs"] if side == "s" and n >= sh and "20" in ct), None)
    if st["tls13"]:  # a TLS 1.3 peer may skip the compatibility ChangeCipherSpec
        if c is None:
            c = next((n for n, side, ct in st["tls_recs"] if side == "c" and n > sh), None)
        if s is None:
            s = sh
    if c is None or s is None:
        return None
    return max(c, s)


def _carried_request(st: dict) -> bool:
    """True if the client sent a request on this connection: an HTTP request TShark could read, or
    an encrypted TLS record after the handshake (a spare connection only does the handshake)."""
    if st["requests"]:
        return True
    hs = _tls_handshake(st)
    if hs is None:
        return not st["tls"] and bool(st["server_data"])   # plain TCP that is not HTTP
    return any(side == "c" and n > hs for n, side, _ in st["tls_recs"])


def _retrans_note(st: dict, after: int, upto: int) -> str:
    """Detail suffix counting the segments TShark flagged as retransmitted in frames (after, upto]."""
    frames = [n for n in st["retr"] if after < n <= upto]
    if not frames:
        return ""
    return (f"; {len(frames)} retransmitted segment(s) in this phase (frame"
            f"{'s' if len(frames) > 1 else ''} {', '.join(map(str, frames))}); duration not adjusted")


def _late_retrans_note(st: dict, resp_n: int, limit: int) -> str:
    """Retransmissions after the last response frame (seen on a server-side capture when the client
    lost the response): the client got the data later than this frame shows (hard-test gap L1)."""
    frames = [n for n in st["retr"] if resp_n < n <= limit]
    if not frames:
        return ""
    return (f"; {len(frames)} segment(s) retransmitted after this frame (frame{'s' if len(frames) > 1 else ''} "
            f"{', '.join(map(str, frames))}): the other side may have received the response later than "
            "this capture shows")


def _gap(st: dict, lo, hi) -> dict:
    """`gap` attribute when TShark saw a missing segment inside frames lo..hi of this stream."""
    if lo is None or hi is None:
        return {}
    hit = next(((n, k) for n, k in st["gaps"] if lo <= n <= hi), None)
    return {"gap": f"segment(s) missing before frame {hit[0]} (TShark {hit[1]})"} if hit else {}


def _rcode(answer: dict | None) -> str | None:
    """Name of a non-NOERROR response code of a DNS answer row, else None."""
    code = answer.get("dns.flags.rcode") if answer else None
    if code is None or str(code) == "0":
        return None
    return RCODES.get(str(code), f"RCODE {code}")


def _handshake_note(st: dict, kind: str) -> str:
    """Detail suffix when the SYN or SYN-ACK was sent again; the clock keeps the first one."""
    frames = st[kind + "_retr"]
    if not frames:
        return ""
    label = "SYN" if kind == "syn" else "SYN-ACK"
    return (f"; {label} retransmitted (frames {', '.join(map(str, [st[kind]] + frames))}); "
            f"measured from the first {label}")


def _tls_events(ev, by_frame, st: dict, sid, common: dict) -> list:
    out = []
    ch = st["tls_ch"]
    if ch is None:
        return out
    ver = "TLS 1.3" if st["tls13"] else ("TLS 1.2 or older" if st["tls_sh"] else "version unknown")
    end = _tls_handshake(st)
    gap = _gap(st, ch, end)
    out.append(ev(by_frame[ch]["frame.time_epoch"], "tls", "start", f"tcp{sid}:tls-ch",
                  f"frame {ch} ClientHello" + (f" (SNI {st['sni']})" if st["sni"] else ""), **gap, **common))
    if end is not None:
        who = "client" if any(n == end and side == "c" for n, side, _ in st["tls_recs"]) else "server"
        out.append(ev(by_frame[end]["frame.time_epoch"], "tls", "end", f"tcp{sid}:tls-done",
                      f"frame {end} {who} Finished completes the {ver} handshake "
                      f"(ServerHello frame {st['tls_sh']})" + _retrans_note(st, ch, end), **gap, **common))
    return out


def _quic_types(r: dict) -> set:
    """Long-header packet types in one QUIC datagram (coalesced packets give several)."""
    v2 = QUIC_V2 in _vals(r, "quic.version")
    table = _LONG_TYPES["v2" if v2 else "v1"]
    return {table[t] for t in _vals(r, "quic.long.packet_type_v2" if v2 else "quic.long.packet_type")
            if t in table}


def _quic_connections(rows) -> list[dict]:
    """Group QUIC datagrams by TShark's connection number and find the handshake frames.

    Only connections whose ClientHello is in the capture are returned: without it neither the
    client nor the start of the handshake is known.
    """
    conns: dict[str, list] = {}
    for r in rows:
        num = _vals(r, "quic.connection.number")
        if num and _vals(r, "quic.header_form"):
            conns.setdefault(num[0], []).append(r)
    out = []
    for num, rs in sorted(conns.items(), key=lambda kv: int(kv[1][0]["frame.number"])):
        ch = next((r for r in rs if "1" in _vals(r, "tls.handshake.type")
                   and "initial" in _quic_types(r)), None)
        if ch is None:
            continue
        cport = ch.get("udp.srcport")
        cli = [r for r in rs if r.get("udp.srcport") == cport]
        srv = [r for r in rs if r.get("udp.srcport") != cport]
        fn = lambda r: int(r["frame.number"])  # noqa: E731
        initials = [r for r in cli if "initial" in _quic_types(r)]
        # Datagrams that carry the start of the ClientHello (CRYPTO offset 0 in an Initial): more
        # than one means it was sent again (lost Initial, or after a Retry). A datagram that also
        # holds a Handshake packet is skipped: with a key log TShark decrypts that packet, and its
        # Finished starts at CRYPTO offset 0 of the Handshake level.
        ch_sends = [fn(r) for r in initials if "0" in _vals(r, "quic.crypto.offset")
                    and "handshake" not in _quic_types(r)]
        first_short = next((r for r in cli if "0" in _vals(r, "quic.header_form")), None)
        fin = next((r for r in cli if "20" in _vals(r, "tls.handshake.type")), None)
        hs_before = [r for r in cli if "handshake" in _quic_types(r)
                     and first_short is not None and fn(r) <= fn(first_short)]
        # Without keys: the Finished can only follow the server's Finished, so it is one of the
        # client Handshake packets sent after the server's last Handshake packet and no later
        # than the client's first 1-RTT packet. nir uses the last; the spread is reported.
        window = []
        if first_short is not None:
            srv_hs = [fn(r) for r in srv if "handshake" in _quic_types(r) and fn(r) < fn(first_short)]
            window = [fn(r) for r in hs_before if not srv_hs or fn(r) > srv_hs[-1]]
        if fin is not None:
            end, how = fn(fin), "decrypted"
        elif hs_before:
            end, how = fn(hs_before[-1]), "inferred"
        else:
            end, how = None, None
        versions = sorted({v for r in initials for v in _vals(r, "quic.version")})
        out.append({
            "num": num, "conn": None, "host": (_vals(ch, "tls.handshake.extensions_server_name") or [None])[0],
            "start": fn(initials[0]), "ch_sends": ch_sends,
            "server_initial": next((fn(r) for r in srv if "initial" in _quic_types(r)), None),
            "retry": next((fn(r) for r in srv if "retry" in _quic_types(r)), None),
            "zero_rtt": next((fn(r) for r in cli if "0rtt" in _quic_types(r)), None),
            "first_short": fn(first_short) if first_short is not None else None,
            "end": end, "end_how": how, "window": window,
            "version": "v2" if QUIC_V2 in versions else ("v1" if "0x00000001" in versions
                                                         else "/".join(versions) or "unknown"),
        })
    return out


def _quic_events(ev, by_frame, q: dict, cap: str) -> list:
    """tcp skipped + tls start/end for one QUIC connection. app/transfer stay unknown (Q2)."""
    num = q["num"]
    q["conn"] = conn = f"{cap}:quic{num}"
    host = q["host"]
    note = (f"{QUIC_MARK} {num} is encrypted: the requests on this connection cannot "
            "be told apart and app/transfer are not measured, because requests, responses and "
            "session tickets all travel in encrypted 1-RTT packets (finding Q2); the connection "
            "is named by position" + (f"; server name {host} from the ClientHello SNI" if host else ""))
    common = dict(request_id=f"{conn}#1", conn_id=conn, host=host, correlation=note)
    t0 = by_frame[q["start"]]["frame.time_epoch"]
    ms = lambda n: (float(by_frame[n]["frame.time_epoch"]) - float(t0)) * 1000  # noqa: E731
    out = [ev(t0, "tcp", "skipped", f"quic{num}:tcp-skip",
              "no TCP: HTTP/3 runs over QUIC (UDP); the connection is set up inside the QUIC "
              "handshake, measured as tls (finding Q3)", **common)]
    extra = []
    if len(q["ch_sends"]) > 1:
        extra.append(f"ClientHello sent again in frame(s) {q['ch_sends'][1:]}"
                     + (" after the server's Retry" if q["retry"] else " (earlier Initial lost or unanswered)")
                     + "; clock not restarted (finding Q4)")
    if q["retry"]:
        extra.append(f"server Retry in frame {q['retry']} (+{ms(q['retry']):.1f} ms)")
    if q["zero_rtt"]:
        extra.append(f"0-RTT data in frame {q['zero_rtt']}: a resumed session sent application data "
                     "before the handshake completed")
    if q["end"] is None:
        extra.append("handshake end not visible: no client 1-RTT packet in the capture")
    out.append(ev(t0, "tls", "start", f"quic{num}:initial",
                  f"frame {q['start']} client Initial, QUIC {q['version']}"
                  + (f" (SNI {host})" if host else "") + "".join("; " + x for x in extra), **common))
    if q["end"] is not None:
        if q["end_how"] == "decrypted":
            how = "decrypted with the TLS key log"
        else:
            how = (f"encrypted; the client's last Handshake packet before its first 1-RTT packet "
                   f"(frame {q['first_short']}), finding Q1")
            w = q["window"]
            if len(w) > 1:
                how += (f"; the Finished is in one of the {len(w)} client Handshake packets in frames {w[0]}-{w[-1]}, sent "
                        f"{ms(w[-1]) - ms(w[0]):.2f} ms apart, after the server's last Handshake packet")
        srv = (f"; server's first Initial frame {q['server_initial']} (+{ms(q['server_initial']):.1f} ms)"
               if q["server_initial"] else "")
        out.append(ev(by_frame[q["end"]]["frame.time_epoch"], "tls", "end", f"quic{num}:done",
                      f"frame {q['end']} client Finished completes the QUIC (TLS 1.3) handshake "
                      f"({how}){srv}", **common))
    return out


def convert(path: str, branch: str, service: str, tshark: str | None = None,
            keylog: str | None = None) -> tuple[list, dict]:
    sha = file_sha256(path)
    cap = os.path.basename(path)
    tag = sha[:12]
    warnings: list[str] = []
    notes: list[str] = []
    frame_map: dict = {}
    rows = run_tshark(path, tshark, keylog, warnings, notes, frame_map)
    obs = f"pcap:{cap}"
    base = {"branch": branch, "service": service, "observer": obs}
    events: list[dict] = []
    # A capture cut short is read up to the cut (finding: TShark exits 2 but still prints the
    # packets). Every event carries the caveat so it reaches the report; edges that would have
    # come from after the cut are simply absent, so those phases stay unknown.
    caveat = (f"capture is incomplete: TShark reports the file {warnings[0]}; the {len(rows)} dns/tcp "
              "packets before the cut were read and anything after it is missing" if warnings else None)
    if notes:
        caveat = "; ".join([caveat] + notes) if caveat else notes[0]

    def ev(ts_epoch, phase, edge, event_id, detail, **kw):
        e = dict(base, ts=iso_from_epoch(ts_epoch), phase=phase, edge=edge,
                 event_id=f"pcap:{tag}:{event_id}", detail=detail)
        e.update(kw)
        if caveat:
            e["caveat"] = caveat
        return e

    by_frame = _ByFrame(rows)

    # ---- DNS transactions -------------------------------------------------------------
    queries, retrans, answers = {}, [], {}
    for r in rows:
        if "dns.id" not in r:
            continue
        n = int(r["frame.number"])
        if not _true(r.get("dns.flags.response")):
            if _true(r.get("dns.retransmission")) and r.get("dns.retransmit_request_in"):
                retrans.append((n, int(r["dns.retransmit_request_in"])))
            else:
                queries[n] = r
        elif r.get("dns.response_to"):
            answers[int(r["dns.response_to"])] = r
    retrans_of: dict[int, list] = {}   # indexed once: scanning the list per query was quadratic (B1)
    for rn, orig in retrans:
        retrans_of.setdefault(orig, []).append(rn)
    txs = []
    for qn, q in queries.items():
        a = answers.get(qn)
        txs.append({"qframe": qn, "name": q.get("dns.qry.name"), "qtype": q.get("dns.qry.type"),
                    "qts": q["frame.time_epoch"],
                    "aframe": int(a["frame.number"]) if a else None,
                    "ats": a["frame.time_epoch"] if a else None,
                    "dnstime": a.get("dns.time") if a else None,
                    "rcode": _rcode(a),
                    "retrans": retrans_of.get(qn, [])})
    txs.sort(key=lambda t: t["qframe"])

    # ---- TCP streams and HTTP exchanges ----------------------------------------------
    streams: dict[str, dict] = {}
    for r in rows:
        s = r.get("tcp.stream")
        if s is None:
            continue
        st = streams.setdefault(s, {"syn": None, "synack": None, "client_port": None,
                                    "server_port": None, "requests": [], "responses": {},
                                    "server_data": [], "tls": False, "tls_ch": None,
                                    "tls_sh": None, "tls13": False, "tls_recs": [], "sni": None,
                                    "retr": [], "syn_retr": [], "synack_retr": [], "gaps": [], "last": 0})
        n = int(r["frame.number"])
        st["last"] = n
        syn, ack = _true(r.get("tcp.flags.syn")), _true(r.get("tcp.flags.ack"))
        if any(_true(r.get(k)) for k in RETRANSMISSION):
            st["retr"].append(n)
            if syn:
                st["synack_retr" if ack else "syn_retr"].append(n)
        for k in GAPS:
            if _true(r.get(k)):
                st["gaps"].append((n, k.rsplit(".", 1)[1]))
        if syn and not ack and st["syn"] is None:
            st["syn"] = n
            st["client_port"], st["server_port"] = r.get("tcp.srcport"), r.get("tcp.dstport")
        elif syn and ack and st["synack"] is None:
            st["synack"] = n
        hs = _vals(r, "tls.handshake.type")
        cts = _vals(r, "tls.record.content_type") + _vals(r, "tls.record.opaque_type")
        if hs or cts:
            st["tls"] = True
            side = "s" if st["server_port"] is not None and r.get("tcp.srcport") == st["server_port"] else "c"
            st["tls_recs"].append((n, side, cts))
            if "1" in hs and st["tls_ch"] is None:
                st["tls_ch"] = n
                st["sni"] = (_vals(r, "tls.handshake.extensions_server_name") or [None])[0]
            if "2" in hs and st["tls_sh"] is None:
                st["tls_sh"] = n
                st["tls13"] = "0x0304" in _vals(r, "tls.handshake.extensions.supported_version")
        if "http.request" in r or r.get("http.request.method"):
            st["requests"].append(n)
            if st["client_port"] is None:
                st["client_port"], st["server_port"] = r.get("tcp.srcport"), r.get("tcp.dstport")
        if r.get("http.request_in"):
            st["responses"][int(r["http.request_in"])] = n
        if st["server_port"] is not None and r.get("tcp.srcport") == st["server_port"] \
                and int(r.get("tcp.len") or 0) > 0:
            # On TLS only a decrypted application-data record is response data: TLS 1.3 servers
            # send session tickets (handshake records) after the handshake, which would otherwise
            # pass for the first response byte (finding L1).
            if not st["tls"] or "23" in _vals(r, "tls.record.content_type"):
                st["server_data"].append(n)

    used_tx = set()
    dns_jobs: list = []
    block_end: dict[str, int] = {}
    last_conn_to_host: dict[str, float] = {}
    # The same X-Request-ID on several exchanges (a browser adds extra headers to every request
    # of the page, e.g. its /favicon.ico: finding B3) must not merge them into one request. The
    # earliest exchange keeps the id; later ones become "<id>~<n>" with a correlation note.
    id_seen: dict = {}
    repeat_name: dict = {}
    for sid in streams:
        for reqn in streams[sid]["requests"]:
            lines = by_frame[reqn].get("http.request.line") or []
            vals = _request_ids(lines)
            if len(vals) == 1:
                id_seen.setdefault(vals.pop(), []).append(reqn)
    for rid0, frames in id_seen.items():
        frames.sort()
        for n, reqn in enumerate(frames[1:], start=2):
            repeat_name[reqn] = (f"{rid0}~{n}", frames[0])
    for sid in sorted(streams, key=lambda s: (streams[s]["syn"] or streams[s]["requests"][0]
                                              if streams[s]["requests"] or streams[s]["syn"] else 0)):
        st = streams[sid]
        conn = f"{cap}:tcp{sid}"
        if not st["requests"]:
            if st["tls_ch"] is None:
                continue
            host = st["sni"]
            note = (f"HTTPS on TCP stream {sid} is {HTTPS_NO_KEYS}: the requests on this "
                    "connection cannot be told apart and app/transfer are not measured, because "
                    "encrypted session tickets look like response data (finding L1); the stream is "
                    "named by position" + (f"; server name {host} from the ClientHello SNI" if host else ""))
            common = dict(request_id=f"{cap}:tcp{sid}#1", conn_id=conn, host=host, correlation=note)
            if st["syn"] is not None:
                events.append(ev(by_frame[st["syn"]]["frame.time_epoch"], "tcp", "start",
                                 f"tcp{sid}:syn", f"frame {st['syn']} SYN" + _handshake_note(st, "syn"),
                                 **_gap(st, st["syn"], st["synack"]), **common))
            if st["synack"] is not None:
                events.append(ev(by_frame[st["synack"]]["frame.time_epoch"], "tcp", "end",
                                 f"tcp{sid}:synack", f"frame {st['synack']} SYN-ACK" + _handshake_note(st, "synack"),
                                 **_gap(st, st["syn"], st["synack"]), **common))
            events.extend(_tls_events(ev, by_frame, st, sid, common))
        else:
            first_req = by_frame[st["requests"][0]]
            host = (first_req.get("http.host") or "").rsplit(":", 1)[0] or st["sni"] or None
            for i, reqn in enumerate(st["requests"]):
                req = by_frame[reqn]
                lines = req.get("http.request.line") or []
                ids = sorted(_request_ids(lines))
                corr = None
                if len(ids) == 1 and reqn in repeat_name:
                    rid, first = repeat_name[reqn]
                    corr = (f"X-Request-ID {ids[0]} also on the earlier request in frame {first}; this "
                            f"exchange (GET {req.get('http.request.uri')}) is listed separately")
                elif len(ids) == 1:
                    rid = ids[0]
                else:
                    rid = f"{cap}:tcp{sid}#{i + 1}"
                    corr = (f"request named by its position on TCP stream {sid} (exchange {i + 1}); "
                            + (f"X-Request-ID is ambiguous ({', '.join(ids)})" if ids
                               else "no X-Request-ID header"))
                common = dict(request_id=rid, conn_id=conn, host=host, correlation=corr)
                t_req = req["frame.time_epoch"]
                uri = req.get("http.request.uri")
                # TCP
                if i == 0:
                    if st["syn"] is not None:
                        events.append(ev(by_frame[st["syn"]]["frame.time_epoch"], "tcp", "start",
                                         f"tcp{sid}:syn", f"frame {st['syn']} SYN" + _handshake_note(st, "syn"),
                                 **_gap(st, st["syn"], st["synack"]), **common))
                    if st["synack"] is not None:
                        events.append(ev(by_frame[st["synack"]]["frame.time_epoch"], "tcp", "end",
                                         f"tcp{sid}:synack", f"frame {st['synack']} SYN-ACK" + _handshake_note(st, "synack"),
                                 **_gap(st, st["syn"], st["synack"]), **common))
                else:
                    events.append(ev(t_req, "tcp", "skipped", f"tcp{sid}:{reqn}:tcp-skip",
                                     f"connection reused: TCP stream {sid} was opened"
                                     + (f" at frame {st['syn']}" if st["syn"] else "")
                                     + " for an earlier request", **common))
                    events.append(ev(t_req, "dns", "skipped", f"tcp{sid}:{reqn}:dns-skip",
                                     "connection reused: no lookup needed for this request", **common))
                if not st["tls"]:
                    events.append(ev(t_req, "tls", "skipped", f"tcp{sid}:{reqn}:tls-skip",
                                     f"cleartext HTTP on TCP stream {sid}", **common))
                elif i == 0:
                    events.extend(_tls_events(ev, by_frame, st, sid, common))
                else:
                    events.append(ev(t_req, "tls", "skipped", f"tcp{sid}:{reqn}:tls-skip",
                                     f"connection reused: the TLS session on TCP stream {sid} was "
                                     "set up for an earlier request", **common))
                # App / transfer
                resp_n = st["responses"].get(reqn)
                limit = next((n - 1 for n in st["requests"] if n > reqn), st["last"])  # end of this exchange
                first = next((n for n in st["server_data"] if n > reqn and (resp_n is None or n <= resp_n)), None)
                events.append(ev(t_req, "app", "start", f"tcp{sid}:{reqn}:req",
                                 f"frame {reqn} {req.get('http.request.method', '')} {uri}".strip(),
                                 **_gap(st, reqn, first or limit), **common))
                if first is not None:
                    t_first = by_frame[first]["frame.time_epoch"]
                    events.append(ev(t_first, "app", "end", f"tcp{sid}:{reqn}:first-byte",
                                     f"frame {first} first response payload byte"
                                     + _retrans_note(st, reqn, first), **_gap(st, reqn, first), **common))
                    events.append(ev(t_first, "transfer", "start", f"tcp{sid}:{reqn}:xfer-start",
                                     f"frame {first} first response payload byte",
                                     **_gap(st, first, resp_n or limit), **common))
                if resp_n is not None:
                    resp = by_frame[resp_n]
                    events.append(ev(resp["frame.time_epoch"], "transfer", "end",
                                     f"tcp{sid}:{reqn}:resp", f"frame {resp_n} completes HTTP "
                                     f"{resp.get('http.response.code', '')} response"
                                     + (_retrans_note(st, first, resp_n) if first is not None else "")
                                     + _late_retrans_note(st, resp_n, limit),
                                     **_gap(st, first, resp_n or limit), **common))
        block_end[conn] = len(events)
        if host and st["syn"] is not None:
            syn_ts = float(by_frame[st["syn"]]["frame.time_epoch"])
            # Order connections by their first request: a browser may open a spare connection
            # first that only carries a later request (Chrome; hard-test bug L2). The lookup
            # belongs to the request that waited for it.
            # A spare connection that never carried a request (Chrome opens one or two while the
            # first handshake is slow) comes after every connection that did, so it cannot take
            # the lookup; when no connection shows traffic, SYN order decides as before.
            order_ts = float(by_frame[st["requests"][0]]["frame.time_epoch"]) if st["requests"] else syn_ts
            dns_jobs.append((0 if _carried_request(st) else 1, order_ts, syn_ts, st["syn"], host, conn,
                             f"SYN frame {st['syn']}"))

    # ---- QUIC connections (HTTP/3) ---------------------------------------------------
    for q in _quic_connections(rows):
        events.extend(_quic_events(ev, by_frame, q, cap))
        block_end[q["conn"]] = len(events)
        if q["host"]:
            q_ts = float(by_frame[q["start"]]["frame.time_epoch"])
            dns_jobs.append((0, q_ts, q_ts, q["start"], q["host"], q["conn"], f"first QUIC Initial frame {q['start']}"))

    # ---- DNS for the first request on each connection, TCP and QUIC in capture order -------
    # Each joined lookup is written right after the events of its connection.
    dns_after: dict[str, list] = {}
    # Indexes built once: scanning every lookup and every event for each connection made a
    # 260k-packet capture take minutes (hard-test bug B1, quadratic time).
    by_name: dict[str, list] = {}
    for t in sorted(txs, key=lambda t: float(t["qts"])):
        by_name.setdefault(t["name"], []).append(t)
    qts_of = {name: [float(t["qts"]) for t in lst] for name, lst in by_name.items()}
    first_app: dict[str, dict] = {}
    first_any: dict[str, dict] = {}
    for e in events:
        c = e.get("conn_id")
        if c:
            first_any.setdefault(c, e)
            if e["phase"] == "app" and e["edge"] == "start":
                first_app.setdefault(c, e)
    for _, _, conn_ts, _, host, conn, start_label in sorted(dns_jobs):
        after = last_conn_to_host.get(host, float("-inf"))
        lst, keys = by_name.get(host, []), qts_of.get(host, [])
        window = lst[bisect.bisect_right(keys, after):bisect.bisect_left(keys, conn_ts)]
        cands = [t for t in window if t["qframe"] not in used_tx
                 and (t["ats"] is None or float(t["ats"]) <= conn_ts)]
        per_type: dict[str, list] = {}
        for t in cands:
            per_type.setdefault(t["qtype"], []).append(t)
        # A lookup may span several transactions: glibc retries with the same id (TShark marks
        # a retransmission), Go resolvers (k6, blackbox_exporter) retry with a NEW id, which
        # TShark treats as an unrelated query and times on its own. Accept several
        # transactions of one type only when every one but the last went unanswered.
        def chain_ok(v):
            v = sorted(v, key=lambda t: float(t["qts"]))
            return all(t["ats"] is None for t in v[:-1])
        if cands and all(chain_ok(v) for v in per_type.values()):
            first_ev = first_app.get(conn) or first_any[conn]
            rid0 = first_ev["request_id"]
            corr0 = first_ev.get("correlation")
            note = (f"DNS {host} joined by name and order: it matches the Host header (or TLS SNI) and is the only "
                    f"lookup of that name between the previous connection to {host} and {start_label}")
            if corr0:
                note = corr0 + "; " + note
            q0 = min(cands, key=lambda t: float(t["qts"]))
            answered = [t for t in cands if t["ats"] is not None]
            common = dict(request_id=rid0, conn_id=None, host=host, correlation=note)
            types = "/".join(sorted({t["qtype"] for t in cands}))
            out = dns_after.setdefault(conn, [])
            out.append(ev(q0["qts"], "dns", "start", f"dns-q:{q0['qframe']}",
                             f"frame {q0['qframe']} query {host} (type {types})", **common))
            for t in sorted(cands, key=lambda t: float(t["qts"])):
                if t is not q0 and any(o["qtype"] == t["qtype"] and o["ats"] is None
                                       and float(o["qts"]) < float(t["qts"]) for o in cands):
                    out.append(ev(t["qts"], "dns", "start", f"dns-q:{q0['qframe']}",
                                     f"frame {t['qframe']} retry of unanswered query (new transaction "
                                     f"id); clock not restarted; TShark dns.time for this transaction "
                                     f"alone is {t['dnstime']} s", **common))
                for rn in t["retrans"]:
                    out.append(ev(by_frame[rn]["frame.time_epoch"], "dns", "start",
                                     f"dns-q:{q0['qframe']}",
                                     f"frame {rn} retransmission of query frame {t['qframe']}; "
                                     "clock not restarted", **common))
            if answered and all(any(o["qtype"] == t["qtype"] and o["ats"] is not None for o in cands)
                                for t in cands):
                a_last = max(answered, key=lambda t: float(t["ats"]))
                unanswered = [t["qframe"] for t in cands if t["ats"] is None]
                # The lookup failed when every answer that came back is an error (M4); an error for
                # one record type next to a good answer for the other is only mentioned.
                failed = [t for t in answered if t["rcode"]]
                fail = {}
                text = partial = ""
                if failed and len(failed) == len(answered):
                    fail = {"failure": a_last["rcode"] or failed[0]["rcode"]}
                    ms = (float(a_last["ats"]) - float(q0["qts"])) * 1000
                    text = lookup_failed(fail["failure"], ms) + ": "
                elif failed:
                    partial = "".join(f"; frame {t['aframe']} answered {t['rcode']} while another answer succeeded"
                                      for t in failed)
                out.append(ev(a_last["ats"], "dns", "end", f"dns-r:{a_last['aframe']}",
                                 f"frame {a_last['aframe']} {text}answer {host} (last of {len(cands)} "
                                 f"transaction(s)" + (f"; unanswered attempts: frames {unanswered}" if unanswered else "")
                                 + partial + ")",
                                 **fail, **common))
            used_tx.update(t["qframe"] for t in cands)
        last_conn_to_host[host] = max(conn_ts, last_conn_to_host.get(host, float("-inf")))
    # One pass instead of one list insert per connection: inserting into the middle of the
    # event list for every connection was quadratic and took most of the time on big captures.
    merged, prev = [], 0
    # (same order as before, including ties: reverse of the descending stable sort)
    for conn in reversed(sorted(dns_after, key=lambda c: block_end[c], reverse=True)):
        merged.extend(events[prev:block_end[conn]])
        merged.extend(dns_after[conn])
        prev = block_end[conn]
    merged.extend(events[prev:])
    events[:] = merged
    # DNS lookups that could not be attributed to one request
    for t in txs:
        if t["qframe"] in used_tx:
            continue
        common = dict(host=t["name"])
        events.append(ev(t["qts"], "dns", "start", f"dns-q:{t['qframe']}",
                         f"frame {t['qframe']} query {t['name']} (not attributable to one request)", **common))
        if t["ats"] is not None:
            fail = {"failure": t["rcode"]} if t["rcode"] else {}
            text = (lookup_failed(t["rcode"], (float(t["ats"]) - float(t["qts"])) * 1000) + ": ") if t["rcode"] else ""
            events.append(ev(t["ats"], "dns", "end", f"dns-r:{t['aframe']}",
                             f"frame {t['aframe']} {text}answer {t['name']}", **fail, **common))
    if frame_map:
        for e in events:
            for k in ("detail", "correlation", "gap"):
                if e.get(k):
                    e[k] = _map_frames(e[k], frame_map)
    meta = {"pcap": cap, "sha256": sha, "tshark": tshark_version(tshark), "packets": len(rows),
            "keylog": os.path.basename(keylog) if keylog else None, "warnings": warnings, "notes": notes}
    return events, meta
