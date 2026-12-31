"""Convert a pcap/pcapng into schema-v1 events, using TShark (run as a separate program).

What is measured, per HTTP request found in the capture (HTTP/2 and HTTP/3: see pcap_streams.py):
  dns       first query -> answer, for the lookup that preceded this request's connection.
            An answer whose response code is not NOERROR (SERVFAIL, NXDOMAIN, ...) is still a
            measured time, but the end edge carries `failure` and the detail says "lookup failed".
            Retransmitted queries are emitted as duplicates of the start edge: finding T1.
  tcp       client SYN -> server SYN-ACK; "skipped" when the request reused a connection (C1).
            A retransmitted SYN does not restart the clock; the detail names the frames.
            A connection that never opened is listed too (schema 1.6): refused (the server
            answered every SYN with RST) or no reply (the SYN was sent again and nothing came
            back). One unanswered SYN alone proves nothing, so it is left out.
  tls       ClientHello -> the frame that completes the handshake for the client: the later of
            the client's and the server's ChangeCipherSpec/Finished flights (TLS 1.3: the client's
            Finished; full TLS 1.2: the server's Finished). "skipped" for cleartext streams and
            for later requests on a reused TLS connection.
            HTTPS payload is only readable with the session keys (SSLKEYLOGFILE, `--tls-keylog`).
            Without them a TLS stream yields TCP, TLS and (via SNI) DNS only: app and transfer
            stay unknown, because TLS 1.3 session tickets sent after the handshake look exactly
            like response data on the wire (finding L1).
  app       request frame -> first response payload byte (time to first byte, T2/C3)
            Its start edge carries `trip` (schema 1.9): the round trip that opened the connection,
            for the estimate in nir/waiting.py, or why that trip cannot be used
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
  app, transfer  per request, with a TLS key log (H1-H4, pcap_streams.py). Without one they are not
            measured: everything is inside encrypted 1-RTT packets, so nothing on the wire tells a
            response byte from anything else (Q2)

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
import io
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
from array import array
from concurrent.futures import ThreadPoolExecutor

from ..hints import HTTPS_NO_KEYS, KEYS_ELSEWHERE, KEYS_UNREAD, PROXY, QUIC_MARK, SPARE
from ..importer import file_sha256
from ..schema import connection_refused, lookup_failed, no_reply, unreachable
from .common import iso_from_epoch
from .pcap_network import NETWORK_FIELDS, network_record
from . import pcap_broken, pcap_programs, pcap_split
from .pcap_streams import H2_FIELDS, H3_FIELDS, h2_exchanges, h3_exchanges, pack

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
    "dns.flags.rcode", "dns.a", "dns.aaaa", "tcp.flags.reset", "tls.handshake.random", "quic.packet_number",
    "tcp.analysis.initial_rtt", "tcp.analysis.acks_frame", "tcp.analysis.flags",
] + pcap_broken.FIELDS + NETWORK_FIELDS + H2_FIELDS + H3_FIELDS + pcap_programs.FIELDS
# Fields that an older TShark does not know: left out when it says so, remembered for each TShark.
_NEWER = H3_FIELDS + pcap_programs.FIELDS
_UNKNOWN: dict[str, set] = {}
# RFC 1035 / 6895 response codes; anything else is shown as "RCODE n"
RCODES = {"0": "NOERROR", "1": "FORMERR", "2": "SERVFAIL", "3": "NXDOMAIN", "4": "NOTIMP", "5": "REFUSED"}
GAPS = ("tcp.analysis.lost_segment", "tcp.analysis.ack_lost_segment")
RETRANSMISSION = ("tcp.analysis.retransmission", "tcp.analysis.fast_retransmission",
                  "tcp.analysis.spurious_retransmission")
QUIC_V2 = "0x6b3343cf"
# Long-header packet types (RFC 9000 17.2; RFC 9369 3.2 renumbers them for QUIC v2)
_LONG_TYPES = {"v1": {"0": "initial", "1": "0rtt", "2": "handshake", "3": "retry"},
               "v2": {"1": "initial", "2": "0rtt", "3": "handshake", "0": "retry"}}


AWAY_MS = 5.0   # a client answers a SYN-ACK at once; more than this is a way to travel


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


class _Stream:
    """What is known about one TCP connection, used like a dict. The names are fixed and a list is made only
    when something is put in it: as plain dicts, the connections of a big capture took half a gigabyte."""
    _LISTS = ("requests", "server_data", "server_rst", "randoms", "tls_recs", "retr", "syn_retr", "synack_retr", "late",
              "acks", "gaps", "h2", "exchanges", "closed", "alerts")
    _START = {"tls": False, "tls13": False, "dns": False, "went_on": False, "last": 0, "client_data": 0}
    __slots__ = _LISTS + tuple(_START) + (
        "responses", "syn", "synack", "client_port", "server_port", "server_ip", "tls_ch", "tls_sh", "sni", "first_rtt",
        "asked", "longest")

    def __getitem__(self, key):
        try:
            return getattr(self, key)
        except AttributeError:
            if key in self._LISTS or key == "responses":
                value = {} if key == "responses" else []
                setattr(self, key, value)
                return value
            return self._START.get(key)

    def __setitem__(self, key, value):
        setattr(self, key, value)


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
                  "|| tcp.flags.reset == 1 || tcp.analysis.flags || http || tls)) || " + pcap_broken.FILTER)
# Except a server's bare "received" for something it was sent: it shows how long the way was at that
# moment (`trip.ack_ms`). It gets no row of its own; its time is noted on the packet it answers. The
# server has the lower port number in practice; where not, that evidence is just missing.
RECEIPTS = "(tcp.len == 0 && tcp.analysis.ack_rtt && tcp.srcport < tcp.dstport)"
_RECEIPT_FIELDS = ("tcp.analysis.acks_frame", "tcp.analysis.flags")
_ACKED = "nir.acked"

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
    tshark = _find_tshark(tshark)
    if not tshark:
        raise PcapError("TShark was not found. It is a part of Wireshark: install Wireshark from "
                        "https://www.wireshark.org/download.html (Linux: sudo apt install tshark), then close Stallmark and start it again")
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
    """Rows for every dns/tcp/quic packet in file order. A big capture is divided by connection, and
    several TSharks read the parts side by side (pcap_split.py); the rows are the same as from one
    read of the whole file."""
    if keylog and not os.path.isfile(keylog):
        raise PcapError(f"TLS key log not found: {keylog}")
    import tempfile
    pool: tuple = ({}, {})
    try:
        n, at_once, udp_together = pcap_split.plan(path)
        if n > 1 and shutil.disk_usage(tempfile.gettempdir()).free > 3 * os.path.getsize(path):
            with tempfile.TemporaryDirectory(prefix="nir-parts-") as tmp:
                parts, quiet = pcap_split.split(path, tmp, n, udp_together)
                return _rows_of_parts(parts, quiet, tshark, keylog, warnings, pool, at_once)
    except pcap_split.CannotSplit:
        pass
    rows = _read_rows(path, tshark, keylog, warnings, pool)
    rows.sort(key=lambda r: int(r["frame.number"]))
    return rows


def _rows_of_parts(parts, quiet, tshark, keylog, warnings, pool, at_once: int = 1) -> list:
    """Read each part and give packets, TCP streams and QUIC connections the numbers they have in
    the whole capture. TShark counts streams in the order of their first packets."""
    rows, first = [], {k: {} for k in _STREAMS}

    def read(i: int) -> tuple:
        said: list = []
        got = _read_rows(parts[i].path, tshark, keylog, said, pool, parts[i].frames, f"{i}:") if parts[i].frames else []
        os.unlink(parts[i].path)
        return got, said
    with ThreadPoolExecutor(at_once) as readers:
        results = [readers.submit(read, i) for i in range(len(parts))]
        try:
            for done in results:
                done.result()
        except BaseException:   # one part cannot be read: do not start the ones that wait
            readers.shutdown(wait=False, cancel_futures=True)
            raise
    for part_rows, said in (done.result() for done in results):
        if warnings is not None:
            warnings += said
        for r in part_rows:
            rows.append(r)
            n = int(r["frame.number"])
            for field, seen in first.items():
                for s in _vals(r, field):
                    if s not in seen:
                        if quiet and field == "tcp.stream":
                            last = lambda *names: next(v[-1] for v in (_vals(r, k) for k in names) if v)  # noqa: E731
                            key = pcap_split.row_key(last("ip.src", "ipv6.src"), last("tcp.srcport"),
                                                     last("ip.dst", "ipv6.dst"), last("tcp.dstport"))
                            n = min(n, quiet.pop(key, n))
                        seen[s] = n
    first["tcp.stream"].update((k, n) for k, n in quiet.items())   # connections with nothing but bare ACKs
    for field, seen in first.items():
        number = {s: str(i) for i, s in enumerate(sorted(seen, key=seen.get))}
        for r in rows:
            at = r.shape.get(field)
            if at is not None:
                v = r.values[at]
                v = [number[x] for x in v] if isinstance(v, list) else number[v]
                r.values = r.values[:at] + (v,) + r.values[at + 1:]
    rows.sort(key=lambda r: int(r["frame.number"]))
    return rows


_UNIQUE = ("frame.number", "frame.time_epoch", "dns.time")   # differ in every packet: not worth sharing
_STREAMS = ("tcp.stream", "quic.connection.number")
_FRAME_FIELDS = ("frame.number", "dns.retransmit_request_in", "dns.response_to", "http.request_in")


# Read only in the second look at a connection whose packets were captured out of order.
_ORDER_FIELDS = ("tcp.seq", "tcp.ack")
# Flags that a later packet can explain: the bytes were not missing, they came late.
_DISORDER = ("tcp.analysis.lost_segment", "tcp.analysis.ack_lost_segment", "tcp.analysis.out_of_order")


def _read_rows(path: str, tshark: str, keylog, warnings, pool, frames=None, prefix: str = "") -> list:
    """Read `path`, and read again the connections whose packets were captured out of order.

    TShark takes TCP data in capture order unless told otherwise. When two packets of one connection
    are swapped (seen on Wi-Fi), it cannot decrypt what follows, so the request on it is lost to
    us. With tcp.reassemble_out_of_order it puts them back in order, but then a packet that is
    really missing hides everything after it. So each connection keeps the reading that shows more."""
    rows = _read_once(path, tshark, keylog, warnings, pool, frames, prefix)
    streams = {r.get("tcp.stream") for r in rows if any(_true(r.get(k)) for k in _DISORDER)} - {None}
    if not streams:
        return rows
    try:
        again = _read_once(path, tshark, keylog, None, pool, frames, prefix, streams)
    except PcapError:   # a TShark without this setting: keep the first reading
        return rows
    before, after = _readable(rows, streams), _readable(again, streams)
    better = {s for s in streams if after.get(s, 0) >= before.get(s, 0)}
    second = {r["frame.number"]: r for r in again if r.get("tcp.stream") in better}
    return [second.get(r["frame.number"], r) if r.get("tcp.stream") in better else r for r in rows]


def _readable(rows: list, streams: set) -> dict:
    """TCP stream -> how many messages TShark could read in it."""
    out: dict = {}
    for r in rows:
        s = r.get("tcp.stream")
        if s in streams:
            out[s] = out.get(s, 0) + (len(_vals(r, "http.request")) + len(_vals(r, "http.response"))
                                      + len(_vals(r, "http2.type")) + _vals(r, "tls.record.content_type").count("23"))
    return out


def _late_not_lost(found: list) -> set:
    """Positions in `found` whose "segment missing" flag was answered by a packet captured later.
    `found` holds (position, stream, source port, seq, next seq, ack, flags) of each TCP packet."""
    spans: dict = {}
    for _, stream, port, seq, end, _, _ in found:
        spans.setdefault((stream, port), []).append((seq, end))
    whole: dict = {}   # (stream, port) -> the byte up to which nothing is missing
    for side, parts in spans.items():
        parts.sort()
        reached = parts[0][0]
        for seq, end in parts:
            if seq > reached:
                break
            reached = max(reached, end)
        whole[side] = reached
    ports: dict = {}
    for stream, port in spans:
        ports.setdefault(stream, []).append(port)
    late = set()
    for at, stream, port, seq, _, ack, flags in found:
        other = next((whole[stream, p] for p in ports[stream] if p != port), 0)
        if ("tcp.analysis.lost_segment" not in flags or whole[stream, port] >= seq) \
                and ("tcp.analysis.ack_lost_segment" not in flags or other >= ack) and flags:
            late.add(at)
    return late


def _read_once(path: str, tshark: str, keylog, warnings, pool, frames=None, prefix: str = "", reorder=None) -> list:
    """Run TShark once over `path`, or with `reorder` over those TCP streams only, putting their
    segments back in order. A capture cut short (TShark exits non-zero, saying the
    file was cut short or is damaged, but prints valid JSON on stdout) still returns the packets read, and the reason is appended to `warnings`;
    any other non-zero exit raises PcapError. For a part of a bigger capture, `frames` maps its frame
    numbers to those of the capture and `prefix` marks its stream numbers."""
    # One pass, not two (-2): TShark 4.2 leaves HTTP/3 out of a two-pass run, and the numbers NIR
    # reads are the same in both (docs/DECISIONS.md D12).
    show = f"{DISPLAY_FILTER} || {RECEIPTS}"
    if reorder and len(reorder) <= 200:   # more would not fit in a Windows command line
        show = f"({show}) && tcp.stream in {{{', '.join(sorted(s[len(prefix):] for s in reorder))}}}"
    cmd = [tshark, "-n", "-r", path, "-Y", show, "-T", "json"]
    if reorder:
        cmd += ["-o", "tcp.reassemble_out_of_order:TRUE"] + [a for f in _ORDER_FIELDS for a in ("-e", f)]
    found: list = []
    if keylog:
        cmd += ["-o", f"tls.keylog_file:{keylog}"]
    fields = [f for f in FIELDS if f not in _UNKNOWN.get(tshark, ())]
    run = _run(cmd + [a for f in fields for a in ("-e", f)])
    packets = iter(run)
    first = next(packets, None)
    if first is None and run.returncode == 1:   # an older TShark that does not know some newer fields: read the rest
        unknown = {f for f in fields if f in _NEWER and re.search(rf"^\s*{re.escape(f)}\s*$", run.stderr, re.M)}
        if unknown:
            _UNKNOWN[tshark] = _UNKNOWN.get(tshark, set()) | unknown
            run = _run(cmd + [a for f in fields if f not in unknown for a in ("-e", f)])
            packets = iter(run)
            first = next(packets, None)
    rows: list = []
    shared, shapes = pool
    numbers = array("Q")   # frame number of each row, to find the packet a receipt answers
    timed: set = set()   # TShark repeats a connection's first round trip on each of its packets: keep one
    for pkt in itertools.chain(() if first is None else (first,), packets):
        layers = pack(pkt["_source"]["layers"])
        pcap_programs.pack(layers, shared)
        if frames is not None:
            for k in _FRAME_FIELDS:
                if k in layers:
                    layers[k] = [str(frames[int(x) - 1]) for x in layers[k]]
            for k in _STREAMS:
                if k in layers:
                    layers[k] = [prefix + x for x in layers[k]]
        acked, flagged = (layers.pop(k, None) for k in _RECEIPT_FIELDS)
        if acked and not flagged and not any(k in layers for k in ("http.request", "http.response", "tls.record.content_type")) \
                and layers["tcp.len"][-1] == "0" and not any(
                    _true((layers.get("tcp.flags." + k) or [None])[-1]) for k in ("syn", "fin", "reset")):
            at = bisect.bisect_left(numbers, frames[int(acked[-1]) - 1] if frames is not None else int(acked[-1]))
            if at < len(rows) and rows[at].get(_ACKED) is None and rows[at].get("tcp.stream") == layers["tcp.stream"][-1]:
                r = rows[at]
                names = (*r.shape, _ACKED)
                r.shape = shapes.setdefault(names, {k: i for i, k in enumerate(names)})
                r.values += (layers["frame.time_epoch"][-1],)
            continue
        if "tcp.analysis.initial_rtt" in layers:
            if layers["tcp.stream"][-1] in timed:
                del layers["tcp.analysis.initial_rtt"]
            else:
                timed.add(layers["tcp.stream"][-1])
        if not reorder and not _true((layers.get("tcp.flags.fin") or ["1"])[-1]):
            del layers["tcp.flags.fin"]   # kept only where it says something (memory)
        if reorder:
            if "tcp.stream" not in layers or layers["tcp.stream"][-1] not in reorder:
                continue
            seq, ack = (layers.pop(k, ["0"])[-1] for k in _ORDER_FIELDS)
            fin = layers.get("tcp.flags.fin", ["0"])[-1]
            if not _true(fin):
                layers.pop("tcp.flags.fin", None)
            size = int((layers.get("tcp.len") or ["0"])[-1])
            size += _true(fin) + _true((layers.get("tcp.flags.syn") or [None])[-1])
            found.append((len(rows), layers["tcp.stream"][-1], layers["tcp.srcport"][-1], int(seq), int(seq) + size,
                          int(ack), [k for k in GAPS if k in layers and _true(layers[k][-1])]))
        # Share the field names and short values between rows: each packet is decoded on
        # its own, so without this every row held its own copies (B1, memory).
        values = []
        for k, v in layers.items():
            v = v if k == "http.request.line" else (v[0] if len(v) == 1 else v)
            if isinstance(v, str) and len(v) <= 40 and k not in _UNIQUE:
                v = shared.setdefault(v, v)
            values.append(v)
        names = tuple(layers)
        shape = shapes.get(names)
        if shape is None:
            shape = shapes[names] = {sys.intern(k): i for i, k in enumerate(names)}
        rows.append(_Row(shape, tuple(values)))
        numbers.append(int(layers["frame.number"][-1]))
    returncode, stderr = run.returncode, run.stderr
    damaged = returncode not in (0, 1) and ("cut short" in stderr or "appears to be damaged" in stderr)
    if returncode != 0 and not damaged:
        raise PcapError(f"tshark failed ({returncode}): {stderr.strip()[-500:]}")
    for at in _late_not_lost(found):
        shape, values = rows[at].shape, rows[at].values
        rows[at].values = tuple("0" if k in GAPS else values[i] for k, i in shape.items())
    # The exit status for a damaged file differs between TShark versions (2 in 4.2, 14 in newer
    # releases, found by CI), so the message decides; 1 is a usage error and always fails.
    if not run.complete:
        raise PcapError(f"tshark failed ({returncode}): output is not complete JSON; {stderr.strip()[-300:]}")
    if damaged and warnings is not None:
        msg = next((l for l in stderr.splitlines() if l.startswith("tshark:")), stderr.strip())
        warnings.append(msg[msg.find("appears to"):].rstrip(".") if "appears to" in msg else msg)
    return rows


class _run:
    """One run of TShark, read while TShark is still working: iterate for the packets, then look at the
    exit status, the error text, and whether the JSON was complete. Only one packet is in memory at a
    time and nothing goes to the disk (as one text, a 427 MB capture needed 7.9 GiB: hard-test bug B1)."""

    def __init__(self, cmd: list):
        self.cmd, self.returncode, self.stderr, self.complete = cmd, None, "", False

    def __iter__(self):
        import tempfile
        with tempfile.TemporaryFile() as err:   # a file, not a second pipe: nobody reads it meanwhile
            proc = subprocess.Popen(self.cmd, stdout=subprocess.PIPE, stderr=err)
            try:
                with io.TextIOWrapper(proc.stdout, encoding="utf-8", errors="replace") as out:
                    empty = not proc.stdout.peek(1)
                    for pkt in _iter_json_array(out):
                        if pkt is _END:
                            self.complete = True
                            break
                        yield pkt
                    while out.read(1 << 20):
                        pass
                self.returncode = proc.wait()
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            self.complete = self.complete or (empty and self.returncode == 0)   # no packets: no output
            err.seek(0)
            self.stderr = err.read().decode("utf-8", "replace")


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


def _find_tshark(tshark: str | None = None) -> str | None:
    """The TShark to use. Wireshark's Windows installer does not add it to PATH, so its normal
    folder is tried last."""
    found = tshark or os.environ.get("NIR_TSHARK") or shutil.which("tshark")
    usual = os.path.join(os.environ.get("ProgramFiles") or "", "Wireshark", "tshark.exe")
    return found or (usual if os.environ.get("ProgramFiles") and os.path.isfile(usual) else None)


def tshark_version(tshark: str | None = None) -> str:
    tshark = _find_tshark(tshark)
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
    # Captured out of order, a late packet can complete the whole handshake in the ClientHello's
    # frame: 0.0 ms would be false, so the end stays unknown.
    return max(c, s) if st["tls_ch"] is None or max(c, s) > st["tls_ch"] else None


def _carried_request(st: dict) -> bool:
    """True if the client sent a request on this connection: an HTTP request TShark could read, or
    an encrypted TLS record after the handshake (a spare connection only does the handshake)."""
    if st["exchanges"]:
        return True
    if st["h2"]:
        return False   # decrypted, and no request on it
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


def _server(st) -> dict:
    """The optional `server` attribute (schema 1.7) of a tcp start event: "address:port", IPv6 in brackets."""
    address, port = st["server_ip"], st["server_port"]
    if not address or not port:
        return {}
    return {"server": f"[{address}]:{port}" if ":" in address else f"{address}:{port}"}


def _handshake_note(st: dict, kind: str) -> str:
    """Detail suffix when the SYN or SYN-ACK was sent again; the clock keeps the first one."""
    frames = st[kind + "_retr"]
    if not frames:
        return ""
    label = "SYN" if kind == "syn" else "SYN-ACK"
    return (f"; {label} retransmitted (frames {', '.join(map(str, [st[kind]] + frames))}); "
            f"measured from the first {label}")


def _tls_events(ev, by_frame, st: dict, sid, common: dict, last_epoch: float) -> list:
    out = []
    ch = st["tls_ch"]
    if ch is None:
        return out
    ver = "TLS 1.3" if st["tls13"] else ("TLS 1.2 or older" if st["tls_sh"] else "version unknown")
    end = _tls_handshake(st)
    gap = _gap(st, ch, end)
    out.append(ev(by_frame[ch]["frame.time_epoch"], "tls", "start", f"tcp{sid}:tls-ch",
                  f"frame {ch} ClientHello" + (f" (SNI {st['sni']})" if st["sni"] else ""), **gap,
                  **(pcap_broken.unanswered(st, by_frame, ch, last_epoch, tls=True) if end is None else {}), **common))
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
        exchanges = h3_exchanges(rs, ch.get("udp.dstport"))
        versions = sorted({v for r in initials for v in _vals(r, "quic.version")})
        out.append({
            "num": num, "conn": None, "randoms": _vals(ch, "tls.handshake.random"), "host": (_vals(ch, "tls.handshake.extensions_server_name") or [None])[0],
            "start": fn(initials[0]), "ch_sends": ch_sends,
            "server_initial": next((fn(r) for r in srv if "initial" in _quic_types(r)), None),
            "retry": next((fn(r) for r in srv if "retry" in _quic_types(r)), None),
            "zero_rtt": next((fn(r) for r in cli if "0rtt" in _quic_types(r)), None),
            "first_short": fn(first_short) if first_short is not None else None,
            "end": end, "end_how": how, "window": window,
            # for the connection check (pcap_network): the way to the server and what came from it
            "client_port": cport,
            "address": (_vals(ch, "ip.dst") or _vals(ch, "ipv6.dst") or ["unknown"])[0],
            "trip_ms": ((float(srv[0]["frame.time_epoch"]) - float(initials[0]["frame.time_epoch"])) * 1000
                        if srv and len(ch_sends) == 1 else None),
            "setup": (_setup(initials[0], srv[0], "client Initial", "the server's first packet") if srv and len(ch_sends) == 1
                      else {"unknown": "setup_resent" if len(ch_sends) > 1 else "no_setup"}),
            "received": [(float(r["frame.time_epoch"]), int((_vals(r, "udp.length") or ["8"])[0]) - 8)
                         for r in srv],
            "exchanges": exchanges, "spare": _quic_spare(cli, exchanges),
            "version": "v2" if QUIC_V2 in versions else ("v1" if "0x00000001" in versions
                                                         else "/".join(versions) or "unknown"),
        })
    return out


def _quic_spare(client: list, exchanges: list) -> bool:
    """True if the client provably sent no request: each of its packets was decrypted (TShark shows a
    packet number only then) and no 1-RTT packet number is missing from the capture."""
    seen, before = set(), {-1, 0}   # `before`: numbers that the first 1-RTT packet may follow
    for r in client:
        forms, numbers = _vals(r, "quic.header_form"), _vals(r, "quic.packet_number")
        if len(numbers) != len(forms):
            return False
        if forms[-1] == "0":   # a 1-RTT packet is always the last one in its datagram
            seen.add(int(numbers.pop()))
        before.update(map(int, numbers))   # Chromium counts on from the handshake, Firefox starts again
    return bool(seen) and not exchanges and min(seen) - 1 in before and len(seen) == max(seen) - min(seen) + 1


def _http1_exchanges(st: dict, by_frame) -> list:
    """HTTP/1.x requests of one TCP stream, in the form pcap_streams gives for HTTP/2 and HTTP/3."""
    out = []
    for reqn in st["requests"]:
        req = by_frame[reqn]
        end = st["responses"].get(reqn)
        out.append({"proto": "HTTP/1", "stream": None, "n": reqn, "start": reqn,
                    "method": req.get("http.request.method"), "uri": req.get("http.request.uri"),
                    "host": (req.get("http.host") or "").rsplit(":", 1)[0] or None,
                    "ids": req.get("http.request.line") or [],
                    "first": next((n for n in st["server_data"] if n > reqn and (end is None or n <= end)), None),
                    "end": end, "status": by_frame[end].get("http.response.code") if end else None,
                    "reset": None, "resent": [], "gap": None})
    return out


def _key(conn: str, x: dict) -> str:
    """Event id part of one exchange; on HTTP/2 and HTTP/3 several requests can share a packet."""
    return f"{conn}:{x['n']}" + (f".{x['stream']}" if x["stream"] is not None else "")


def _setup(asked, answered, first: str, second: str) -> dict:
    """The round trip that opened a connection, between two rows; `at` is when it ended."""
    t0, t1 = float(asked["frame.time_epoch"]), float(answered["frame.time_epoch"])
    if t1 < t0:
        return {"unknown": "no_setup"}
    return {"ms": round((t1 - t0) * 1000, 3), "at": t1,
            "from": f"frame {asked['frame.number']} {first} to frame {answered['frame.number']} {second}"}


def _tcp_setup(st: dict, by_frame) -> dict:
    if st["syn"] is None or st["synack"] is None:
        return {"unknown": "no_setup"}
    if st["syn_retr"] or st["synack_retr"]:
        return {"unknown": "setup_resent"}
    out = _setup(by_frame[st["syn"]], by_frame[st["synack"]], "SYN", "SYN-ACK")
    # From the SYN to the client's own ACK is longer than to the SYN-ACK by the way from the recorder
    # to the client and back: nothing when the client recorded it, the whole trip at the server.
    leg = (st["first_rtt"] or 0) - out.get("ms", 0)
    return dict(out, client_leg_ms=round(leg, 3)) if leg >= AWAY_MS and "ms" in out else out


def _trip(by_frame, setup: dict, start: int, first: int, resent: list, acks=()) -> dict:
    """Schema 1.9 `trip` of the wait between two frames: the round trip that opened the connection."""
    if any(start <= n <= first for n in resent):
        return {"unknown": "resent"}
    if "unknown" in setup:
        return setup
    out = {k: v for k, v in setup.items() if k != "at"}
    sent, answered = (float(by_frame[n]["frame.time_epoch"]) for n in (start, first))
    out["age_s"] = round(max(0.0, sent - setup["at"]), 3)
    # The receipt for the request, or for anything the client sent after it.
    receipt = min((t for n, t in acks if n >= start and sent <= t < answered), default=None)
    if receipt is not None:
        out["ack_ms"] = round((receipt - sent) * 1000, 3)
    return out


def _exchange_events(ev, by_frame, x: dict, key: str, common: dict, *, gap, limit, resent, late, others, trip=None, unanswered=None) -> list:
    """app and transfer events of one request. `gap`, `resent` and `late` describe missing and
    resent packets in the way of the connection (TCP segments or QUIC stream frames)."""
    start, first, end = x["start"], x["first"], x["end"]
    ts = lambda n: by_frame[n]["frame.time_epoch"]  # noqa: E731
    where = f" ({x['proto']} stream {x['stream']})" if x["stream"] is not None else ""
    what = f"{x['method'] or ''} {x['uri']}" if x["uri"] or x["proto"] == "HTTP/1" else "request, headers not readable"
    sent = f"; the request began in frame {x['n']}, its last part is timed" if start != x["n"] else ""
    lost = {"gap": x["gap"]} if x["gap"] else {}
    out = [ev(ts(start), "app", "start", f"{key}:req", f"frame {start} {what}".strip() + where + sent,
              **gap(start, first or limit), **({"trip": trip(start, first)} if trip and first is not None else {}),
              **(unanswered(start) if unanswered and first is None and end is None else {}), **common)]
    if first is not None:
        out.append(ev(ts(first), "app", "end", f"{key}:first-byte",
                      f"frame {first} first response payload byte" + where + resent(start, first),
                      **gap(start, first), **common))
        out.append(ev(ts(first), "transfer", "start", f"{key}:xfer-start",
                      f"frame {first} first response payload byte" + where
                      + (f"; stream reset by the {x['reset'][1]} in frame {x['reset'][0]}, so the response "
                         "has no end" if x["reset"] and end is None else ""),
                      **{**gap(first, end or limit), **lost}, **common))
    if end is not None:
        shared = sum(1 for o in others if first is not None and o["first"] is not None
                     and o["first"] < end and (o["end"] or end) > first) if where else 0
        out.append(ev(ts(end), "transfer", "end", f"{key}:resp",
                      f"frame {end} completes HTTP {x['status'] or ''} response" + where
                      + (f"; {shared} other response(s) shared the connection meanwhile" if shared else "")
                      + (resent(first, end) if first is not None else "") + late(end),
                      **({"http_status": str(x["status"])} if x["status"] else {}), **{**gap(first, end or limit), **lost}, **common))
    return out


def _quic_events(ev, by_frame, q: dict, cap: str, named, unread: str = HTTPS_NO_KEYS) -> list:
    """Events of one QUIC connection: tcp skipped, tls (the handshake), and the requests on it if
    the key log let TShark read them. Without keys app/transfer stay unknown (Q2)."""
    num = q["num"]
    q["conn"] = conn = f"{cap}:quic{num}"
    host = q["host"]
    note = (f"{QUIC_MARK} {num} is encrypted, {unread}: the requests on this connection cannot "
            "be told apart and app/transfer are not measured, because requests, responses and "
            "session tickets all travel in encrypted 1-RTT packets (finding Q2); the connection "
            "is named by position" + (f"; server name {host} from the ClientHello SNI" if host else ""))
    if q["spare"]:
        note = (f"{QUIC_MARK} {num} {SPARE}: a spare connection; it is named by position"
                + (f"; server name {host} from the ClientHello SNI" if host else ""))
    common = dict(request_id=f"{conn}#1", conn_id=conn, host=host, correlation=note)
    if q["exchanges"]:
        where = f"QUIC connection {num}"
        common = named(q["exchanges"][0], 0, conn, where, q["exchanges"][0]["host"] or host)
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
                  + (f" (SNI {host})" if host else "") + "".join("; " + x for x in extra),
                  **({"failure": no_reply(len(q["ch_sends"]), ms(q["ch_sends"][-1]))}
                     if len(q["ch_sends"]) > 1 and not q["received"] else {}), **common))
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
    for i, x in enumerate(q["exchanges"]):
        key = _key(f"quic{num}", x)
        if i:
            common = named(x, i, conn, where, x["host"] or host)
            for phase, why in (("dns", "no lookup needed for this request"),
                               ("tcp", "no TCP: HTTP/3 runs over QUIC (UDP)"),
                               ("tls", f"QUIC connection {num} was set up for an earlier request")):
                out.append(ev(by_frame[x["start"]]["frame.time_epoch"], phase, "skipped", f"{key}:{phase}-skip",
                              f"connection reused: {why}", **common))

        def resent(lo, hi, x=x):
            frames = [n for n in x["resent"] if lo < n <= hi]
            return (f"; {len(frames)} packet(s) in this phase resent data of this stream (frame"
                    f"{'s' if len(frames) > 1 else ''} {', '.join(map(str, frames))}); duration not adjusted"
                    if frames else "")
        out.extend(_exchange_events(ev, by_frame, x, key, common, gap=lambda lo, hi: {}, limit=None,
                                    resent=resent, late=lambda end: "",
                                    others=[o for o in q["exchanges"] if o is not x],
                                    trip=lambda lo, hi, x=x: _trip(by_frame, q["setup"], lo, hi, x["resent"])))
    return out


def _key_ids(keylog: str | None) -> set:
    """Client randoms in a TLS key log: each names the connection whose keys the line holds."""
    if not keylog:
        return set()
    with open(keylog, encoding="utf-8", errors="replace") as fh:
        return {p[1].lower() for p in (line.split() for line in fh) if len(p) >= 3 and not p[0].startswith("#")}


def _unread(randoms: list, keylog: str | None, keys: set) -> str:
    """Why the requests of an encrypted connection could not be read (a marker hints.py knows)."""
    if not keylog:
        return HTTPS_NO_KEYS
    return KEYS_UNREAD if any(x.replace(":", "").lower() in keys for x in randoms) else KEYS_ELSEWHERE


def convert(path: str, branch: str, service: str, tshark: str | None = None,
            keylog: str | None = None, full: bool = True) -> tuple[list, dict]:
    """(events, meta). With full=False the events come without meta["base"], the fields they all share:
    write_jsonl() adds those, and a big capture needs about a sixth less memory."""
    sha = file_sha256(path)
    cap = os.path.basename(path)
    tag = sha[:12]
    warnings: list[str] = []
    notes: list[str] = []
    frame_map: dict = {}
    rows = run_tshark(path, tshark, keylog, warnings, notes, frame_map)
    rows, quoted = pcap_broken.Unreachable.split(rows)
    dead = pcap_broken.Unreachable(quoted)
    last_epoch = max((float(r["frame.time_epoch"]) for r in rows), default=0.0)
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
        e = dict(ts=iso_from_epoch(ts_epoch), phase=phase, edge=edge,
                 event_id=f"pcap:{tag}:{event_id}", detail=detail)
        e.update((k, v) for k, v in kw.items() if v is not None)
        if caveat:
            e["caveat"] = caveat
        return e

    by_frame = _ByFrame(rows)
    keys = _key_ids(keylog)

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
                    "server": (_vals(q, "ip.dst") + _vals(q, "ipv6.dst") + [None])[0],
                    "qts": q["frame.time_epoch"],
                    "aframe": int(a["frame.number"]) if a else None,
                    "ats": a["frame.time_epoch"] if a else None,
                    "dnstime": a.get("dns.time") if a else None,
                    "rcode": _rcode(a),
                    "addresses": _vals(a, "dns.a") + _vals(a, "dns.aaaa") if a else [],
                    "retrans": retrans_of.get(qn, [])})
    txs.sort(key=lambda t: t["qframe"])

    # ---- TCP streams and HTTP exchanges ----------------------------------------------
    streams: dict[str, dict] = {}
    for r in rows:
        s = r.get("tcp.stream")
        if s is None:
            continue
        st = streams.get(s)
        if st is None:
            st = streams[s] = _Stream()
        n = int(r["frame.number"])
        st["last"] = n
        st["dns"] = st["dns"] or "dns.id" in r
        syn, ack = _true(r.get("tcp.flags.syn")), _true(r.get("tcp.flags.ack"))
        if any(_true(r.get(k)) for k in RETRANSMISSION):
            st["retr"].append(n)
            if syn:
                st["synack_retr" if ack else "syn_retr"].append(n)
        elif _true((_vals(r, "tcp.analysis.out_of_order") or [None])[-1]):
            st["late"].append(n)   # a lost segment sent again soon looks like this (pcap_network.py)
        if _ACKED in r:
            st["acks"].append((n, float(r[_ACKED])))
        if "tcp.analysis.initial_rtt" in r and st["first_rtt"] is None:
            st["first_rtt"] = float(_vals(r, "tcp.analysis.initial_rtt")[0]) * 1000
        for k in GAPS:
            if _true(r.get(k)):
                st["gaps"].append((n, k.rsplit(".", 1)[1]))
        if syn and not ack and st["syn"] is None:
            st["syn"] = n
            st["client_port"], st["server_port"] = r.get("tcp.srcport"), r.get("tcp.dstport")
            st["server_ip"] = (_vals(r, "ip.dst") + _vals(r, "ipv6.dst") + [None])[0]
        elif syn and ack and st["synack"] is None:
            st["synack"] = n
            st["asked"] = (float(r["frame.time_epoch"]), n)   # some servers speak first (SSH, mail, MySQL)
        if _true(r.get("tcp.flags.reset")) and st["synack"] is None and st["syn"] is not None \
                and r.get("tcp.srcport") == st["server_port"]:
            st["server_rst"].append(n)
        elif st["syn"] is not None and not syn:   # only a connection that opened goes on, also when its SYN-ACK is missing
            st["went_on"] = st["went_on"] or not _true(r.get("tcp.flags.reset"))
        side = "s" if st["server_port"] is not None and r.get("tcp.srcport") == st["server_port"] else "c"
        if st["synack"] is not None:
            if _true(r.get("tcp.flags.reset")):
                st["closed"].append((n, side, "reset"))
            elif "tcp.flags.fin" in r:
                st["closed"].append((n, side, "closed"))
            if "tls.alert_message.desc" in r:
                st["alerts"] += [(n, side, d) for d in _vals(r, "tls.alert_message.desc") if d in pcap_broken.ALERTS]
        if not st["tls"] and int(r.get("tcp.len") or 0) > 0:   # the longest wait after something the client sent
            now = float(r["frame.time_epoch"])
            if side == "c":
                st["client_data"], st["asked"] = 1, (now, n)
            elif st["asked"]:
                ms = (now - st["asked"][0]) * 1000
                if st["longest"] is None or ms > st["longest"][0]:
                    st["longest"] = (ms, st["asked"][1], n)
                st["asked"] = None
        hs = _vals(r, "tls.handshake.type")
        cts = _vals(r, "tls.record.content_type") + _vals(r, "tls.record.opaque_type")
        if hs or cts:
            st["tls"] = True
            st["tls_recs"].append((n, side, cts))
            if "1" in hs and st["tls_ch"] is None:
                st["tls_ch"] = n
                st["randoms"] = _vals(r, "tls.handshake.random")
                st["sni"] = (_vals(r, "tls.handshake.extensions_server_name") or [None])[0]
            if "2" in hs and st["tls_sh"] is None:
                st["tls_sh"] = n
                st["tls13"] = "0x0304" in _vals(r, "tls.handshake.extensions.supported_version")
        if "http2.type" in r:
            st["h2"].append((n, r))
            if st["client_port"] is None and r.get("http2.headers.method"):
                st["client_port"], st["server_port"] = r.get("tcp.srcport"), r.get("tcp.dstport")
        if "http.request" in r or r.get("http.request.method"):
            st["requests"].append(n)
            if st["client_port"] is None:
                st["client_port"], st["server_port"] = r.get("tcp.srcport"), r.get("tcp.dstport")
        for q in _vals(r, "http.request_in"):   # several when a late packet completes more than one
            st["responses"][int(q)] = n
        if st["server_port"] is not None and r.get("tcp.srcport") == st["server_port"] \
                and int(r.get("tcp.len") or 0) > 0:
            # On TLS only a decrypted application-data record is response data: TLS 1.3 servers
            # send session tickets (handshake records) after the handshake, which would otherwise
            # pass for the first response byte (finding L1).
            if not st["tls"] or "23" in _vals(r, "tls.record.content_type"):
                st["server_data"].append(n)

    # Address -> [(answer frame, name)], to name a connection that never got as far as saying a name.
    names_of: dict[str, list] = {}
    for q in txs:
        if q["aframe"]:
            for address in q["addresses"]:
                names_of.setdefault(address, []).append((q["aframe"], q["name"]))

    def never_opened(sid, st, conn):
        """Events of a connection that did not open; returns its host, or None when nothing is proven."""
        syn, tries = st["syn"], 1 + len(st["syn_retr"])
        if syn is None or st["synack"] is not None or st["server_data"] or st["went_on"]:
            return None
        told = dead.of(by_frame[syn])
        if not (st["server_rst"] or st["syn_retr"] or told):
            return None
        address = st["server_ip"] or "unknown address"
        name = next((n for f, n in reversed(names_of.get(address, [])) if f < syn), None)
        host = name or address
        note = (f"the connection on TCP stream {sid} never opened, so it carried no request; it is named by its position"
                + (f"; {name} is the name the last DNS answer before it gave for {address}" if name else ""))
        common = dict(request_id=f"{conn}#1", conn_id=conn, host=host, correlation=note)
        t0 = by_frame[syn]["frame.time_epoch"]
        text = f"frame {syn} SYN to {address} port {st['server_port']}"
        if st["server_rst"]:
            last = st["server_rst"][-1]
            ts = by_frame[last]["frame.time_epoch"]
            events.append(ev(t0, "tcp", "start", f"tcp{sid}:syn", text, **_server(st), **common))
            events.append(ev(ts, "tcp", "end", f"tcp{sid}:refused", f"frame {last} RST: the server refused the connection"
                             + (f" ({len(st['server_rst'])} times)" if len(st["server_rst"]) > 1 else ""),
                             failure=connection_refused(), **common))
        elif told:
            again = f"; sent again in frames {', '.join(map(str, st['syn_retr']))}" if st["syn_retr"] else ""
            events.append(ev(t0, "tcp", "start", f"tcp{sid}:syn", f"{text}{again}; frame {told[0]} ICMP from {told[2]}: "
                             f"destination unreachable ({told[1]})", failure=unreachable(told[1], told[2]), **_server(st), **common))
        else:
            last = st["syn_retr"][-1]
            ms = (float(by_frame[last]["frame.time_epoch"]) - float(t0)) * 1000
            events.append(ev(t0, "tcp", "start", f"tcp{sid}:syn", text + "; sent again in frames "
                             + ", ".join(map(str, st["syn_retr"])) + "; no answer in the capture",
                             failure=no_reply(tries, ms), **_server(st), **common))
        for phase in ("tls", "app", "transfer"):
            events.append(ev(t0, phase, "skipped", f"tcp{sid}:{phase}-unopened", "the connection never opened", **common))
        return host

    used_tx = set()
    already_open = 0   # connections the recording joined in the middle
    dns_jobs: list = []
    block_end: dict[str, int] = {}
    last_conn_to_host: dict[str, float] = {}
    # The same X-Request-ID on several exchanges (a browser adds extra headers to every request
    # of the page, e.g. its /favicon.ico: finding B3) must not merge them into one request. The
    # earliest exchange keeps the id; later ones become "<id>~<n>" with a correlation note.
    for st in streams.values():
        st["exchanges"] = (h2_exchanges(st["h2"], st["server_port"]) if st["h2"] and not st["requests"]
                           else _http1_exchanges(st, by_frame))
    quic = _quic_connections(rows)
    tool = _find_tshark(tshark)
    programs = pcap_programs.Programs(rows, not _UNKNOWN.get(tool, set()) & set(pcap_programs.FIELDS))
    program_of: dict[str, dict] = {}   # connection -> the event fields that name its program
    network = network_record(rows, streams, quic, txs, base, f"pcap:{tag}:network")
    id_seen: dict = {}
    repeat_name: dict = {}
    for x in [x for c in list(streams.values()) + quic for x in c["exchanges"]]:
        vals = _request_ids(x["ids"])
        if len(vals) == 1:
            id_seen.setdefault(vals.pop(), []).append(x)
    for rid0, same in id_seen.items():
        same.sort(key=lambda x: (x["n"], x["stream"] or 0))
        for n, x in enumerate(same[1:], start=2):
            repeat_name[id(x)] = (f"{rid0}~{n}", same[0]["n"])

    def named(x, i, conn, where, host) -> dict:
        """request_id, conn_id, host and correlation note of exchange i on one connection."""
        ids = sorted(_request_ids(x["ids"]))
        corr = None
        if len(ids) == 1 and id(x) in repeat_name:
            rid, first = repeat_name[id(x)]
            corr = (f"X-Request-ID {ids[0]} also on the earlier request in frame {first}; this "
                    f"exchange ({x['method'] or 'GET'} {x['uri']}) is listed separately")
        elif len(ids) == 1:
            rid = ids[0]
        else:
            rid = f"{conn}#{i + 1}"
            corr = (f"request named by its position on {where} (exchange {i + 1}); "
                    + (f"X-Request-ID is ambiguous ({', '.join(ids)})" if ids else "no X-Request-ID header"))
        return dict(request_id=rid, conn_id=conn, host=host, correlation=corr)

    for sid in sorted(streams, key=lambda s: (streams[s]["syn"] or streams[s]["exchanges"][0]["n"]
                                              if streams[s]["exchanges"] or streams[s]["syn"] else 0)):
        st = streams.pop(sid)   # freed when its events are written (memory on a big capture)
        conn = f"{cap}:tcp{sid}"
        program_of[conn] = programs.of("tcp", sid, st["client_port"], st["synack"] is not None or bool(st["server_data"]))

        def tcp_events(common, **end):
            gap = _gap(st, st["syn"], st["synack"])
            if st["syn"] is not None:
                events.append(ev(by_frame[st["syn"]]["frame.time_epoch"], "tcp", "start", f"tcp{sid}:syn",
                                 f"frame {st['syn']} SYN" + _handshake_note(st, "syn"), **gap, **_server(st), **common))
            if st["synack"] is not None:
                events.append(ev(by_frame[st["synack"]]["frame.time_epoch"], "tcp", "end", f"tcp{sid}:synack",
                                 f"frame {st['synack']} SYN-ACK" + _handshake_note(st, "synack"), **end, **gap, **common))

        if not st["exchanges"] and st["tls_ch"] is None:
            host = never_opened(sid, st, conn)
            if host is None:
                if st["syn"] is None and not st["dns"] and (st["server_data"] or st["client_data"] or st["tls"]):
                    already_open += 1
                if st["syn"] is None or st["synack"] is None and not st["went_on"] or st["dns"]:   # DNS over TCP is read as DNS
                    continue
                address = st["server_ip"] or "unknown address"
                name = next((n for f, n in reversed(names_of.get(address, [])) if f < st["syn"]), None)
                host = name or address
                happened, note = pcap_broken.opened(st, by_frame) if st["synack"] is not None and not st["gaps"] else (
                    None, "packets of it are missing from the recording, so it cannot be told whether it carried a request")
                tcp_events(dict(request_id=f"{conn}#1", conn_id=conn, host=host, correlation=(
                    f"TCP stream {sid} to port {st['server_port']}: {note}; it is named by its position"
                    + (f"; {name} is the name the last DNS answer before it gave for {address}" if name else ""))), opened=happened)
        elif not st["exchanges"]:
            host = st["sni"]
            if st["h2"] and not st["gaps"]:   # with packets missing, a request may have been among them
                note = (f"HTTPS on TCP stream {sid} {SPARE}: a spare HTTP/2 "
                        "connection; the stream is named by position")
            else:
                note = (f"HTTPS on TCP stream {sid} is {_unread(st['randoms'], keylog, keys)}: the requests on this "
                        "connection cannot be told apart and app/transfer are not measured, because "
                        "encrypted session tickets look like response data (finding L1); the stream is "
                        "named by position")
            note += f"; server name {host} from the ClientHello SNI" if host else ""
            common = dict(request_id=f"{cap}:tcp{sid}#1", conn_id=conn, host=host, correlation=note)
            tcp_events(common)
            events.extend(_tls_events(ev, by_frame, st, sid, common, last_epoch))
        else:
            host = st["exchanges"][0]["host"] or st["sni"] or None
            # A browser behind a proxy first asks it to open the way (CONNECT) and only then starts TLS with the
            # real server on the same connection: the handshake belongs to what comes after the last CONNECT.
            tunnel = max((i for i, x in enumerate(st["exchanges"]) if x["method"] == "CONNECT"), default=-1)
            for i, x in enumerate(st["exchanges"]):
                common = named(x, i, conn, f"TCP stream {sid}", x["host"] or host)
                if i <= tunnel:
                    common["correlation"] = "; ".join(filter(None, (common["correlation"], f"{PROXY} to {x['uri']}")))
                t_req = by_frame[x["start"]]["frame.time_epoch"]
                key = _key(f"tcp{sid}", x)
                if i == 0:
                    tcp_events(common)
                else:
                    events.append(ev(t_req, "tcp", "skipped", f"{key}:tcp-skip",
                                     f"connection reused: TCP stream {sid} was opened"
                                     + (f" at frame {st['syn']}" if st["syn"] else "")
                                     + " for an earlier request", **common))
                    events.append(ev(t_req, "dns", "skipped", f"{key}:dns-skip",
                                     "connection reused: no lookup needed for this request", **common))
                if not st["tls"] or i <= tunnel:
                    events.append(ev(t_req, "tls", "skipped", f"{key}:tls-skip",
                                     f"cleartext HTTP on TCP stream {sid}", **common))
                elif i == tunnel + 1:
                    events.extend(_tls_events(ev, by_frame, st, sid, common, last_epoch))
                else:
                    events.append(ev(t_req, "tls", "skipped", f"{key}:tls-skip",
                                     f"connection reused: the TLS session on TCP stream {sid} was "
                                     "set up for an earlier request", **common))
                # App / transfer
                others = [o for o in st["exchanges"] if o is not x]
                last_one = x["proto"] != "HTTP/1" or i == len(st["exchanges"]) - 1
                if x["proto"] == "HTTP/1":   # one request at a time: this exchange ends where the next begins
                    limit = next((o["n"] - 1 for o in others if o["n"] > x["n"]), st["last"])
                else:
                    limit = st["last"]
                    if any((o["end"] or st["last"]) > (x["end"] or 0) for o in others):
                        limit = x["end"] or limit   # later packets belong to other requests too
                events.extend(_exchange_events(
                    ev, by_frame, x, key, common,
                    gap=lambda lo, hi: _gap(st, lo, hi), limit=limit,
                    resent=lambda lo, hi: _retrans_note(st, lo, hi),
                    late=lambda end: _late_retrans_note(st, end, limit), others=others,
                    trip=lambda lo, hi: _trip(by_frame, _tcp_setup(st, by_frame), lo, hi, st["retr"] + st["late"], st["acks"])
                    if i > tunnel else None,   # behind a proxy the wait is not "the server's own work"
                    unanswered=(lambda n: pcap_broken.unanswered(st, by_frame, n, last_epoch)) if last_one and not x["reset"] else None))
            if st["tls_ch"] is not None and 0 <= tunnel == len(st["exchanges"]) - 1:   # nothing after CONNECT could be read
                n = tunnel + 2
                common = dict(request_id=f"{conn}#{n}", conn_id=conn, host=st["sni"] or host, correlation=(
                    f"HTTPS on TCP stream {sid} inside the way a proxy opened is {_unread(st['randoms'], keylog, keys)}: its requests "
                    "cannot be told apart and app/transfer are not measured; it is named by its position"))
                t_ch = by_frame[st["tls_ch"]]["frame.time_epoch"]
                for phase, why in (("dns", "the proxy looks the name up, not this computer"),
                                   ("tcp", f"connection reused: the proxy opened the way on TCP stream {sid}")):
                    events.append(ev(t_ch, phase, "skipped", f"tcp{sid}:tunnel-{phase}-skip", why, **common))
                events.extend(_tls_events(ev, by_frame, st, sid, common, last_epoch))
        block_end[conn] = len(events)
        if host and host != st["server_ip"] and st["syn"] is not None:
            syn_ts = float(by_frame[st["syn"]]["frame.time_epoch"])
            # Order connections by their first request: a browser may open a spare connection
            # first that only carries a later request (Chrome; hard-test bug L2). The lookup
            # belongs to the request that waited for it.
            # A spare connection that never carried a request (Chrome opens one or two while the
            # first handshake is slow) comes after every connection that did, so it cannot take
            # the lookup; when no connection shows traffic, SYN order decides as before.
            order_ts = float(by_frame[st["exchanges"][0]["n"]]["frame.time_epoch"]) if st["exchanges"] else syn_ts
            dns_jobs.append((0 if _carried_request(st) else 1 if st["synack"] else 2, order_ts, syn_ts, st["syn"], host, conn,
                             f"SYN frame {st['syn']}"))

    # ---- QUIC connections (HTTP/3) ---------------------------------------------------
    for q in quic:
        events.extend(_quic_events(ev, by_frame, q, cap, named, _unread(q["randoms"], keylog, keys)))
        block_end[q["conn"]] = len(events)
        program_of[q["conn"]] = programs.of("quic", q["num"], q["client_port"])
        if q["host"]:
            q_ts = float(by_frame[q["start"]]["frame.time_epoch"])
            dns_jobs.append((1 if q["spare"] else 0, q_ts, q_ts, q["start"], q["host"], q["conn"], f"first QUIC Initial frame {q['start']}"))

    told = set()   # the program is written once per request, on its first event
    for e in events:
        if e.get("conn_id") in program_of and e["request_id"] not in told:
            told.add(e["request_id"])
            e.update(program_of[e["conn_id"]])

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
        # transactions of one type only when every one but the last went unanswered or got an error.
        def chain_ok(v):
            v = sorted(v, key=lambda t: float(t["qts"]))
            return all(t["ats"] is None or t["rcode"] for t in v[:-1])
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
    # Lookups that found nothing, so no connection followed: each is an entry of its own
    for group, where, failure in pcap_broken.lookups(txs, used_tx, dead, by_frame):
        events.extend(pcap_broken.lookup_events(ev, by_frame, cap, group, where, failure))
        used_tx.update(t["qframe"] for t in group)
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
            if e.get("trip", {}).get("from"):
                e["trip"] = dict(e["trip"], **{"from": _map_frames(e["trip"]["from"], frame_map)})
    meta = {"pcap": cap, "sha256": sha, "tshark": tshark_version(tshark), "packets": len(rows),
            "keylog": os.path.basename(keylog) if keylog else None, "warnings": warnings, "notes": notes,
            "network": network, "remarks": [] if not already_open else [
                f"{already_open} connection(s) were already open when the recording began, so their start is not in it; "
                "to time them, start recording first and open the page or program after that"], "base": base}
    if full:
        events = [{**base, **e} for e in events]
    return events, meta
