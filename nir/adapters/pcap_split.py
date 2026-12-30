"""Divide a big capture into parts by connection, so TShark needs memory for one part at a time.

TShark remembers something about every packet it reads, so its memory grows with the file. Cutting
a capture by time or by packet count would cut connections in two: a request in one part and its
answer in the next. Here every packet goes to the part chosen by its own connection (the two
addresses and ports, the same in both directions), so a connection is always whole and each packet
is in exactly one part. pcap.py reads the parts one after another and puts the original packet and
connection numbers back, so the result is the same as reading the file in one go.

What must stay together and does not show its ports goes by address pair: when a capture holds IP
fragments, IPv6 extension headers or a UDP tunnel (VXLAN, Geneve), the whole capture is divided by
address pair only. An ICMP error goes with the connection it is about. A link type this module does
not know is not divided at all.

A capture that would fit in one go is divided too, when it is long enough to be worth it: TShark works
on one processor core, so four of them side by side are about three times faster (`plan`).

One thing can move between the parts of a really big capture: a QUIC connection that changes its address on the way (a laptop
that switches network). Its packets after the change are then read as an unknown connection.
"""
from __future__ import annotations

import os
import struct
import zlib
from array import array

WORTH_IT = 20_000      # packets; a smaller capture takes TShark about two seconds
READERS = 4            # more TSharks than this would mostly wait for each other
PART_PACKETS = 1_000_000
PART_BYTES = 400 * 1024 * 1024
_ETHERNET, _RAW, _NULL, _SLL, _SLL2 = 1, (101, 12, 14, 228, 229), (0, 108), 113, 276
_TUNNELS = (4789, 8472, 6081)
_LOOSE = object()


class CannotSplit(Exception):
    """The file is not one this module can divide; read it in one go instead."""


class Part:
    def __init__(self, path: str):
        self.path = path
        self.frames = array("Q")    # frame number in the part - 1 -> frame number in the capture
        self.file = None


def _ip_offset(link: int, p: bytes) -> int | None:
    if link == _ETHERNET:
        at = 12
        while p[at:at + 2] in (b"\x81\x00", b"\x88\xa8"):
            at += 4
        return at + 2 if p[at:at + 2] in (b"\x08\x00", b"\x86\xdd") else None
    if link in _RAW:
        return 0
    if link in _NULL:
        return 4
    if link == _SLL:
        return 16 if p[14:16] in (b"\x08\x00", b"\x86\xdd") else None
    if link == _SLL2:
        return 20 if p[0:2] in (b"\x08\x00", b"\x86\xdd") else None
    raise CannotSplit(f"link type {link}")


def _flow(p: bytes, at: int, by_pair: bool):
    """(key, is a TCP packet that TShark's filter would not show) of the IP packet at `at`.
    The key is None when it is not IP, and _LOOSE when the capture must be divided by address pair."""
    if len(p) < at + 20:
        return None, False
    version = p[at] >> 4
    if version == 4:
        proto, src, dst, up = p[at + 9], p[at + 12:at + 16], p[at + 16:at + 20], at + (p[at] & 15) * 4
        plain = not (p[at + 6] & 0x3F or p[at + 7])   # not a fragment
    elif version == 6 and len(p) >= at + 40:
        proto, src, dst, up = p[at + 6], p[at + 8:at + 24], p[at + 24:at + 40], at + 40
        plain = proto not in (0, 43, 44, 60)
    else:
        return None, False
    if proto == 1 and p[up:up + 1] in (b"\x03", b"\x05", b"\x0b") or proto == 58 and p[up:up + 1] in (b"\x01", b"\x02", b"\x03", b"\x04"):
        inner, _ = _flow(p, up + 8, by_pair)   # an ICMP error quotes the packet it is about
        if inner is not None:
            return inner, False
    if by_pair:
        return min(src, dst) + max(src, dst), False
    if not plain:
        return _LOOSE, False
    if proto not in (6, 17) or len(p) < up + 4:
        return min(src, dst) + max(src, dst), False
    a, b = src + p[up:up + 2], dst + p[up + 2:up + 4]
    if proto == 17 and int.from_bytes(p[up + 2:up + 4], "big") in _TUNNELS:
        return _LOOSE, False
    return (a + b if a <= b else b + a) + bytes((proto,)), proto == 6


def row_key(address_a: str, port_a: str, address_b: str, port_b: str) -> bytes:
    """The key _flow gives a TCP packet with these addresses and ports."""
    import ipaddress
    a, b = (ipaddress.ip_address(x).packed + int(y).to_bytes(2, "big") for x, y in ((address_a, port_a), (address_b, port_b)))
    return (a + b if a <= b else b + a) + b"\x06"


def _records(fh):
    """Yield (kind, raw bytes, link type, packet) for every record: "all" goes to every part,
    "packet" to one, "tail" is an incomplete last record."""
    magic = fh.read(4)
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        order = "<" if magic[0] in (0xD4, 0x4D) else ">"
        head = magic + fh.read(20)
        if len(head) < 24:
            raise CannotSplit("no file header")
        link = struct.unpack(order + "I", head[20:24])[0] & 0x0FFFFFFF
        yield "all", head, None, None
        length = struct.Struct(order + "I").unpack_from
        while True:
            h = fh.read(16)
            if not h:
                return
            size = length(h, 8)[0] if len(h) == 16 else 0
            if size > 1 << 28:
                raise CannotSplit("a packet length that cannot be right")
            data = fh.read(size)
            if len(h) < 16 or len(data) < size:
                yield "tail", h + data, None, None
                return
            yield "packet", h + data, link, data
    if magic != b"\x0a\x0d\x0d\x0a":
        raise CannotSplit("not a pcap or pcapng file")
    order, links, head = "<", [], magic
    while True:
        head += fh.read(8 - len(head))
        if not head:
            return
        if len(head) == 8 and head[:4] == b"\x0a\x0d\x0d\x0a":
            head += fh.read(4)
            order = "<" if head[8:12] == b"\x4d\x3c\x2b\x1a" else ">"
            if links:
                raise CannotSplit("several captures in one file")   # interface numbers start again
        if len(head) < 8:
            yield "tail", head, None, None
            return
        kind, size = struct.unpack(order + "II", head[:8])
        if size < 12 or size % 4 or size > 1 << 28:
            raise CannotSplit("a block length that cannot be right")
        raw = head + fh.read(size - len(head))
        head = b""
        if len(raw) < size:
            yield "tail", raw, None, None
            return
        if kind == 6:       # Enhanced Packet Block
            iface, _, _, kept = struct.unpack(order + "IIII", raw[8:24])
            if iface >= len(links):
                raise CannotSplit("a packet of an unknown interface")
            yield "packet", raw, links[iface], raw[28:28 + kept]
        elif kind in (2, 3):
            raise CannotSplit("an old kind of packet block")
        else:
            if kind == 1:   # Interface Description Block
                links.append(struct.unpack(order + "H", raw[8:10])[0])
            if kind != 5:   # interface statistics count packets of the whole file
                yield "all", raw, None, None


def parts_needed(path: str, part_packets: int = PART_PACKETS, part_bytes: int = PART_BYTES) -> int:
    """How many parts keep TShark small; 1 = read the file in one go."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return 1   # TShark names the problem
    if size <= min(part_bytes, part_packets * 76):   # 76: the smallest TCP packet and its record header
        return 1
    with open(path, "rb", 1 << 20) as fh:
        packets = sum(1 for r in _records(fh) if r[0] == "packet")
    return max(-(-packets // part_packets), -(-size // part_bytes))


def plan(path: str) -> tuple[int, int, bool]:
    """(parts, how many TSharks at once, keep all UDP in one part). TShark uses one processor core, so
    parts read side by side are faster. Together they never hold more packets than one part of
    parts_needed(), so this needs no more memory than reading one after another."""
    needed, readers = parts_needed(path), min(READERS, os.cpu_count() or 1)
    if needed > 1:
        return needed * readers, readers, False
    if readers > 1 and parts_needed(path, part_packets=WORTH_IT) > 1:
        return readers, readers, True
    return 1, 1, False


def split(path: str, folder: str, n: int, udp_together: bool = False) -> tuple[list[Part], dict]:
    """Write `n` part files into `folder`. Also returns, for TCP connections whose first packet is a
    bare ACK (which NIR's filter leaves out), the frame number of that packet: TShark numbers
    connections by their first packet. With `udp_together` (the capture could be read in one go, and is
    divided only to be faster) nothing at all may differ from one read: all UDP goes to the first part, so
    a QUIC connection that changes its address stays whole, and what needs address pairs is not divided."""
    for by_pair in (False, True):
        parts = [Part(os.path.join(folder, f"part{i}.pcap")) for i in range(n)]
        quiet: dict = {}
        seen: set = set()
        loose = False
        try:
            for part in parts:
                part.file = open(part.path, "wb", 1 << 20)
            frame = 0
            with open(path, "rb", 1 << 20) as fh:
                for kind, raw, link, data in _records(fh):
                    if kind == "all":
                        for part in parts:
                            part.file.write(raw)
                        continue
                    if kind == "tail":
                        parts[0].file.write(raw)   # TShark then says the file was cut short
                        continue
                    frame += 1
                    at = _ip_offset(link, data)
                    key, tcp = (None, False) if at is None else _flow(data, at, by_pair)
                    if key is _LOOSE and udp_together:
                        raise CannotSplit("packets without ports")
                    if key is _LOOSE:
                        loose = True
                        break
                    if tcp or by_pair:
                        k = key if tcp else _tcp_key(data, at)
                        if k is not None and k not in seen:
                            seen.add(k)
                            if _bare_ack(data, at):
                                quiet[k] = frame
                    if udp_together and key and len(key) in (13, 37) and key[-1] == 17:
                        key = None
                    part = parts[zlib.crc32(key) % n] if key else parts[0]
                    part.file.write(raw)
                    part.frames.append(frame)
        finally:
            for part in parts:
                if part.file:
                    part.file.close()
        if not loose:
            return parts, quiet
    raise CannotSplit("packets without ports")   # not reached: by_pair never answers _LOOSE


def _tcp_key(p: bytes, at: int | None) -> bytes | None:
    if at is None:
        return None
    key, tcp = _flow(p, at, False)
    return key if tcp else None


def _bare_ack(p: bytes, at: int) -> bool:
    if p[at] >> 4 == 4:
        up, end = at + (p[at] & 15) * 4, at + int.from_bytes(p[at + 2:at + 4], "big")
    else:
        up, end = at + 40, at + 40 + int.from_bytes(p[at + 4:at + 6], "big")
    return len(p) >= up + 14 and not p[up + 13] & 0x07 and end == up + (p[up + 12] >> 4) * 4
