"""Build tiny pcap files at run time (no binary fixtures): one IPv4/Ethernet frame per call.

Used to check, with the real TShark, that the fields nir reads (retransmission, lost segment,
DNS rcode) appear the way the converter expects.
"""
import socket
import struct

SYN, ACK, PSH = 2, 16, 8
CLIENT, SERVER, RESOLVER = "10.0.0.1", "10.0.0.2", "10.0.0.53"


def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _ip(src, dst, proto, body):
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    hdr = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(body), 1, 0, 64, proto, 0) + s + d
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return b"\0" * 6 + b"\1" + b"\0" * 5 + b"\x08\x00" + hdr + body, s, d


def tcp(src, dst, sport, dport, seq, ack, flags, payload=b""):
    th = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0)
    s, d = socket.inet_aton(src), socket.inet_aton(dst)
    pseudo = s + d + struct.pack("!BBH", 0, 6, len(th) + len(payload))
    th = th[:16] + struct.pack("!H", _csum(pseudo + th + payload)) + th[18:]
    return _ip(src, dst, 6, th + payload)[0]


def udp(src, dst, sport, dport, payload):
    return _ip(src, dst, 17, struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload)[0]


def dns_message(txid, response, rcode, qtype=1, name=b"\x01h\x04test\x00"):
    """A DNS query (or, with response=True, an empty answer carrying `rcode`) for h.test."""
    flags = (0x8000 if response else 0) | 0x0100 | rcode
    return struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0) + name + struct.pack("!HH", qtype, 1)


def write_pcap(path, frames):
    """frames: [(epoch_seconds, ethernet_frame_bytes)]"""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for t, fr in frames:
            fh.write(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(fr), len(fr)) + fr)


REQ = b"GET /x HTTP/1.1\r\nHost: h.test\r\nX-Request-ID: r1\r\n\r\n"


def http_flow(t0, sport=40000, syn_twice=False, response=None, resend=()):
    """A client/server HTTP exchange. `response` is a list of (offset_s, bytes) server segments, in
    stream order; indexes in `resend` are sent a second time right after the original."""
    c = lambda seq, ack, fl, p=b"": tcp(CLIENT, SERVER, sport, 80, seq, ack, fl, p)  # noqa: E731
    s = lambda seq, ack, fl, p=b"": tcp(SERVER, CLIENT, 80, sport, seq, ack, fl, p)  # noqa: E731
    out = [(t0, c(100, 0, SYN))]
    if syn_twice:
        out.append((t0 + 1.0, c(100, 0, SYN)))
    ta = t0 + (1.01 if syn_twice else 0.01)
    out += [(ta, s(500, 101, SYN | ACK)), (ta + 0.01, c(101, 501, ACK)),
            (ta + 0.02, c(101, 501, ACK | PSH, REQ))]
    seq, ack = 501, 101 + len(REQ)
    for i, (dt, data) in enumerate(response or []):
        out.append((ta + 0.02 + dt, s(seq, ack, ACK | PSH, data)))
        if i in resend:
            out.append((ta + 0.02 + dt + 0.001, s(seq, ack, ACK | PSH, data)))
        seq += len(data)
    return out, seq, ack
