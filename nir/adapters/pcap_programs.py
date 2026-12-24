"""Which program on the recording computer had each connection open (schema 1.8, finding P1).

Wireshark 5 (its window by default, dumpcap and tshark with --process-info) writes the process ID and
name into a pcapng file next to each TCP or UDP packet, by asking the operating system who has the
socket open. TShark 5 shows them as frame.process.*. NIR reads the ID and the name only: never the
path, the command line or the user, which can hold a Windows user name, a password or a token.

The names are those of processes on the computer that recorded. What follows from that:
  * A packet between two programs on one computer lists both, the sender first. The program that
    made the request is the one that is first in the client's packets and last in the server's.
    When only one program was seen, it could be either end, so none is named.
  * A recording made on the server names the server's program, which did not make the request. That
    is recognised when the server's address talks to several others and the client's only to it.
  * The operating system is asked while the packet is being captured, so a connection that closed
    at once, or one of another computer, has no name. Nothing is guessed from an address or a site.
"""
from __future__ import annotations

FIELDS = ["frame.process.pid", "frame.process.name"]
KEY = "nir.programs"


def pack(layers: dict, shared: dict) -> None:
    """Replace the two fields of one packet by one value: ((process ID, name or None), ...)."""
    pids, names = layers.pop(FIELDS[0], None) or [], layers.pop(FIELDS[1], None) or []
    pids = [p for p in pids if p != "0"]   # 0 = not available
    if pids:
        if len(names) != len(pids):        # a process without a name: which one is not said
            names = [None] * len(pids)
        found = tuple(zip(pids, names))
        layers[KEY] = [shared.setdefault(found, found)]


def label(program: tuple) -> str:
    pid, name = program
    return f"{name} (PID {pid})" if name else f"PID {pid}"


def _last(row, *fields):
    for f in fields:
        v = row.get(f)
        if v is not None:
            return v[-1] if isinstance(v, list) else v
    return None


def _client_of(sent: list, received: list) -> tuple | None:
    """Both ends on one computer: `sent` lists client then server, `received` server then client."""
    for a in sent:
        for b in received:
            for k in range(1, len(a)):
                if b == a[k:] + a[:k]:
                    return a[:k]
    return None


class Programs:
    """The programs named in one capture, by connection."""

    def __init__(self, rows: list, readable: bool):
        self.readable = readable   # False: this TShark is older than 5 and cannot show them
        self.seen: dict = {}       # ("tcp" or "quic", number) -> {(source port, programs): None}
        self.address: dict = {}    # ("tcp" or "quic", number) -> {port: address}
        self.peers: dict = {}      # address -> the addresses it exchanged named packets with
        for r in rows:
            found = r.get(KEY)
            if not found:
                continue
            src, dst = _last(r, "ip.src", "ipv6.src"), _last(r, "ip.dst", "ipv6.dst")
            self.peers.setdefault(src, set()).add(dst)
            self.peers.setdefault(dst, set()).add(src)
            for kind, number, port in (("tcp", "tcp.stream", "tcp.srcport"),
                                       ("quic", "quic.connection.number", "udp.srcport")):
                if (n := _last(r, number)) is not None:
                    self.seen.setdefault((kind, n), {})[_last(r, port), found] = None
                    other = port.replace("srcport", "dstport")
                    self.address.setdefault((kind, n), {}).update({_last(r, port): src, _last(r, other): dst})

    def of(self, kind: str, number: str, client_port, opened: bool = True) -> dict:
        """The event fields that name the program behind one connection, or say why it is unknown."""
        seen = self.seen.get((kind, number))
        if not seen:
            return {"program_note": "old tshark" if not self.readable else "missed" if self.peers else "not recorded"}
        ends = self.address[kind, number]
        client, server = ends.get(client_port), next((a for port, a in ends.items() if port != client_port), None)
        sent = [p for port, p in seen if port == client_port]
        received = [p for port, p in seen if port != client_port]
        here = _client_of(sent, received)
        if here is None:
            here = tuple(dict.fromkeys(p for found in sent + received for p in found))
            if client == server or _loopback(client) and _loopback(server):
                if opened or len(here) > 1:   # refused: nothing was listening, so it is the client
                    return {"program_note": "one end"}
            elif len(self.peers.get(server, ())) > 1 and len(self.peers.get(client, ())) == 1:
                return {"program_note": "server: " + ", ".join(map(label, here))}
        return {"program": ", ".join(map(label, here))}


def _loopback(address: str | None) -> bool:
    return bool(address) and (address.startswith("127.") or address == "::1")
