#!/usr/bin/env python3
"""Tiny HTTP/3 (QUIC) server for the isolated QUIC capture lab. Lab only: needs aioquic
(pinned in lab/quic-requirements.txt), which nir itself never imports.

  GET /delay/<ms>   answers 200 with a 20 kB body after <ms> milliseconds
  GET /slow-body/<ms>  answers at once and waits <ms> in the middle of the body
  GET /page         an HTML page that loads three of the above together (as in lab/h2_server.mjs)
  --drop-first N    ignore the first N datagrams of every new connection (the client's first
                    Initial and its retransmissions), as if they were lost: the client must
                    retransmit after each probe timeout, so the delay is inside the handshake
Session tickets are kept in memory, so a client can resume and send 0-RTT data.
"""
import argparse
import asyncio

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

BODY = b"x" * 20000
PAGE = (b'<!doctype html><title>lab</title><script>'
        b'Promise.all(["/delay/600?a","/slow-body/500?b","/delay/0?c"].map(u=>fetch(u).then(r=>r.text())))'
        b'.then(()=>{document.title="done"})</script>')


class H3Server(QuicConnectionProtocol):
    drop_first = 0

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = None
        self.dropped = 0

    def datagram_received(self, data, addr):
        if self.dropped < self.drop_first:
            self.dropped += 1
            return
        super().datagram_received(data, addr)

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.h3 = H3Connection(self._quic)
        if self.h3 is None:
            return
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived):
                path = dict(e.headers).get(b":path", b"/").decode()
                asyncio.ensure_future(self.respond(e.stream_id, path))

    async def respond(self, stream_id, path):
        path = path.split("?")[0]
        ms = int(path.rsplit("/", 1)[1]) if path.startswith(("/delay/", "/slow-body/")) else 0
        slow_body = path.startswith("/slow-body/")
        if not slow_body:
            await asyncio.sleep(ms / 1000)
        body, kind = (PAGE, b"text/html") if path == "/page" else (BODY, b"text/plain")
        self.h3.send_headers(stream_id, [(b":status", b"200"), (b"content-type", kind), (b"cache-control", b"no-store"),
                                         (b"content-length", str(len(body)).encode())])
        if slow_body:
            self.h3.send_data(stream_id, BODY[:10000], end_stream=False)
            self.transmit()
            await asyncio.sleep(ms / 1000)
            self.h3.send_data(stream_id, BODY[10000:], end_stream=True)
        else:
            self.h3.send_data(stream_id, body, end_stream=True)
        self.transmit()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port", type=int)
    ap.add_argument("cert")
    ap.add_argument("key")
    ap.add_argument("--drop-first", type=int, default=0)
    a = ap.parse_args()
    cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    cfg.load_cert_chain(a.cert, a.key)
    tickets = {}
    proto = type("H3", (H3Server,), {"drop_first": a.drop_first})
    await serve("127.0.0.1", a.port, configuration=cfg, create_protocol=proto,
                session_ticket_fetcher=tickets.pop,
                session_ticket_handler=lambda t: tickets.__setitem__(t.ticket, t))
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
