#!/usr/bin/env python3
"""HTTP/3 client for the QUIC capture lab (aioquic; lab only). Prints one JSON object with the
client's own clock readings, an independent check on what nir reads from the capture:

  dns_start/dns_end        getaddrinfo() of the host (lab DNS server)
  connect_start            just before the first Initial is built
  handshake_done           aioquic reports HandshakeCompleted (client Finished sent)
  request_sent, first_byte, done   HTTP/3 request, first response HEADERS, end of stream

  --id ID             send X-Request-ID: ID (requests from --also get ID-2, ID-3, ...)
  --also PATH         send another request at the same time on the same connection (repeatable);
                      its own clock readings are listed under "also"
  --ticket-out FILE   save the session ticket the server sends
  --ticket-in FILE    resume with that ticket and send the request as 0-RTT data
"""
import argparse
import asyncio
import json
import pickle
import socket
import time

from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted


class H3Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.t = {}
        self.done = asyncio.get_running_loop().create_future()
        self.per = {}   # stream id -> its clock readings; the first request also writes self.t

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            self.t["handshake_done"] = time.time()
            self.t["early_data_accepted"] = event.early_data_accepted
            self.t["session_resumed"] = event.session_resumed
        for e in self.h3.handle_event(event):
            if not isinstance(e, (HeadersReceived, DataReceived)) or e.stream_id not in self.per:
                continue
            mine = self.per[e.stream_id]
            if isinstance(e, HeadersReceived):
                mine.setdefault("first_byte", time.time())
            if e.stream_ended:
                mine["done"] = time.time()
                if all("done" in p for p in self.per.values()) and not self.done.done():
                    self.done.set_result(True)

    def get(self, host, path, request_id=None):
        sid = self._quic.get_next_available_stream_id()
        mine = self.per[sid] = {"path": path, "stream": sid} if self.per else self.t
        self.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"),
                                   (b":authority", host.encode()), (b":path", path.encode())]
                             + ([(b"x-request-id", request_id.encode())] if request_id else []),
                             end_stream=True)
        mine["request_sent"] = time.time()
        self.transmit()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("path")
    ap.add_argument("--cafile", required=True)
    ap.add_argument("--keylog")
    ap.add_argument("--id")
    ap.add_argument("--also", action="append", default=[])
    ap.add_argument("--ticket-out")
    ap.add_argument("--ticket-in")
    a = ap.parse_args()
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=a.host)
    cfg.load_verify_locations(a.cafile)
    keylog = open(a.keylog, "a") if a.keylog else None
    cfg.secrets_log_file = keylog
    zero_rtt = False
    if a.ticket_in:
        with open(a.ticket_in, "rb") as fh:
            cfg.session_ticket = pickle.load(fh)
        zero_rtt = True
    tickets = []
    t = {"host": a.host, "path": a.path, "zero_rtt_attempted": zero_rtt}
    t["dns_start"] = time.time()
    addr = socket.getaddrinfo(a.host, a.port, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
    t["dns_end"] = time.time()
    t["connect_start"] = time.time()
    async with connect(addr, a.port, configuration=cfg, create_protocol=H3Client,
                       session_ticket_handler=tickets.append,
                       wait_connected=not zero_rtt) as client:
        client.get(a.host, a.path, a.id)
        for n, path in enumerate(a.also, start=2):
            client.get(a.host, path, f"{a.id}-{n}" if a.id else None)
        await asyncio.wait_for(client.done, 10)
        await asyncio.sleep(0.2)
        t.update(client.t)
        if a.also:
            t["also"] = [p for p in client.per.values() if p is not client.t]
    if a.ticket_out and tickets:
        with open(a.ticket_out, "wb") as fh:
            pickle.dump(tickets[-1], fh)
    if keylog:
        keylog.close()
    print(json.dumps(t))


if __name__ == "__main__":
    asyncio.run(main())
