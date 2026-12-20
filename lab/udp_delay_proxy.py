#!/usr/bin/env python3
"""UDP relay that adds a fixed delay in each direction (the lab kernel has no netem).

  udp_delay_proxy.py LISTEN_PORT TARGET_PORT --delay-ms 25

Each client address gets its own upstream socket, so the target sees one peer per client.
Datagrams keep their order. The lab captures only the client <-> proxy leg.
"""
import argparse
import asyncio


class Upstream(asyncio.DatagramProtocol):
    def __init__(self, front, client, delay):
        self.front, self.client, self.delay = front, client, delay

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        asyncio.get_running_loop().call_later(self.delay, self.front.transport.sendto, data, self.client)


class Front(asyncio.DatagramProtocol):
    def __init__(self, target, delay):
        self.target, self.delay, self.up = target, delay, {}

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        loop = asyncio.get_running_loop()
        if addr not in self.up:
            self.up[addr] = loop.create_task(loop.create_datagram_endpoint(
                lambda: Upstream(self, addr, self.delay), remote_addr=("127.0.0.1", self.target)))
        task = self.up[addr]

        async def send():
            await asyncio.sleep(self.delay)
            transport, _ = await task
            transport.sendto(data)
        loop.create_task(send())


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("listen", type=int)
    ap.add_argument("target", type=int)
    ap.add_argument("--delay-ms", type=float, default=25)
    a = ap.parse_args()
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: Front(a.target, a.delay_ms / 1000),
                                        local_addr=("127.0.0.1", a.listen))
    await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
