"""The "check my internet now" button: the decision, finding the router, and its page. The packets
themselves are tested in the lab (`sudo python3 lab/network_lab.py live`, 13 known networks)."""
import os
import socket
import struct
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from unittest import mock

from nir import i18n, livecheck, netui, web
from nir.arabic import ARABIC
from nir.livecheck import Check, Route, Target, decide, pick_route, windows_defaults


def target(ms=None, lost=0, spikes=0, router=False):
    """30 rounds: `lost` of them unanswered, `spikes` of them 400 ms slower. ms=None: never answered."""
    times = [None] * 30 if ms is None else [None] * lost + [ms + 400] * spikes + [ms] * (30 - lost - spikes)
    return Target("192.168.1.1" if router else "203.0.113.9", "x", router, times=times)


def said(router, *outside):
    r = target(*router, router=True) if router is not None else None
    return decide(Route("192.168.1.1", "wifi"), r, [target(*o) for o in outside])


class Decide(unittest.TestCase):
    def test_verdicts(self):
        ok, slow, dead = (25,), (180,), (None,)
        for name, want, router, outside in (
                ("healthy", "fine", (3,), (ok, ok, ok)),
                ("slow router", "router", (80,), ((105,), (105,), (105,))),
                ("lossy Wi-Fi", "router", (3, 8), ((25, 8), (25, 9), (25, 7))),
                ("Wi-Fi that hiccups", "router", (3, 0, 5), ((25, 0, 5),) * 3),
                ("slow provider", "beyond", (3,), (slow, slow, slow)),
                ("lossy provider", "beyond", (3,), ((25, 9), (25, 6), (25, 7))),
                ("both", "both", (80,), ((290,), (290,), (290,))),
                ("one far server", "fine", (3,), (ok, ok, (300,))),
                ("one lost ping", "fine", (3, 1), ((25, 2), ok, ok)),
                ("router ignores pings", "fine", dead, (ok, ok, ok)),
                ("silent router, slow line", "unclear", dead, (slow, slow, slow)),
                ("outside is dead", "no-internet", (3,), (dead, dead, dead)),
                ("everything is dead", "offline", dead, (dead, dead, dead)),
                ("no router found", "fine", None, (ok, ok, ok)),
                ("one outside answers and is fine", "fine", (3,), (dead, dead, ok))):
            with self.subTest(name):
                self.assertEqual(said(router, *outside), want)


class FindTheRouter(unittest.TestCase):
    WIFI, VPN = (35, "192.168.1.1", 12, "wifi"), (5, "10.8.0.1", 40, "vpn")

    def test_plain_and_two_adapters(self):
        self.assertEqual(pick_route([self.WIFI], 12), Route("192.168.1.1", "wifi", False))
        cable = (25, "192.168.0.1", 7, "cable")
        self.assertEqual(pick_route([self.WIFI, cable], 7).gateway, "192.168.0.1")

    def test_vpn_is_named_and_the_real_router_is_measured(self):
        self.assertEqual(pick_route([self.VPN, self.WIFI], 40), Route("192.168.1.1", "wifi", True))
        self.assertEqual(pick_route([self.VPN], 40), Route(None, "vpn", True))

    def test_no_route(self):
        self.assertEqual(pick_route([], None), Route(None, "other", False))

    def test_windows_table(self):
        """The bytes GetIpForwardTable fills in: a count, then rows of 14 DWORDs."""
        ip = lambda a: struct.unpack("=L", socket.inet_aton(a))[0]  # noqa: E731
        row = lambda dest, mask, hop, index, metric: struct.pack("=14L", ip(dest), ip(mask), 0, ip(hop), index, 4, 3, 0, 0,  # noqa: E731
                                                                 metric, 0, 0, 0, 0)
        table = struct.pack("=L", 2) + row("192.168.1.0", "255.255.255.0", "192.168.1.5", 12, 281) \
            + row("0.0.0.0", "0.0.0.0", "192.168.1.1", 12, 35) + b"\0" * 448
        self.assertEqual(windows_defaults(table, lambda i: "wifi"), [(35, "192.168.1.1", 12, "wifi")])


class Page(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(os.path.join(tmp.name, "c.db"), "tok"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.base = f"http://127.0.0.1:{srv.server_address[1]}"
        self.open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open

    def test_nothing_is_sent_before_the_button(self):
        with mock.patch.object(livecheck, "run") as run:
            with self.open(self.base + "/check") as r:
                page = r.read().decode()
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self.open(self.base + "/check", b"token=wrong")
            self.assertEqual(cm.exception.code, 403)
            cm.exception.close()
            run.assert_not_called()
        for address, _ in livecheck.OUTSIDE:     # who will be contacted is written there
            self.assertIn(address, page)

    def test_answer(self):
        result = Check("router", Route("192.168.1.1", "wifi"), target(80, router=True), [target(105)] * 3)
        with mock.patch.object(livecheck, "run", return_value=result):
            with self.open(self.base + "/check", b"token=tok") as r:
                self.assertIn("The problem is between this computer and the router.", r.read().decode())

    def test_second_check_at_the_same_time_is_refused(self):
        started, go = threading.Event(), threading.Event()

        def slow():
            started.set()
            go.wait(10)
            return Check("fine", Route(), None, [target(20)])
        with mock.patch.object(livecheck, "run", side_effect=slow):
            first = threading.Thread(target=lambda: self.open(self.base + "/check", b"token=tok").close())
            first.start()
            started.wait(10)
            try:
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    self.open(self.base + "/check", b"token=tok")
                self.assertEqual(cm.exception.code, 409)
                cm.exception.close()
            finally:
                go.set()
                first.join()

    def test_every_verdict_has_words_in_both_languages(self):
        for verdict, (_, _, *texts) in netui.VERDICTS.items():
            for text in texts:
                with self.subTest(verdict):
                    self.assertIn(text, ARABIC)
            for vpn in (False, True):
                for silent in (False, True):
                    c = Check(verdict, Route("192.168.1.1", "wifi", vpn), target(None if silent else 5, router=True), [target(20)] * 3)
                    self.assertIn("<b>", netui.check_result(c, "tok"))


if __name__ == "__main__":
    unittest.main()
