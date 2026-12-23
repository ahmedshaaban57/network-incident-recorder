"""Requests inside HTTP/2 and HTTP/3, read with a TLS key log, against delays the lab put in.

evidence/lab-h2-h3 was recorded by lab/run_h2_h3_capture.sh (curl over HTTP/2, aioquic over HTTP/3
with a 50 ms round trip added), evidence/lab-browser-h2-h3 by lab/browser_h2_h3.sh and
lab/network_lab.py firefox (real Firefox 162 and Chromium, key log and HAR of the same page load).
"""
import os
import unittest
from datetime import datetime
from functools import lru_cache

from helpers import HAVE_TSHARK, ROOT
from nir.adapters import har, pcap
from nir.adapters.pcap_streams import _Side, h2_exchanges

LAB = os.path.join(ROOT, "evidence", "lab-h2-h3")
WEB = os.path.join(ROOT, "evidence", "lab-browser-h2-h3")


def durations(events) -> dict:
    """{request_id: {phase: milliseconds, "skipped" or None}}"""
    at = lambda e: datetime.fromisoformat(e["ts"].replace("Z", "+00:00")).timestamp() * 1000  # noqa: E731
    out: dict = {}
    for e in events:
        p = out.setdefault(e.get("request_id"), {}).setdefault(e["phase"], {})
        p.setdefault(e["edge"], at(e))
    return {r: {k: "skipped" if "skipped" in v else v["end"] - v["start"] if len(v) == 2 else None
                for k, v in phases.items()} for r, phases in out.items()}


@lru_cache
def read(folder, name, keys=True):
    key = os.path.join(folder, name + "-keylog.txt") if keys else None
    return pcap.convert(os.path.join(folder, name + ".pcap"), "lab", "web", keylog=key)[0]


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class KnownDelays(unittest.TestCase):
    def near(self, got, want, slack=15):
        self.assertIsNotNone(got)
        self.assertGreaterEqual(got, want - 1)
        self.assertLess(got, want + slack)

    def test_http2(self):
        d = durations(read(LAB, "h2"))
        for rid, phase, ms in (("h2-002", "app", 800), ("h2-003", "transfer", 700), ("h2-004", "app", 600),
                               ("h2-005", "transfer", 400), ("h2-006", "app", 50), ("h2-007", "app", 200),
                               ("h2.pcap:tcp6#1", "app", 100)):
            with self.subTest(rid):
                self.near(d[rid][phase], ms)
        self.assertLess(d["h2-003"]["app"], 15)          # the slow body is not blamed on the server's answer
        self.assertEqual(d["h2-005"]["tcp"], "skipped")  # three requests shared one connection

    def test_http2_reset_has_no_end(self):
        self.assertIsNone(durations(read(LAB, "h2"))["h2-008"]["transfer"])
        self.assertTrue(any("reset by the server" in e["detail"] for e in read(LAB, "h2") if e.get("request_id") == "h2-008"))

    def test_http3(self):
        trip = 50
        d = durations(read(LAB, "h3"))
        for rid, phase, ms in (("h3-002", "app", 800 + trip), ("h3-003", "transfer", 700), ("h3-004", "app", 600 + trip),
                               ("h3-004-2", "transfer", 400), ("h3-004-3", "app", 50 + trip), ("h3.pcap:quic4#1", "app", 100 + trip)):
            with self.subTest(rid):
                self.near(d[rid][phase], ms)
        self.assertEqual(d["h3-002"]["tcp"], "skipped")

    def test_without_keys_nothing_is_guessed(self):
        for name, connections in (("h2", 7), ("h3", 5)):
            with self.subTest(name):
                events = read(LAB, name, keys=False)
                self.assertEqual({e.get("request_id") for e in events if e["phase"] in ("app", "transfer")}, set())
                self.assertEqual(len({e["conn_id"] for e in events if e.get("conn_id")}), connections)

    def test_browsers(self):
        """The page asks for a 600 ms answer, a body with a 500 ms pause and a fast one, all at once."""
        for name, trip in (("firefox-h2", 0), ("firefox-h3", 50), ("firefox-far", 60), ("chromium-h2", 0), ("chromium-h3", 50)):
            with self.subTest(name):
                d = [v for v in durations(read(WEB, name)).values() if isinstance(v.get("app"), float)]
                self.near(d[1]["app"], 600 + trip, 20)
                self.near(d[2]["transfer"], 498)     # part of the first half may wait for the line
                self.near(d[2]["app"], trip)

    def test_browser_har_agrees_with_the_packets(self):
        for name in ("firefox-h2", "firefox-h3", "firefox-far", "chromium-h2", "chromium-h3"):
            wire = [v for v in durations(read(WEB, name)).values() if isinstance(v.get("app"), float)]
            said = list(durations(har.convert(os.path.join(WEB, name + ".har"), "lab", "web")[0]).values())
            for i, (w, h) in enumerate(zip(wire, said)):
                for phase in ("dns", "tcp", "tls", "app", "transfer"):
                    if isinstance(w.get(phase), float) and isinstance(h.get(phase), float):
                        with self.subTest(name, request=i, phase=phase):
                            self.assertAlmostEqual(w[phase], h[phase], delta=7)


class FirefoxHar(unittest.TestCase):
    """Findings F1-F3 (docs/UPSTREAM_FINDINGS.md, nir/adapters/har.py)."""

    def first(self, name):
        return list(durations(har.convert(os.path.join(WEB, name + ".har"), "lab", "web")[0]).values())[0]

    def test_ssl_is_not_part_of_connect(self):
        d = self.first("firefox-far")
        self.assertEqual([round(d[p]) for p in ("dns", "tcp", "tls", "app")], [306, 61, 66, 65])

    def test_zero_is_unknown_not_instant(self):
        d = self.first("firefox-h3")      # its handshake took 66 ms on the wire; the HAR says 0
        self.assertEqual({p for p in ("dns", "tcp", "tls") if p in d}, set())

    def test_refused_connection_has_no_answer(self):
        self.assertEqual(set(self.first("firefox-refused")), {"dns"})


class StreamBytes(unittest.TestCase):
    """QUIC data can arrive in any order and more than once."""

    def side(self, *frames):
        s = _Side()
        for f in frames:
            s.add(*f)
        return s

    def test_complete_only_when_every_byte_is_there(self):
        self.assertEqual(self.side((1, 0, 10, False), (2, 10, 5, True)).complete(), (2, False))
        self.assertEqual(self.side((1, 10, 5, True), (2, 0, 10, False)).complete(), (2, False))   # FIN first
        self.assertEqual(self.side((1, 0, 10, False), (3, 20, 5, True)).complete(), (None, True))  # a hole
        self.assertEqual(self.side((1, 0, 10, False)).complete(), (None, False))                  # no FIN

    def test_resent_data_does_not_move_the_end(self):
        s = self.side((1, 0, 10, False), (2, 10, 5, True), (9, 10, 5, True))
        self.assertEqual(s.complete(), (2, False))
        self.assertEqual(s.resent, [9])

    def test_h2_informational_answer_is_not_the_response(self):
        def frame(port, kind, flags, **headers):
            return dict({"tcp.srcport": port, "http2.streamid": "1", "http2.type": kind, "http2.flags": flags},
                        **{"http2.headers." + k: v for k, v in headers.items()})
        x = h2_exchanges([(1, frame("5000", "1", "0x05", method="GET", path="/")),
                          (2, frame("443", "1", "0x04", status="103")),
                          (3, frame("443", "1", "0x04", status="200")),
                          (4, frame("443", "0", "0x01"))], "443")
        self.assertEqual([(e["start"], e["first"], e["end"], e["status"]) for e in x], [(1, 3, 4, "200")])


if __name__ == "__main__":
    unittest.main()
