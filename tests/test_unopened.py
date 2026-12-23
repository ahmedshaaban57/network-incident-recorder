"""Connections that never opened: refused, or no reply at all (schema 1.6). Real TShark on built captures."""
import os
import socket
import struct
import tempfile
import unittest

from helpers import HAVE_TSHARK
import pcapgen
from pcapgen import ACK, CLIENT, RESOLVER, SERVER, SYN
from nir import gui, i18n, report, store, ui, web
from nir.adapters import pcap
from nir.importer import import_file
from nir.timeline import analyse

RST = 4


def syn(t, sport=40000):
    return t, pcapgen.tcp(CLIENT, SERVER, sport, 80, 1000, 0, SYN)


def rst(t, sport=40000):
    return t, pcapgen.tcp(SERVER, CLIENT, 80, sport, 0, 1001, RST | ACK)


def lookup(t):
    """h.test is SERVER, answered after 20 ms."""
    q = pcapgen.dns_message(7, False, 0)
    a = struct.pack("!HHHHHH", 7, 0x8180, 1, 1, 0, 0) + q[12:] + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(SERVER)
    return [(t, pcapgen.udp(CLIENT, RESOLVER, 5000, 53, q)), (t + 0.02, pcapgen.udp(RESOLVER, CLIENT, 53, 5000, a))]


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class NeverOpened(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def analyse(self, frames):
        import json
        path = os.path.join(self.tmp, "c.pcap")
        pcapgen.write_pcap(path, frames)
        events, _ = pcap.convert(path, "b", "s")
        lines = os.path.join(self.tmp, "c.jsonl")
        with open(lines, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(e) + "\n" for e in events)
        conn = store.connect(os.path.join(self.tmp, "c.db"))
        self.addCleanup(conn.close)
        self.assertEqual(import_file(conn, lines).rejects, 0)
        return analyse(conn, "b", "s")

    def test_refused(self):
        a = self.analyse(lookup(10.0) + [syn(10.1), rst(10.13)])
        self.assertEqual(len(a.requests), 1)
        t = a.requests[0]
        self.assertAlmostEqual(t.phases["dns"].duration_ms, 20, delta=0.1)
        self.assertAlmostEqual(t.phases["tcp"].duration_ms, 30, delta=0.1)
        self.assertEqual(t.phases["tcp"].failure, "the server refused the connection after 30 ms")
        self.assertEqual({t.phases[p].status for p in ("tls", "app", "transfer")}, {"not performed"})
        ans = gui.simple_answer(a)
        self.assertEqual(ans["headline"], "h.test refused the connection.")
        self.assertIsNone(ans["ms"])
        self.assertIn("hero failed", ui.hero(a, ans))
        self.assertIn("refused the connection after 30 ms", report.render_markdown(a))

    def test_windows_asks_three_times(self):
        a = self.analyse([syn(10.0), rst(10.001), syn(10.5), rst(10.501), syn(11.0), rst(11.001)])
        self.assertEqual(sum(1 for t in a.requests if t.phases["tcp"].failure), len(a.requests))
        self.assertIn("10.0.0.2 refused", gui.simple_answer(a)["headline"])

    def test_no_reply(self):
        a = self.analyse(lookup(10.0) + [syn(10.1), syn(11.1), syn(13.1)])
        ph = a.requests[0].phases["tcp"]
        self.assertEqual((ph.status, ph.duration_ms, ph.display()), ("unknown", None, "FAIL"))
        self.assertIn("tried 3 times over 3,000 ms", ph.failure)
        self.assertEqual(ph.hint, "")
        ans = gui.simple_answer(a)
        self.assertEqual(ans["headline"], "h.test never answered.")
        for html in (web._simple_html(a, ""), web._explained_html(a), web._analysis_html(a, "")):
            self.assertIn("tried 3 times", html)
        self.assertIn("tried 3 times", report.render_text(a))
        self.assertNotIn("the time is a real measurement", report.render_markdown(a))
        self.addCleanup(i18n.use, "en")
        i18n.use("ar")
        self.assertIn("ماردش خالص", gui.simple_answer(a)["headline"])

    def test_one_silent_syn_proves_nothing(self):
        self.assertEqual(self.analyse([syn(10.0)]).requests, [])

    def test_lost_syn_that_opened_later_is_not_a_failure(self):
        flow, _, _ = pcapgen.http_flow(10.0, syn_twice=True, response=[(0.1, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")])
        a = self.analyse(flow)
        self.assertEqual([t.phases["tcp"].failure for t in a.requests], [""])

    def test_a_slow_step_stays_the_answer_and_keeps_its_lookup(self):
        """A dead connection to the same name must not take the lookup from the one that worked."""
        flow, _, _ = pcapgen.http_flow(10.2, response=[(2.0, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")])
        a = self.analyse(lookup(10.0) + [syn(10.1, 41000), rst(10.101, 41000)] + flow)
        good = next(t for t in a.requests if not t.phases["tcp"].failure)
        self.assertAlmostEqual(good.phases["dns"].duration_ms, 20, delta=0.1)
        ans = gui.simple_answer(a)
        self.assertEqual(ans["phase"], "app")
        self.assertTrue(any("never opened: 1" in line for line in ans["lines"]))


if __name__ == "__main__":
    unittest.main()
