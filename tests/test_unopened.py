"""Connections that never opened: refused, or no reply at all (schema 1.6). Real TShark on built captures."""
import json
import os
import socket
import struct
import tempfile
import unittest

from helpers import HAVE_TSHARK
import pcapgen
from pcapgen import ACK, CLIENT, RESOLVER, SERVER, SYN
from nir import failures, gui, i18n, report, store, ui, web
from nir.adapters import pcap
from nir.importer import import_file
from nir.timeline import analyse

RST = 4


def syn(t, sport=40000, dport=80):
    return t, pcapgen.tcp(CLIENT, SERVER, sport, dport, 1000, 0, SYN)


def rst(t, sport=40000, dport=80):
    return t, pcapgen.tcp(SERVER, CLIENT, dport, sport, 0, 1001, RST | ACK)


def refused(t, sport, dport=80, after=0.001):
    return [syn(t, sport, dport), rst(t + after, sport, dport)]


def silent(t, sport, dport=80):
    return [syn(t, sport, dport), syn(t + 1, sport, dport), syn(t + 3, sport, dport)]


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

    def test_repeated_failures_share_one_line_and_keep_every_connection(self):
        frames = lookup(10.0)
        for i in range(5):
            frames += refused(11.0 + i, 41000 + i, after=0.002 if i == 3 else 0.001)
        frames += silent(20.0, 42000) + silent(30.0, 42001)                   # same server, another kind
        frames += refused(40.0, 43000, 81) + refused(41.0, 43001, 81)         # same server, another port
        frames += refused(50.0, 44000, 82)                                    # happened once: not a group
        a = self.analyse(frames)
        gs = failures.groups(a)
        self.assertEqual([(g.kind, g.host, g.server, g.count) for g in gs], [
            ("refused", "h.test", "10.0.0.2:80", 5), ("no reply", "h.test", "10.0.0.2:80", 2),
            ("refused", "h.test", "10.0.0.2:81", 2)])
        self.assertEqual(len(a.requests), 10)
        self.assertEqual(failures.sentence(gs[0]), "h.test, port 80: Refused 5 times, from 00:00:11 to 00:00:15 UTC.")
        page = web._simple_html(a, "")
        self.assertEqual(page.count("class='row"), 4)
        self.assertIn("&times;5<", page)
        doc = json.loads(report.render_json(a))
        self.assertEqual([len(g["request_ids"]) for g in doc["repeated_failures"]], [5, 2, 2])
        self.assertEqual(len(doc["requests"]), 10)
        for text in (page, web._explained_html(a), web._analysis_html(a, ""), report.render_text(a), report.render_markdown(a)):
            for t in a.requests:
                self.assertIn(t.request_id, text)
        self.assertEqual(report.render_markdown(a).count("Repeated failure"), 3)

    def test_the_answer_counts_only_the_same_failure(self):
        a = self.analyse(silent(10.0, 42000) + silent(20.0, 42001) + refused(30.0, 41000))
        ans = gui.simple_answer(a)
        self.assertEqual(ans["headline"], "10.0.0.2 never answered.")
        self.assertIn("It happened 2 times on port 80, from 00:00:10 to 00:00:20 UTC.", ans["lines"])
        self.assertTrue(any("in another way: 1." in line for line in ans["lines"]))

    def test_a_group_says_when_the_same_server_also_opened(self):
        flow, _, _ = pcapgen.http_flow(12.0, response=[(0.1, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")])
        frames = refused(11.0, 41000) + flow + refused(13.0, 41001)
        a = self.analyse(frames)
        self.assertEqual([g.opened for g in failures.groups(a)], [1])
        self.assertIn("did open in between: 1", web._simple_html(a, ""))

    def test_without_the_server_nothing_is_grouped(self):
        a = self.analyse(refused(11.0, 41000) + refused(12.0, 41001))
        self.assertEqual(len(failures.groups(a)), 1)
        for t in a.requests:
            t.phases["tcp"].start.server = None      # evidence imported before schema 1.7
        self.assertEqual(failures.groups(a), [])
        self.assertEqual(web._simple_html(a, "").count("class='row"), 2)

    def test_a_group_is_drawn_even_when_the_chart_is_full(self):
        frames = refused(10.0, 41000) + refused(10.5, 41001)
        for i in range(ui.MAX_CHART + 5):
            frames += pcapgen.http_flow(20.0 + i, sport=45000 + i, response=[
                (0.1, b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")])[0]
        a = self.analyse(frames)
        page = web._simple_html(a, "")
        self.assertEqual(page.count("class='row"), ui.MAX_CHART + 1)
        self.assertIn(f"Showing the {ui.MAX_CHART + 2} slowest of {ui.MAX_CHART + 7} requests", page)


if __name__ == "__main__":
    unittest.main()
