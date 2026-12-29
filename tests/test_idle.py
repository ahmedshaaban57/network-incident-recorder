"""Connections on which no request was sent (hints.SPARE): when may they be the main answer?"""
import json
import os
import re
import struct
import tempfile
import unittest

from helpers import HAVE_TSHARK, ROOT, rewrite_pcap
from nir import gui, i18n, store, ui
from nir.adapters import pcap
from nir.hints import SPARE
from nir.importer import import_file
from nir.schema import format_us, parse_ts
from nir.timeline import analyse

T0 = parse_ts("2026-12-28T10:00:00Z")


def step(request, phase, start, end, host="site.test", correlation=None, **more):
    """A step from `start` to `end`, in milliseconds after T0."""
    out = []
    for edge, at in (("start", start), ("end", end)):
        if at is not None:
            out.append(dict({"ts": format_us(T0 + int(at * 1000)), "branch": "b", "service": "s", "phase": phase, "edge": edge,
                             "request_id": request, "conn_id": f"c-{request}", "host": host}, **more))
            if correlation:
                out[-1]["correlation"] = correlation
    return out


def spare(end, start=0, host="site.test", name="spare"):
    return step(name, "tls", start, end, host, f"HTTP/3 on QUIC connection 0 {SPARE}")


def page(sent=100, answered=150, host="site.test", name="page"):
    return step(name, "tls", 0, 80, host) + step(name, "app", sent, answered, host)


class Lines(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def analyse(self, events):
        lines = os.path.join(self.tmp, "e.jsonl")
        with open(lines, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(e) + "\n" for e in events)
        conn = store.connect(os.path.join(self.tmp, f"{len(os.listdir(self.tmp))}.db"))
        self.addCleanup(conn.close)
        self.assertEqual(import_file(conn, lines).rejects, 0)
        return analyse(conn, "b", "s")

    def answer(self, events):
        self.a = self.analyse(events)
        return gui.simple_answer(self.a)


class Answer(Lines):
    def test_the_page_did_not_wait_for_it(self):
        # The case seen on a Windows laptop: 584 ms on an unused connection, the page came over another one.
        ans = self.answer(spare(584) + page())
        self.assertEqual((ans["request"], ans["phase"], ans["slow"]), ("page", "tls", False))
        self.assertTrue(ans["headline"].startswith("No step was slower than its limit."))
        self.assertTrue(any("Not the cause" in x and "584 ms" in x for x in ans["lines"]))
        self.assertIn("No request was sent on this connection.", next(t for t in self.a.requests if t.idle).finding)
        html = ui.hero(self.a, ans) + ui.tiles(self.a) + ui.explorer(self.a, ans["request"])
        self.assertIn("class='hero ok", html)
        self.assertIn("spare", html)                               # still in the list, with its explanation
        self.assertIn("No request was sent on this connection", html)

    def test_a_slow_request_wins_over_a_slower_unused_connection(self):
        ans = self.answer(spare(5000) + page(answered=2100))
        self.assertEqual((ans["request"], ans["phase"]), ("page", "app"))
        ans = self.answer(spare(5000, host="other.test") + page(answered=2100))
        self.assertEqual((ans["request"], ans["phase"]), ("page", "app"))

    def assertMaybe(self, ans):
        self.assertEqual((ans["request"], ans["slow"]), ("spare", True))
        self.assertIn("on a connection that carried no request", ans["headline"])
        self.assertNotIn("Most of the delay", ans["headline"])
        self.assertTrue(any("If a page did not open, start here" in x for x in ans["lines"]))

    def test_it_stays_the_answer_when_somebody_may_have_waited(self):
        self.assertMaybe(self.answer(spare(4000)))                               # nothing else in the recording

    def test_another_server_proves_nothing(self):
        self.assertMaybe(self.answer(spare(4000, host="other.test") + page()))

    def test_a_request_sent_after_it_proves_nothing(self):
        self.assertMaybe(self.answer(spare(4000) + page(sent=4100, answered=4150)))

    def test_an_earlier_visit_proves_nothing(self):
        self.assertMaybe(self.answer(spare(64000, start=60000) + page()))
        # How far back one visit reaches: ten seconds, with the page's request sent at 100 ms.
        self.assertMaybe(self.answer(spare(14000, start=10200) + page()))
        self.assertEqual(self.answer(spare(14000, start=10000) + page())["request"], "page")

    def test_a_request_without_an_answer_proves_nothing(self):
        self.assertMaybe(self.answer(spare(4000) + page(answered=None)))

    def test_a_slow_lookup_before_the_request_is_not_set_aside(self):
        dns = step("spare", "dns", 0, 900, correlation=f"HTTP/3 on QUIC connection 0 {SPARE}")
        ans = self.answer(dns + spare(1500, start=900) + page(sent=1000, answered=1050))
        self.assertEqual((ans["request"], ans["phase"]), ("spare", "dns"))

    def test_encrypted_connections_without_keys_are_judged_as_before(self):
        note = "HTTPS on TCP stream 1 is not decrypted (no TLS key log)"
        ans = self.answer(step("hidden", "tls", 0, 584, correlation=note) + page())
        self.assertEqual(ans["request"], "hidden")
        self.assertIn("Most of the delay was TLS handshake", ans["headline"])

    def test_a_connection_that_never_opened_comes_first(self):
        refused = step("no", "tcp", 0, 1, "closed.test", failure="connection refused")
        ans = self.answer(refused + spare(4000))
        self.assertEqual(ans["headline"], "closed.test refused the connection.")
        self.assertTrue(any(x.startswith("Also slow:") for x in ans["lines"]))
        self.assertFalse(any("No other step was slow" in x for x in ans["lines"]))

    def test_steps_of_an_unused_connection_are_not_missing_numbers(self):
        ans = self.answer(spare(584) + page() + step("page", "dns", 0, 1) + step("page", "tcp", 1, 2)
                          + step("page", "transfer", 150, 151))
        self.assertFalse(any("could not be timed" in x for x in ans["lines"]))

    def test_arabic(self):
        self.addCleanup(i18n.use, i18n.current())
        i18n.use("ar")
        ans = self.answer(spare(584) + page())
        self.assertTrue(any("مش هو السبب" in x for x in ans["lines"]))


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class RealPackets(Lines):
    """Chromium lab recordings, cut before their first request so that the connection stays unused."""

    def cut(self, name, last, leave_out=(), late_ms=0, late_after=0):
        """The first `last` packets of a recording; those after packet `late_after` arrive `late_ms` later."""
        base = os.path.join(ROOT, "evidence", "lab-browser-h2-h3", name)
        path = os.path.join(self.tmp, "cut.pcap")
        rewrite_pcap(base + ".pcap", path, lambda count: [(p, p) for p in range(1, last + 1) if p not in leave_out])
        with open(path, "rb") as fh:
            data = bytearray(fh.read())
        self.assertEqual(data[:4], b"\xd4\xc3\xb2\xa1")            # little endian, microseconds
        at, number = 24, 1
        while at < len(data):
            sec, usec, size = struct.unpack_from("<III", data, at)
            if number > late_after:
                late = sec * 1_000_000 + usec + late_ms * 1000
                struct.pack_into("<II", data, at, late // 1_000_000, late % 1_000_000)
            at, number = at + 16 + size, number + 1
        with open(path, "wb") as fh:
            fh.write(data)
        return pcap.convert(path, "b", "s", keylog=base + "-keylog.txt")[0]

    def packets_of(self, name):
        """The whole recording as events, and the packets of its first ClientHello and first request."""
        base = os.path.join(ROOT, "evidence", "lab-browser-h2-h3", name)
        whole = pcap.convert(base + ".pcap", "b", "s", keylog=base + "-keylog.txt")[0]
        found = [next(e["detail"] for e in whole if (e["phase"], e["edge"]) == (p, "start")) for p in ("tls", "app")]
        return whole, *(int(re.search(r"frame (\d+)", d).group(1)) for d in found)

    def test_slow_unused_http3_connection_beside_a_page_over_http2(self):
        _, hello, first = self.packets_of("chromium-h3")
        unused = self.cut("chromium-h3", first - 1, late_ms=520, late_after=hello)
        alone = self.answer(unused)
        self.assertTrue(alone["slow"])
        self.assertIn("on a connection that carried no request", alone["headline"])
        loaded, *_ = self.packets_of("chromium-h2")
        shift = min(parse_ts(e["ts"]) for e in unused) - min(parse_ts(e["ts"]) for e in loaded)
        for e in loaded:   # the same visit to the same server
            e.update(ts=format_us(parse_ts(e["ts"]) + shift), host=unused[0]["host"])
        ans = self.answer(unused + loaded)
        self.assertFalse(ans["slow"])
        self.assertTrue(ans["request"].startswith("chromium-h2"))
        self.assertTrue(any(x.startswith("Not the cause") for x in ans["lines"]))

    def test_unused_http2_connection_needs_every_packet(self):
        _, _, first = self.packets_of("chromium-h2")
        self.assertEqual([t.idle for t in self.analyse(self.cut("chromium-h2", first - 1)).requests], [True])
        # without one of the browser's own packets, a request may have been in it
        a = self.analyse(self.cut("chromium-h2", first - 1, leave_out=(first - 3,)))
        self.assertEqual([t.idle for t in a.requests], [False])


if __name__ == "__main__":
    unittest.main()
