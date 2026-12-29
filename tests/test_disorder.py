"""Packets of one connection captured in the wrong order (seen on Wi-Fi), and why a request on an
encrypted connection could not be read. The captures are lab ones with packets swapped or removed."""
import json
import os
import shutil
import tempfile
import unittest
from contextlib import closing

from helpers import HAVE_TSHARK, ROOT, rewrite_pcap, swapped, without
from nir import hints, importer, store, timeline
from nir.adapters import pcap

TLS = os.path.join(ROOT, "evidence", "lab-tls", "tls.pcap")
TLS_KEYS = os.path.join(ROOT, "evidence", "lab-tls", "tls-keylog.txt")
H2 = os.path.join(ROOT, "evidence", "lab-browser-h2-h3", "chromium-h2.pcap")
H2_KEYS = os.path.join(ROOT, "evidence", "lab-browser-h2-h3", "chromium-h2-keylog.txt")
QUIC = os.path.join(ROOT, "evidence", "lab-quic", "quic.pcap")
PLAIN = os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap")


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class Disorder(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def durations(self, path, keylog=None):
        """(request, phase) -> milliseconds, or the status when there is no number."""
        events, _ = pcap.convert(path, "b", "s", keylog=keylog)
        got = {}
        for e in events:
            got.setdefault((e.get("request_id"), e["phase"]), {})[e["edge"]] = e
        out = {}
        for key, edges in got.items():
            if {"start", "end"} <= set(edges):
                out[key] = ("ambiguous" if any(e.get("gap") for e in edges.values()) else
                            (timeline.parse_ts(edges["end"]["ts"]) - timeline.parse_ts(edges["start"]["ts"])) / 1000)
        return out

    def altered(self, source, order):
        path = os.path.join(self.tmp, os.path.basename(source))
        rewrite_pcap(source, path, order)
        return path

    def assertSameTimes(self, source, order, keylog=None, within=2.0):
        want = self.durations(source, keylog)
        got = self.durations(self.altered(source, order), keylog)
        self.assertEqual(set(got), set(want))
        for key, ms in want.items():
            self.assertNotEqual(got[key], "ambiguous", key)
            self.assertAlmostEqual(got[key], ms, delta=within, msg=str(key))

    def test_request_captured_before_the_client_finished(self):
        # Frames 10 (client Finished) and 11 (the request): the case found on a Windows laptop.
        self.assertSameTimes(TLS, swapped((10, 11), (50, 52), (72, 73)), TLS_KEYS)

    def test_http2_requests_in_the_wrong_order(self):
        self.assertSameTimes(H2, swapped((14, 15), (18, 20)), H2_KEYS)

    def test_no_false_zero_when_the_client_hello_comes_last(self):
        # Frames 10 (ClientHello) and 14 (client Finished): everything is readable only at frame 14.
        got = self.durations(self.altered(H2, swapped((10, 14))), H2_KEYS)
        self.assertNotIn(0.0, [ms for (_, phase), ms in got.items() if phase == "tls"])

    def test_a_missing_packet_does_not_hide_what_follows(self):
        # Frame 49 is the first of two requests on one connection. Waiting for it would hide the second.
        got = self.durations(self.altered(PLAIN, without(49)))
        self.assertAlmostEqual(got["lab-005", "app"], self.durations(PLAIN)["lab-005", "app"], delta=0.1)

    def test_a_tshark_without_the_setting_still_reads_the_capture(self):
        real, asked = pcap._run_to_file, []

        def old_tshark(cmd, out):
            if "tcp.reassemble_out_of_order:TRUE" in cmd:
                asked.append(cmd)
                return 1, "tshark: unknown preference"
            return real(cmd, out)
        pcap._run_to_file = old_tshark
        self.addCleanup(setattr, pcap, "_run_to_file", real)
        self.assertTrue(self.durations(self.altered(TLS, swapped((10, 11))), TLS_KEYS))
        self.assertTrue(asked)

    def test_an_orderly_capture_is_read_once(self):
        real, runs = pcap._run_to_file, []
        pcap._run_to_file = lambda cmd, out: runs.append(1) or real(cmd, out)
        self.addCleanup(setattr, pcap, "_run_to_file", real)
        pcap.convert(PLAIN, "b", "s")
        self.assertEqual(len(runs), 1)

    def first_request(self, name):
        """Capture, key log, and the frame in which the browser sends its first HTTP/3 request."""
        path = os.path.join(ROOT, "evidence", "lab-browser-h2-h3", name)
        rows = pcap._read_rows(path + ".pcap", shutil.which("tshark"), path + "-keylog.txt", [], ({}, {}))
        first = next(int(r["frame.number"]) for r in rows if any(s[0] == 0 for s in r.get("nir.quic.streams") or ()))
        return path + ".pcap", path + "-keylog.txt", first

    def test_a_spare_http3_connection_is_named_as_one(self):
        for name in ("chromium-h3", "firefox-h3"):
            with self.subTest(name):
                source, keys, first = self.first_request(name)
                spare = self.altered(source, lambda count, first=first: [(p, p) for p in range(1, first)])
                self.assertEqual(self.hints(spare, keys), {hints._SPARE})
                self.assertEqual(self.hints(spare, None), {hints._QUIC})
                # The request itself is missing but later packets are there: not a spare connection.
                self.assertNotIn(hints._SPARE, self.hints(self.altered(source, without(first)), keys))

    def test_spare_needs_every_client_packet(self):
        def packet(numbers, forms):
            return {"quic.header_form": forms, "quic.packet_number": numbers}
        chromium = [packet(["1"], ["1"]), packet(["2", "3"], ["1", "0"]), packet(["4"], ["0"])]
        firefox = [packet(["5"], ["1"]), packet(["1", "0"], ["1", "0"]), packet(["1"], ["0"])]
        self.assertTrue(pcap._quic_spare(chromium, []))
        self.assertTrue(pcap._quic_spare(firefox, []))
        self.assertFalse(pcap._quic_spare(chromium, ["a request"]))
        self.assertFalse(pcap._quic_spare(chromium[:1], []))                             # only the handshake
        self.assertFalse(pcap._quic_spare(chromium + [packet(["6"], ["0"])], []))        # 5 is missing
        self.assertFalse(pcap._quic_spare([chromium[0], chromium[2]], []))               # 3 is missing
        self.assertFalse(pcap._quic_spare(chromium + [packet([], ["0"])], []))           # not decrypted

    def hints(self, path, keylog):
        db = os.path.join(self.tmp, "h.db")
        if os.path.exists(db):
            os.unlink(db)
        events, _ = pcap.convert(path, "b", "s", keylog=keylog)
        jsonl = os.path.join(self.tmp, "h.jsonl")
        with open(jsonl, "w", encoding="utf-8") as fh:
            fh.writelines(json.dumps(e) + "\n" for e in events)
        with closing(store.connect(db)) as conn:   # closed here: Windows cannot delete an open file
            importer.import_file(conn, jsonl)
            a = timeline.analyse(conn, "b", "s")
        return {t.phases["app"].hint for t in a.requests if t.phases["app"].status == "unknown"}

    def write_keys(self, change):
        path = os.path.join(self.tmp, "keys.txt")
        with open(TLS_KEYS, encoding="utf-8") as src, open(path, "w", encoding="utf-8") as dst:
            for line in src:
                label, random, secret = line.split()
                dst.write(" ".join(change(label, random, secret)) + "\n")
        return path

    def test_the_reason_matches_the_key_file(self):
        self.assertEqual(self.hints(TLS, None), {hints._HTTPS})
        other = self.write_keys(lambda label, random, secret: (label, random[::-1], secret))
        self.assertEqual(self.hints(TLS, other), {hints._ELSEWHERE})
        broken = self.write_keys(lambda label, random, secret: (label, random, secret[::-1]))
        self.assertEqual(self.hints(TLS, broken), {hints._UNREAD})
        self.assertEqual(self.hints(QUIC, None), {hints._QUIC})
        self.assertEqual(self.hints(QUIC, TLS_KEYS), {hints._ELSEWHERE})


if __name__ == "__main__":
    unittest.main()
