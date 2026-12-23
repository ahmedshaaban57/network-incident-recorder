"""Is the internet itself weak? Drawn from captures with known delay and loss, and from made-up records.

evidence/lab-network was recorded by `lab/network_lab.py captures`: six outside servers behind a
relay that adds the delay or loss in the file's name.
"""
import json
import os
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

from helpers import HAVE_TSHARK, ROOT
from nir import importer, network, report, store
from nir.adapters import pcap
from nir.adapters.common import write_jsonl
from nir.schema import SchemaError, normalise_network
from nir.timeline import analyse

LAB = os.path.join(ROOT, "evidence", "lab-network")


def server(i, trip=20.0, typical=None, segments=200, resent=0, trips=5, local=False):
    return {"address": f"203.0.113.{i}" if not local else f"192.168.1.{i}", "local": local, "connections": trips,
            "segments": segments, "resent": resent, "received_bytes": 1000, "trips": trips,
            "trip_min_ms": trip, "trip_median_ms": trip if typical is None else typical}


def record(*servers, **kw):
    return dict({"kind": "network", "branch": "b", "service": "s", "event_id": "n1", "ts": "2026-12-22T10:00:00Z",
                 "seconds": 10, "peak_mbps": 5.0, "servers": list(servers)}, **kw)


def verdict(*servers, **kw):
    n = network.assess([("x:1", record(*servers, **kw))])
    return n.verdict, n.problems


@unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
class KnownNetworks(unittest.TestCase):
    WANT = {"healthy": ("fine", []), "slight-loss": ("fine", []), "slow-everywhere": ("weak", ["trips"]),
            "loss-everywhere": ("weak", ["loss"]), "one-slow-server": ("server", []), "one-lossy-server": ("server", [])}

    def test_every_lab_capture(self):
        def one(name):
            _, meta = pcap.convert(os.path.join(LAB, name + ".pcap"), "b", "s")
            return name, network.assess([(name, meta["network"])])
        with ThreadPoolExecutor(3) as pool:
            for name, net in pool.map(one, self.WANT):
                with self.subTest(name):
                    self.assertEqual((net.verdict, net.problems), self.WANT[name])
                    if net.verdict == "server":
                        self.assertEqual([s.address for s in net.odd_servers], ["203.0.113.3"])

    def test_loopback_capture_says_it_cannot_tell(self):
        _, meta = pcap.convert(os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap"), "b", "s")
        self.assertEqual(network.assess([("x", meta["network"])]).verdict, "local")


class Verdicts(unittest.TestCase):
    def test_no_capture_no_answer(self):
        self.assertIsNone(network.assess([]))

    def test_too_few_servers_never_blames_the_line(self):
        self.assertEqual(verdict(server(1, 400), server(2, 400))[0], "few")

    def test_one_quick_server_clears_the_line(self):
        self.assertEqual(verdict(server(1, 15), server(2, 300), server(3, 300), server(4, 300))[0], "server")

    def test_loss_at_one_server_is_not_the_line(self):
        self.assertEqual(verdict(server(1), server(2), server(3, resent=40))[0], "server")

    def test_little_traffic_is_said(self):
        self.assertEqual(verdict(*(server(i, segments=10) for i in range(1, 5)))[0], "trips-fine")

    def test_trips_that_keep_jumping(self):
        self.assertEqual(verdict(*(server(i, 20, 180) for i in range(1, 5))), ("weak", ["swing"]))

    def test_home_network_servers_do_not_count(self):
        self.assertEqual(verdict(server(1, 1, local=True), server(2, 1, local=True))[0], "local")


class Stored(unittest.TestCase):
    def test_import_twice_window_and_report(self):
        with tempfile.TemporaryDirectory() as tmp, closing(store.connect(os.path.join(tmp, "n.db"))) as conn:
            for name in ("a", "b"):   # the same capture converted twice under two names
                path = os.path.join(tmp, name + ".jsonl")
                with open(path, "w", encoding="utf-8") as fh:
                    write_jsonl([record(*(server(i, 250) for i in range(1, 5)))], fh, [name])
                self.assertEqual(importer.import_file(conn, path).rejects, 0)
            self.assertEqual(conn.execute("SELECT count(*) FROM networks").fetchone()[0], 1)
            a = analyse(conn, "b", "s")
            self.assertEqual(a.network.verdict, "weak")
            self.assertIn("The internet connection itself looks weak", report.render_text(a))
            self.assertEqual(json.loads(report.render_json(a))["network"]["verdict"], "weak")
            self.assertEqual(network.load(conn, "b", "s", lo=2 ** 60), [])

    def test_bad_record_is_refused(self):
        normalise_network(record(server(1)))
        for bad in (record(server(1), seconds="ten"), record({"address": "x"}), record(server(1), servers=None)):
            with self.assertRaises(SchemaError):
                normalise_network(bad)


if __name__ == "__main__":
    unittest.main()
