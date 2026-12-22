"""Comparing two days: medians, honest "cannot compare", and the page."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from http.server import ThreadingHTTPServer
from urllib.parse import urlencode

from nir import compare, importer, store, ui
from nir.web import make_handler


def _write(path, day, requests):
    """requests: list of {phase: ms}; one request a minute from 10:00, its phases one after another."""
    with open(path, "w", encoding="utf-8") as fh:
        for i, phases in enumerate(requests):
            ms = 0
            for phase, took in phases.items():
                for edge, at in (("start", ms), ("end", ms + took)):
                    fh.write(json.dumps({"ts": f"{day}T10:{i:02d}:{at // 1000:02d}.{at % 1000:03d}Z", "branch": "cairo",
                                         "service": "web", "phase": phase, "edge": edge,
                                         "request_id": f"{day}-r{i}"}) + "\n")
                ms += took


class CompareDays(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "c.db")

    def add(self, day, requests):
        path = os.path.join(self.tmp.name, day + ".jsonl")
        _write(path, day, requests)
        with closing(store.connect(self.db)) as conn:
            importer.import_file(conn, path)

    def run_compare(self, good="2026-12-01", slow="2026-12-02"):
        with closing(store.connect(self.db)) as conn:
            return compare.compare(conn, ("cairo", "web", good), ("cairo", "web", slow))

    def test_names_the_step_that_grew_most_by_median(self):
        self.add("2026-12-01", [{"dns": 10, "tcp": 30, "app": 100}] * 5)
        # one very slow DNS lookup must not beat a server that is slower every time
        self.add("2026-12-02", [{"dns": 5000, "tcp": 31, "app": 900}] + [{"dns": 11, "tcp": 31, "app": 900}] * 4)
        c = self.run_compare()
        self.assertEqual((c.grew.phase, c.grew.good_ms, c.grew.slow_ms), ("app", 100, 900))
        self.assertEqual({s.phase: s.change for s in c.steps}, {"dns": "same", "tcp": "same", "app": "slower"})
        self.assertEqual((c.good_requests, c.slow_requests), (5, 5))
        self.assertNotIn("only a few times", ui.comparison(c))

    def test_faster_same_and_small_samples(self):
        self.add("2026-12-01", [{"dns": 300, "app": 1000}])
        self.add("2026-12-02", [{"dns": 20, "app": 1100}])   # +100 ms is under 20 %
        c = self.run_compare()
        self.assertIsNone(c.grew)
        self.assertEqual({s.phase: s.change for s in c.steps}, {"dns": "faster", "app": "same"})
        page = ui.comparison(c)
        self.assertIn("No step was clearly slower", page)
        self.assertIn("only a few times", page)

    def test_a_step_measured_on_one_day_is_never_compared(self):
        self.add("2026-12-01", [{"dns": 10}])
        self.add("2026-12-02", [{"app": 4000}])
        c = self.run_compare()
        self.assertIsNone(c.grew)
        self.assertEqual({s.change for s in c.steps}, {"one side"})
        self.assertIn("cannot be compared", ui.comparison(c))
        self.assertIn("not measured", ui.comparison(c))

    def test_suggests_two_days_of_the_same_place(self):
        days = [("b", "s", "2026-12-10", 3), ("a", "s", "2026-12-09", 3), ("a", "s", "2026-12-08", 3)]
        self.assertEqual(compare.suggest(days), (("a", "s", "2026-12-08"), ("a", "s", "2026-12-09")))
        self.assertEqual(compare.suggest(days, ("b", "s", "2026-12-10")), (("a", "s", "2026-12-09"), ("b", "s", "2026-12-10")))

    def test_page(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.db, "tok"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        def get(path):
            with urllib.request.urlopen(f"http://127.0.0.1:{srv.server_address[1]}{path}") as r:
                return r.read().decode()
        self.add("2026-12-01", [{"dns": 10, "app": 100}])
        self.assertIn("two different days", get("/compare"))
        self.add("2026-12-02", [{"dns": 10, "app": 2100}])
        body = get("/compare")                    # the newest day is the slow one unless the reader says otherwise
        self.assertIn("Waiting for the server&quot;: from 100 ms to 2,100 ms.", body)
        side = {k: json.dumps(["cairo", "web", d]) for k, d in (("good", "2026-12-02"), ("slow", "2026-12-01"))}
        self.assertIn("No step was clearly slower", get("/compare?" + urlencode(side)))
        for bad in ("nonsense", '["x","y","2026-12-01"]', "[[1],2]", "{}", "3"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                get("/compare?" + urlencode({"good": bad}))
            self.assertEqual(cm.exception.code, 400, bad)
            cm.exception.close()


if __name__ == "__main__":
    unittest.main()
