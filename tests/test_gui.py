"""Phase 5: the plain-English answer of the simple view."""
import os
import tempfile
import unittest
from contextlib import closing

from nir import gui, importer, store
from nir.timeline import analyse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "fixtures", "incident-2026-12-10")


def _analysis(files, branch="branch-north", service="payments-api"):
    with tempfile.TemporaryDirectory() as tmp:
        with closing(store.connect(os.path.join(tmp, "g.db"))) as conn:
            for f in files:
                importer.import_file(conn, f)
            return analyse(conn, branch, service)


class SimpleAnswer(unittest.TestCase):
    def test_incident_fixture(self):
        a = _analysis([os.path.join(FIX, n) for n in ("client_trace.jsonl", "proxy.jsonl", "resolver.jsonl")])
        ans = gui.simple_answer(a)
        self.assertEqual(ans["headline"],
                         "Most of the delay was Application response to payments.branch-north.internal: 3,200 ms.")
        self.assertEqual((ans["phase"], ans["request"]), ("app", "req-002"))
        self.assertTrue(any("Other slow steps: DNS resolution." == l for l in ans["lines"]))
        rows = gui.slowest_connections(a)
        self.assertEqual([r["request"] for r in rows], ["req-002", "req-001", "req-003"])

    def test_nothing_imported(self):
        a = _analysis([])
        self.assertIn("No requests found", gui.simple_answer(a)["headline"])
        self.assertEqual(gui.slowest_connections(a), [])

    def test_every_phase_and_mark_has_plain_words(self):
        for p in ("dns", "tcp", "tls", "app", "transfer", "dns+tcp", "dns+wait"):
            self.assertTrue(gui.PLAIN[p][0] and gui.PLAIN[p][1])
        self.assertEqual({m for m, _ in gui.MARKS}, {"unknown", "ambiguous", "skipped", "-", "*", "~", "!", "FAIL"})


if __name__ == "__main__":
    unittest.main()
