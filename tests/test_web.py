import json
import os
import tempfile
import threading
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

from helpers import ROOT
from nir import importer, store
from nir.web import make_handler

FIX = os.path.join(ROOT, "fixtures", "incident-2026-12-10")


class WebViewer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        db = os.path.join(cls.tmp.name, "w.db")
        conn = store.connect(db)
        for f in sorted(os.listdir(FIX)):
            importer.import_file(conn, os.path.join(FIX, f))
        conn.close()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(db))
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def get(self, path):
        with urllib.request.urlopen(self.base + path) as r:
            return r.status, r.read().decode()

    def test_simple_view_gives_one_plain_answer(self):
        code, body = self.get("/?branch=branch-north&service=payments-api")
        self.assertEqual(code, 200)
        self.assertIn("Most of the delay was application response to payments.branch-north.internal: 3,200 ms.", body)
        self.assertIn("Slowest connections", body)
        self.assertIn("Observed delay starts in DNS resolution: 2140 ms", body)
        self.assertIn("view=details", body)

    def test_details_view_explains_every_number(self):
        code, body = self.get("/?branch=branch-north&service=payments-api&view=details")
        self.assertEqual(code, 200)
        self.assertIn("Finding the server", body)
        self.assertIn("What the marks mean", body)
        self.assertIn("client_trace.jsonl:4", body)     # where the DNS number came from
        self.assertIn("never estimates", body)

    def test_index_shows_findings_and_unknown(self):
        code, body = self.get("/?branch=branch-north&service=payments-api&view=details")
        self.assertEqual(code, 200)
        self.assertIn("Observed delay starts in DNS resolution: 2140 ms", body)
        self.assertIn(">unknown<", body)
        self.assertIn("Not joined", body)
        self.assertEqual(body.count("<svg"), 3)

    def test_api_and_report(self):
        _, body = self.get("/api/timeline?branch=branch-north&service=payments-api")
        doc = json.loads(body)
        self.assertEqual(doc["requests"][0]["phases"]["dns"]["duration_ms"], 2140.0)
        _, md = self.get("/report.md?branch=branch-north&service=payments-api")
        self.assertIn("No root cause is established", md)

    def test_html_is_escaped(self):
        _, body = self.get("/?branch=%3Cscript%3E&service=x")
        self.assertNotIn("<script>", body.split("</style>")[1])

    def test_bad_time_is_400_not_crash(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/api/timeline?branch=a&service=b&since=yesterday")
        self.assertEqual(cm.exception.code, 400)
        cm.exception.close()
