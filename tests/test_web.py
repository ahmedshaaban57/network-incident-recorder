import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from helpers import ROOT
from nir import brand, examples, importer, store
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
        self.assertEqual(body.count('class="waterfall"'), 3)

    def test_api_and_report(self):
        _, body = self.get("/api/timeline?branch=branch-north&service=payments-api")
        doc = json.loads(body)
        self.assertEqual(doc["requests"][0]["phases"]["dns"]["duration_ms"], 2140.0)
        _, md = self.get("/report.md?branch=branch-north&service=payments-api")
        self.assertIn("No root cause is established", md)

    def test_html_is_escaped(self):
        _, body = self.get("/?branch=%3Cscript%3E&service=x")
        self.assertNotIn("<script>", body)
        self.assertIn("&lt;script&gt;", body)

    def test_bad_time_is_400_not_crash(self):
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/api/timeline?branch=a&service=b&since=yesterday")
        self.assertEqual(cm.exception.code, 400)
        cm.exception.close()

    def test_assets_are_local_and_no_inline_script_is_allowed(self):
        with urllib.request.urlopen(self.base + "/learn") as r:
            page, csp = r.read().decode(), r.headers["Content-Security-Policy"]
        self.assertIn("script-src 'self'", csp)
        self.assertNotIn("//", " ".join(re.findall(r'(?:src|href)=["\']([^"\']*)', page)))
        for path in ("/static/app.css", "/static/app.js"):
            self.assertEqual(self.get(path)[0], 200)
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.get("/static/../web.py")
        self.assertEqual(cm.exception.code, 404)
        cm.exception.close()

    def test_chart_and_journey(self):
        _, body = self.get("/?branch=branch-north&service=payments-api")
        self.assertEqual(body.count("class='row"), 3)
        self.assertEqual(body.count("class='journey'"), 3)
        self.assertIn(brand.NAME, body)
        row = body.split("class='row on'")[1].split("</button>")[0]
        self.assertIn("req-002", row)                      # the request in the answer is the open one
        self.assertIn("data-tip='3,200 ms' data-tip2='Waiting for the server (slow)'", row)


class FirstVisit(unittest.TestCase):
    """An empty database shows the welcome page, and its example button works."""

    def test_welcome_then_example(self):
        with tempfile.TemporaryDirectory() as tmp:
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(os.path.join(tmp, "e.db"), "tok"))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            try:
                with urllib.request.urlopen(base + "/") as r:
                    self.assertIn("Try the example incident", r.read().decode())
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(base + "/example", b"token=wrong")
                self.assertEqual(cm.exception.code, 403)
                cm.exception.close()
                for _ in range(2):                         # a second press adds nothing twice
                    with urllib.request.urlopen(base + "/example", b"token=tok") as r:
                        body = r.read().decode()
                    self.assertIn("3,200 ms", body)
                    self.assertEqual(body.count("class='journey'"), 3)
                with urllib.request.urlopen(base + "/examples") as r:       # the page with one card per problem
                    body = r.read().decode()
                self.assertEqual(body.count("class='card "), len(examples.EXAMPLES))
                with urllib.request.urlopen(base + "/example", b"token=tok&name=slow-dns") as r:
                    self.assertIn("service=slow-dns", r.url)
                    self.assertIn("2,400 ms", r.read().decode())
                with self.assertRaises(urllib.error.HTTPError) as cm:
                    urllib.request.urlopen(base + "/example", b"token=tok&name=../../etc/passwd")
                self.assertGreaterEqual(cm.exception.code, 400)
                cm.exception.close()
            finally:
                srv.shutdown()
                srv.server_close()
