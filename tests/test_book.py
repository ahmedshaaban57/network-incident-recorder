"""The small program that how-we-make/12 teaches is built from that page and run, so the page cannot go wrong."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.request

from helpers import HAVE_TSHARK, ROOT

PAGE = os.path.join(ROOT, "how-we-make", "12-build-from-zero.ar.md")


class BuildFromZero(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        with open(PAGE, encoding="utf-8") as fh:
            self.page = fh.read()
        for name, code in re.findall(r"```python\n# file: (\S+)\n(.*?)```", self.page, re.S):
            self.write(name, code)
        self.write("first.jsonl", re.search(r"```json\n(.*?)```", self.page, re.S)[1])

    def write(self, name, text):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as fh:
            fh.write(text)

    def run_py(self, *args):
        p = subprocess.run([sys.executable, "-B", *args], cwd=self.dir, capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return p.stdout

    def test_first_run_prints_what_the_page_says(self):
        out = self.run_py("mini.py", "add", "first.jsonl") + self.run_py("mini.py", "show")
        self.assertIn(f"```text\n{out}```", self.page)

    def test_its_tests_pass_and_notice_the_change_the_page_suggests(self):
        self.run_py("-m", "unittest", "test_mini.py")
        with open(os.path.join(self.dir, "timeline.py"), encoding="utf-8") as fh:
            code = fh.read()
        self.assertIn("end[0] - start[0]", code)
        self.write("timeline.py", code.replace("end[0] - start[0]", "end[0] + start[0]"))
        p = subprocess.run([sys.executable, "-B", "-m", "unittest", "test_mini.py"], cwd=self.dir, capture_output=True, text=True)
        self.assertIn("FAILED", p.stderr)

    @unittest.skipUnless(shutil.which("curl"), "curl not installed")
    def test_curl_finds_the_delay_of_the_slow_server(self):
        code = ("import http.server, slow_server; s = http.server.HTTPServer(('127.0.0.1', 0), slow_server.Slow); "
                "print(s.server_port, flush=True); s.serve_forever()")
        with subprocess.Popen([sys.executable, "-c", code], cwd=self.dir, stdout=subprocess.PIPE, text=True) as server:
            try:
                port = server.stdout.readline().strip()
                self.run_py("from_curl.py", f"http://127.0.0.1:{port}/", "real.jsonl")
            finally:
                server.kill()
        self.run_py("mini.py", "add", "real.jsonl")
        ms = int(re.search(r"starts in app: (\d+) ms\. Not recorded before it: tls\.", self.run_py("mini.py", "show"))[1])
        self.assertTrue(1500 <= ms < 1900, ms)

    @unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
    def test_the_lab_capture_gives_the_numbers_of_the_real_program(self):
        from nir.adapters import pcap
        from nir.schema import parse_ts
        shutil.copy(os.path.join(ROOT, "fixtures", "lab-capture", "capture.pcap"), self.dir)
        self.run_py("from_pcap.py", "capture.pcap", "lab.jsonl")
        self.run_py("mini.py", "add", "lab.jsonl")
        shown = re.findall(r"(dns|tcp|app|transfer) +(\d+\.\d) ms", self.run_py("mini.py", "show"))
        edges = {}
        for e in pcap.convert(os.path.join(self.dir, "capture.pcap"), "b", "s")[0]:
            if e.get("request_id") and e["edge"] != "skipped":
                edges.setdefault((e["request_id"], e["phase"]), {}).setdefault(e["edge"], parse_ts(e["ts"]))
        real = sorted(f"{phase} {(x['end'] - x['start']) / 1000:.1f}" for (_, phase), x in edges.items() if len(x) == 2)
        self.assertEqual(sorted(f"{phase} {ms}" for phase, ms in shown), real)

    def test_the_page_opens_and_shows_text_as_text(self):
        code = ("import store, page, http.server; db = store.connect(':memory:'); "
                "db.execute(\"INSERT INTO events (request_id, phase, edge, us) VALUES ('<b>x', 'dns', 'start', 1)\"); "
                "s = http.server.HTTPServer(('127.0.0.1', 0), page.handler(db)); print(s.server_port, flush=True); s.serve_forever()")
        with subprocess.Popen([sys.executable, "-c", code], cwd=self.dir, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True) as server:
            try:
                port = server.stdout.readline().strip()
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                with opener.open(f"http://127.0.0.1:{port}/", timeout=10) as r:
                    body = r.read().decode()
            finally:
                server.kill()
        self.assertIn("&lt;b&gt;x", body)
        self.assertNotIn("<b>x", body)


if __name__ == "__main__":
    unittest.main()
