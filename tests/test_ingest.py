"""`nir add` and the viewer's upload form: detect, convert and import evidence in one step (non-REA)."""
import io
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
import zipfile
from contextlib import closing, redirect_stdout
from http.server import ThreadingHTTPServer

from helpers import HAVE_TSHARK, ROOT
from nir import cli, importer, ingest, store
from nir.timeline import analyse
from nir.web import make_handler, read_multipart

EV = os.path.join(ROOT, "evidence")
FIX = os.path.join(ROOT, "fixtures", "incident-2026-12-10")


class Detect(unittest.TestCase):
    def test_kinds(self):
        cases = {
            os.path.join(EV, "lab-browser", "chrome.har"): "har",
            os.path.join(EV, "lab-har", "mitmproxy.har"): "har",
            os.path.join(EV, "compare", "k6-out.json"): "k6",
            os.path.join(EV, "compare", "curl-001.json"): "curl",
            os.path.join(EV, "compare", "curl-001.meta.json"): "sidecar",
            os.path.join(EV, "compare", "bbe-001.prom"): "blackbox",
            os.path.join(EV, "compare", "compare.pcap"): "pcap",
            os.path.join(EV, "zeek", "compare", "dns.log"): "zeek",
            os.path.join(EV, "zeek", "compare-rid-json", "http.log"): "zeek",
            os.path.join(EV, "lab-tls", "tls-keylog.txt"): "keylog",
            os.path.join(FIX, "claims.jsonl"): "nir",
            os.path.join(FIX, "proxy.jsonl"): "nir",
        }
        for path, kind in cases.items():
            if os.path.exists(path):
                self.assertEqual(ingest.detect(path), kind, path)

    def test_unknown_is_none(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "notes.txt")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("hello\n")
            self.assertIsNone(ingest.detect(p))

    def test_safe_name(self):
        self.assertEqual(ingest.safe_name("..\\..\\Windows\\evil.pcap"), "evil.pcap")
        self.assertEqual(ingest.safe_name("/etc/passwd"), "passwd")
        self.assertEqual(ingest.safe_name("a b?.har"), "a_b_.har")


class AddCommand(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "a.db")

    def run_cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["--db", self.db, *argv])
        return rc, buf.getvalue()

    def test_compressed_capture_is_recognised(self):
        import gzip
        def kind(name, data):
            path = os.path.join(self.tmp.name, name)
            with open(path, "wb") as fh:
                fh.write(data)
            return ingest.detect(path)
        with open(os.path.join(FIX, "..", "lab-capture", "capture.pcap"), "rb") as fh:
            raw = fh.read()
        self.assertEqual(kind("a.pcapng.gz", gzip.compress(raw)), "pcap")
        self.assertEqual(kind("b.pcap.zst", ingest.ZSTD_MAGIC + b"rest"), "pcap")
        self.assertIsNone(kind("notes.gz", gzip.compress(b"hello")))
        self.assertIsNone(kind("broken.pcap.gz", b"\x1f\x8b" + b"\xff" * 30))

    def test_fixture_folder_gives_same_finding_as_import(self):
        rc, out = self.run_cli("add", FIX, "--branch", "branch-north", "--service", "payments-api")
        self.assertEqual(rc, 0, out)
        self.assertIn("claims.jsonl: nir, 0 events, 2 claims", out)
        rc, out = self.run_cli("timeline", "--branch", "branch-north", "--service", "payments-api")
        self.assertIn("Observed delay starts in DNS resolution: 2140 ms", out)

    def test_files_are_kept_next_to_the_database(self):
        rc, out = self.run_cli("add", os.path.join(EV, "compare", "k6-out.json"), "--branch", "b", "--service", "s")
        self.assertEqual(rc, 0, out)
        root = self.db + ".evidence"
        batch, = os.listdir(root)
        self.assertEqual(sorted(os.listdir(os.path.join(root, batch))), ["k6-out.json", "k6-out.json.nir.jsonl"])

    def test_a_big_converted_file_is_kept_compressed(self):
        path = os.path.join(self.tmp.name, "x.nir.jsonl")
        line = json.dumps({"ts": "2026-01-01T00:00:00Z", "branch": "b", "service": "s", "phase": "dns", "edge": "start", "request_id": "%05d"})
        with open(path, "w") as fh:
            fh.write("".join(line % i + "\n" for i in range(12_000)))
        with closing(store.connect(":memory:")) as conn:
            plain = importer.import_file(conn, path)
        small = ingest._smaller(path)
        self.assertEqual((small, os.path.exists(path)), (path + ".gz", False))
        self.assertLess(os.path.getsize(small), 100_000)
        with closing(store.connect(":memory:")) as conn:
            self.assertEqual(importer.import_file(conn, small).events, plain.events)
            self.assertEqual(conn.execute("SELECT line_no FROM events WHERE request_id = '00041'").fetchone()[0], 42)

    def test_curl_with_sidecar_and_zeek_folder(self):
        rc, out = self.run_cli("add", os.path.join(EV, "compare", "curl-001.json"),
                               os.path.join(EV, "compare", "curl-001.meta.json"), "--branch", "lab", "--service", "c")
        self.assertEqual(rc, 0, out)
        rc, out = self.run_cli("add", os.path.join(EV, "zeek", "compare"), "--branch", "lab", "--service", "z")
        self.assertEqual(rc, 0, out)
        self.assertIn("zeek logs: zeek, 63 events", out)
        self.assertIn("zeek-run.json: not a recognised evidence format; skipped", out)

    def test_curl_without_start_time_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(EV, "compare", "curl-001.json")
            p = os.path.join(d, "lonely.json")
            with open(src, "rb") as a, open(p, "wb") as b:
                b.write(a.read())
            rc, out = self.run_cli("add", p, "--branch", "lab", "--service", "c")
            self.assertEqual(rc, 1)
            self.assertIn("lonely.json: ERROR", out)
            rc, out = self.run_cli("add", p, "--branch", "lab", "--service", "c2",
                                   "--started-at", "2026-12-12T01:56:00Z")
            self.assertEqual(rc, 0, out)

    def test_zip_with_unsafe_path_is_refused(self):
        z = os.path.join(self.tmp.name, "bad.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("../../escape.jsonl", "{}\n")
        rc, out = self.run_cli("add", z, "--branch", "b", "--service", "s")
        self.assertEqual(rc, 1)
        self.assertIn("unsafe path in zip", out)
        self.assertFalse(os.path.exists(os.path.join(self.tmp.name, "escape.jsonl")))

    def test_zip_of_zeek_logs(self):
        z = os.path.join(self.tmp.name, "zeek.zip")
        with zipfile.ZipFile(z, "w") as zf:
            for n in ("conn.log", "dns.log", "http.log"):
                zf.write(os.path.join(EV, "zeek", "compare", n), "logs/" + n)
        rc, out = self.run_cli("add", z, "--branch", "lab", "--service", "z")
        self.assertEqual(rc, 0, out)
        self.assertIn("zeek, 63 events", out)

    @unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
    def test_pcap_with_keylog_in_same_batch(self):
        rc, out = self.run_cli("add", os.path.join(EV, "lab-tls", "tls.pcap"),
                               os.path.join(EV, "lab-tls", "tls-keylog.txt"), "--branch", "lab", "--service", "tls")
        self.assertEqual(rc, 0, out)
        self.assertIn("decrypted with the TLS key log", out)
        with closing(store.connect(self.db)) as conn:
            ids = {t.request_id for t in analyse(conn, "lab", "tls").requests}
        self.assertIn("tls-002", ids)


def multipart(fields: dict, files: list) -> tuple[bytes, str]:
    b = "----nir" + uuid.uuid4().hex
    out = io.BytesIO()
    for k, v in fields.items():
        out.write(f"--{b}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
    for name, data in files:
        out.write(f"--{b}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{name}\"\r\n"
                  f"Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n")
    out.write(f"--{b}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={b}"


class Upload(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.tmp.name, "u.db")
        store.connect(cls.db).close()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(cls.db, "tok123", 5 << 20))
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def post(self, fields, files, headers=None):
        body, ctype = multipart(fields, files)
        req = urllib.request.Request(self.base + "/upload", data=body, method="POST",
                                     headers={"Content-Type": ctype, **(headers or {})})
        try:
            with self.opener.open(req) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()

    def fixture_files(self):
        out = []
        for n in sorted(os.listdir(FIX)):
            with open(os.path.join(FIX, n), "rb") as fh:
                out.append((n, fh.read()))
        return out

    def test_page_has_form_with_token(self):
        with self.opener.open(self.base + "/") as r:
            body = r.read().decode()
        self.assertIn('enctype="multipart/form-data"', body)
        self.assertEqual(re.search(r'name="token" value="([^"]+)"', body).group(1), "tok123")

    def test_upload_imports_and_links_to_timeline(self):
        code, body = self.post({"token": "tok123", "branch": "branch-north", "service": "payments-api"},
                               self.fixture_files())
        self.assertEqual(code, 200, body)
        self.assertIn("2 claims", body)
        self.assertIn("Most of the delay was", body)      # the answer comes straight after the upload
        self.assertIn("/?branch=branch-north&amp;service=payments-api", body)
        with self.opener.open(self.base + "/?branch=branch-north&service=payments-api") as r:
            page = r.read().decode()
        self.assertIn("Observed delay starts in DNS resolution: 2140 ms", page)

    def test_body_is_read_in_pieces(self):
        """Whatever the size of the pieces, a boundary cut in two is still found and the bytes are the same."""
        data = b"\r\n--almost\r\n" * 300 + bytes(range(256)) + b"\r\n-"
        body, ctype = multipart({"token": "t", "branch": "\u0641\u0631\u0639"}, [("a b.pcap", data), ("empty.har", b"")])

        class Drip(io.BytesIO):
            step = 1

            def read(self, n=-1):
                return super().read(min(n, self.step))
        for step in (1, 7, 64, 1 << 20):
            with self.subTest(step), tempfile.TemporaryDirectory() as tmp:
                stream = Drip(body)
                stream.step = step
                fields, files = read_multipart(ctype, stream, len(body), tmp)
                self.assertEqual(fields, {"token": "t", "branch": "\u0641\u0631\u0639"})
                self.assertEqual([n for n, _ in files], ["a b.pcap", "empty.har"])
                got = []
                for _, p in files:
                    with open(p, "rb") as fh:
                        got.append(fh.read())
                self.assertEqual(got, [data, b""])
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                read_multipart(ctype, io.BytesIO(body[:-40]), len(body), tmp)
            with self.assertRaises(ValueError):
                read_multipart("text/plain", io.BytesIO(b"x"), 1, tmp)

    def test_wrong_token_or_origin_is_refused(self):
        code, _ = self.post({"token": "nope", "branch": "b", "service": "s"}, [("a.jsonl", b"")])
        self.assertEqual(code, 403)
        code, _ = self.post({"token": "tok123", "branch": "b", "service": "s"}, [("a.jsonl", b"")],
                            {"Origin": "http://evil.example"})
        self.assertEqual(code, 403)

    def test_too_large_is_413(self):
        code, body = self.post({"token": "tok123", "branch": "b", "service": "s"}, [("big.bin", b"x" * (6 << 20))])
        self.assertEqual(code, 413, body)

    def test_unknown_file_is_reported_not_crashing(self):
        code, body = self.post({"token": "tok123", "branch": "b", "service": "s"}, [("notes.txt", b"hello\n")])
        self.assertEqual(code, 200)
        self.assertIn("not a recognised evidence format", body)


if __name__ == "__main__":
    unittest.main()
