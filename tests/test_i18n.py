"""The Arabic interface: nothing is left untranslated, and the switch is safe."""
import ast
import glob
import os
import re
import string
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from helpers import ROOT
from nir import examples, brand, gui, hints, i18n, importer, netui, programs, store, timeline, trouble, ui, waiting, web
from nir.arabic import ARABIC

FIX = os.path.join(ROOT, "fixtures", "incident-2026-12-10")


def _literals() -> set:
    """Every constant passed to tr() or web._head() in the package."""
    out = set()
    for path in glob.glob(os.path.join(ROOT, "nir", "*.py")):
        with open(path, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") in ("tr", "_head"):
                out |= {a.value for a in n.args if isinstance(a, ast.Constant)}
                # tr("one" if x else "two") and tr({...}[key]): every sentence inside counts too
                out |= {c.value for a in n.args for c in ast.walk(a) if isinstance(c, ast.Constant)
                        and isinstance(c.value, str) and " " in c.value}
    return out


def _tables() -> set:
    """Texts that reach tr() through a variable."""
    out = {brand.TAGLINE, web.UPLOAD_KINDS, hints._HTTPS, hints._QUIC, hints._ELSEWHERE, hints._UNREAD, hints._SPARE, hints._OTHER, hints._UNUSED,
           *trouble.NO_REPLY.values(), *(x for e in examples.EXAMPLES.values() for x in e[1:]), *trouble.NO_WAY.values(), *hints.REASONS.values(),
           *timeline.PHASE_LABEL.values(), *(w for _, w in ui.STATE.values())}
    for h in hints.HINTS.values():
        out |= set(h.values()) if isinstance(h, dict) else {h}
    for name, meaning in gui.PLAIN.values():
        out |= {name, meaning}
    out |= set(waiting.PARTS.values()) | {t for pair in waiting.REASONS.values() for t in pair}
    out |= set(gui.WHO.values()) | {t for v in netui.VERDICTS.values() for t in v[2:]}
    out |= {t for pair in programs.REASONS.values() for t in pair}
    out |= {text for _, text in gui.MARKS} | {t for row in web.RECORD for t in row}
    return out


def _fields(text: str) -> set:
    return set() if "%{json}" in text else {f for _, f, _, _ in string.Formatter().parse(text) if f}


class Catalogue(unittest.TestCase):
    def test_every_text_has_an_arabic_translation(self):
        self.assertEqual(sorted((_literals() | _tables()) - set(ARABIC)), [])

    def test_translations_keep_values_and_tags(self):
        for en, ar in ARABIC.items():
            with self.subTest(en):
                self.assertEqual(_fields(en), _fields(ar))
                self.assertEqual(re.findall(r"<[^>]+>", en), re.findall(r"<[^>]+>", ar))
                self.assertNotRegex(ar, "\u2014|\u2192")

    def test_no_key_is_written_twice(self):
        with open(os.path.join(ROOT, "nir", "arabic.py"), encoding="utf-8") as fh:
            table = next(n for n in ast.walk(ast.parse(fh.read())) if isinstance(n, ast.Dict))
        keys = [k.value for k in table.keys]
        self.assertEqual(len(keys), len(set(keys)))

    def test_choice(self):
        self.assertEqual(i18n.choose(None, None), "en")
        self.assertEqual(i18n.choose(None, "ar-EG,ar;q=0.9,en;q=0.8"), "ar")
        self.assertEqual(i18n.choose("nir_lang=en", "ar"), "en")
        self.assertEqual(i18n.choose("other=1; nir_lang=ar", "en"), "ar")
        self.assertEqual(i18n.choose("nir_lang=xx", "en"), "en")


class ArabicPages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        db = os.path.join(cls.tmp.name, "w.db")
        conn = store.connect(db)
        for f in sorted(os.listdir(FIX)):
            importer.import_file(conn, os.path.join(FIX, f))
        conn.close()
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.make_handler(db, "tok"))
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def get(self, path, cookie="nir_lang=ar"):
        req = urllib.request.Request(self.base + path, headers={"Cookie": cookie} if cookie else {})
        with urllib.request.urlopen(req) as r:
            return r.read().decode()

    def test_pages_are_arabic_and_right_to_left(self):
        scope = "/?branch=branch-north&service=payments-api"
        for path in (scope, scope + "&view=details", "/learn", "/compare"):
            body = self.get(path)
            self.assertIn("<html lang='ar' dir='rtl'>", body)
        body = self.get(scope)
        self.assertIn("أغلب التأخير كان في خطوة", body)
        self.assertIn("3,200 ms", body)
        self.assertNotIn("Slowest connections", body)
        self.assertIn("client_trace.jsonl:", body)      # the evidence itself is never translated

    def test_same_numbers_in_both_languages(self):
        for view in ("", "&view=details"):
            path = "/?branch=branch-north&service=payments-api" + view
            ms = [re.findall(r"(?<![p\d,.])[\d,.]+ ms", self.get(path, c)) for c in ("nir_lang=en", "nir_lang=ar")]
            self.assertEqual(sorted(ms[0]), sorted(ms[1]))

    def test_report_and_json_stay_english(self):
        q = "?branch=branch-north&service=payments-api"
        self.assertIn("Observed delay starts in DNS resolution", self.get("/report.md" + q))
        self.assertEqual(self.get("/api/timeline" + q), self.get("/api/timeline" + q, None))

    def test_switch_sets_a_cookie_and_returns_to_the_same_page(self):
        class Stay(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a):
                return None
        opener = urllib.request.build_opener(Stay)

        def location(path):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                opener.open(self.base + path)
            with cm.exception as e:
                return e.code, e.headers["Location"], e.headers["Set-Cookie"]
        code, where, cookie = location("/?branch=a+b&service=c&lang=ar")
        self.assertEqual((code, where), (303, "/?branch=a+b&service=c"))
        self.assertTrue(cookie.startswith("nir_lang=ar;"))
        for path in ("//evil.example/?lang=ar", "/nowhere?lang=ar"):    # never a redirect to another site
            self.assertEqual(location(path)[1:], (None, None))
        self.assertEqual(location("/?x=%0d%0aSet-Cookie:a&lang=en")[1], "/?x=%0D%0ASet-Cookie%3Aa")


if __name__ == "__main__":
    unittest.main()
