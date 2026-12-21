"""Regression: non-ASCII (Arabic) claim text must not crash output when Python is not in UTF-8 mode.

Audit finding (docs/archive/PROJECT_AUDIT.md, "Broken"): `report --out` and redirected `timeline` raised
UnicodeEncodeError under a non-UTF-8 locale. Windows' default ANSI code page behaves the same way.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "fixtures", "incident-2026-12-10")
ARABIC = "الـ DNS في فرع الشمال هو سبب البطء"
SCOPE = ["--branch", "branch-north", "--service", "payments-api",
         "--since", "2026-12-10T08:55:00Z", "--until", "2026-12-10T09:10:00Z"]


def _env():
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LC_", "PYTHON"))}
    # ASCII locale, no UTF-8 mode, no locale coercion: the setting the audit reproduced the bug in.
    env.update(LC_ALL="C", LANG="C", PYTHONUTF8="0", PYTHONCOERCECLOCALE="0", PYTHONPATH=ROOT)
    return env


class NonAsciiOutput(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = os.path.join(self.tmp, "u.db")
        claim = {"kind": "claim", "ts": "2026-12-10T09:07:00.000Z", "branch": "branch-north",
                 "service": "payments-api", "author": "noc-ar", "asserted_phase": "dns", "text": ARABIC}
        self.claims = os.path.join(self.tmp, "claims-ar.jsonl")
        with open(self.claims, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(claim, ensure_ascii=False) + "\n")
        files = [os.path.join(FIX, f) for f in ("client_trace.jsonl", "proxy.jsonl", "resolver.jsonl")]
        self.run_nir(["import", self.claims, *files])

    def run_nir(self, args, **kw):
        p = subprocess.run([sys.executable, "-m", "nir", "--db", self.db, *args], cwd=self.tmp,
                           env=_env(), capture_output=True, **kw)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        return p

    def test_report_out_writes_utf8(self):
        out = os.path.join(self.tmp, "r.md")
        self.run_nir(["report", *SCOPE, "--title", "تقرير", "--out", out])
        with open(out, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn(ARABIC, text)
        self.assertIn("تقرير", text)

    def test_timeline_to_pipe_is_utf8(self):
        p = self.run_nir(["report", *SCOPE])
        self.assertIn(ARABIC, p.stdout.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
