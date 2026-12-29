"""The ready examples: every one opens, says the right thing, and matches its own packets."""
import os
import sys
import tempfile
import unittest

from helpers import HAVE_TSHARK, ROOT
from nir import examples, gui, i18n, importer, store, web
from nir.timeline import analyse

# key -> (words that must be in the headline, the measured or awaited time in ms or None)
ANSWERS = {
    "slow-server": ("application response to shop.example.com", 3204), "slow-dns": ("DNS resolution to shop.example.com", 2400),
    "far-away": ("TCP connect to shop.example.com", 640), "slow-download": ("response transfer to files.example.com", 3245),
    "wrong-name": ("found no address for shpo.example.com: NXDOMAIN", None), "dns-silent": ("never answered the question", 7000),
    "refused": ("192.168.1.30 refused the connection", None), "no-way": ("198.51.100.7 could not be reached", None),
    "blocked-https": ("news.example.com ended while it was being secured", 31), "cut": ("cut the connection after 30,024 ms", 30024),
    "still-waiting": ("at least 8,977 ms", 8977), "proxy": ("application response to shop.example.com", 4201),
    "error-page": ("error 503", 109), "database": ("silent for 2,600 ms", 2600),
}
SLOW = {"slow-server", "slow-dns", "far-away", "slow-download", "proxy"}   # a step that finished, too late
CUT = {"dns-silent", "blocked-https", "cut", "still-waiting"}              # a wait that ended without a result


class Examples(unittest.TestCase):
    def test_every_example_gives_its_known_answer(self):
        self.assertEqual(examples.available(), list(examples.EXAMPLES))
        self.assertEqual(set(ANSWERS), set(examples.EXAMPLES))
        with tempfile.TemporaryDirectory() as tmp:
            conn = store.connect(os.path.join(tmp, "e.db"))
            for key, (words, ms) in ANSWERS.items():
                with self.subTest(key):
                    self.assertEqual(importer.import_file(conn, examples.path(key)).rejects, 0)
                    a = analyse(conn, examples.BRANCH, key)
                    answer = gui.simple_answer(a)
                    self.assertIn(words, answer["headline"])
                    self.assertEqual(answer["ms"] and round(answer["ms"]), ms)
                    self.assertEqual(answer["phase"], examples.EXAMPLES[key][0])   # the colour on the card is the colour of the answer
                    self.assertIs(answer["slow"], key in SLOW)
                    if key in CUT:
                        self.assertIs(answer["failed"], True)
                    self.assertEqual(answer.get("clue", False), key == "database")
                    text = " ".join(answer["lines"])
                    self.assertNotIn("Other connections that never opened", text)
                    # the general words about "app" blame the server; behind a proxy they would blame the wrong one
                    self.assertEqual("Slow here: the server application" in text, key == "slow-server")
                    for lang in i18n.LANGUAGES:
                        i18n.use(lang)
                        try:
                            self.assertIn("class='hero", web._simple_html(a, "").replace('"', "'"))
                        finally:
                            i18n.use("en")
            conn.close()

    def test_only_known_names_are_opened(self):
        for bad in ("", "nope", "../incident-2026-12-10/claims", "slow-server.jsonl", "/etc/passwd"):
            self.assertIsNone(examples.path(bad))

    @unittest.skipUnless(HAVE_TSHARK, "tshark not installed")
    def test_the_files_are_what_the_builder_makes(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        try:
            import make_examples
        finally:
            sys.path.pop(0)
        from nir.adapters import pcap
        built = make_examples.examples()
        self.assertEqual(set(built), set(examples.EXAMPLES))
        for key in built:
            with self.subTest(key):
                events, _ = pcap.convert(os.path.join(examples.FOLDER, key + ".pcap"), examples.BRANCH, key)
                with tempfile.TemporaryDirectory() as tmp:
                    conn = store.connect(os.path.join(tmp, "e.db"))
                    n = importer.import_file(conn, examples.path(key)).events
                    conn.close()
                self.assertEqual(len(events), n)


if __name__ == "__main__":
    unittest.main()
