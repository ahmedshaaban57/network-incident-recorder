"""The documents: every link and picture leads somewhere, and no placeholder was left in."""
import glob
import os
import re
import unittest
from urllib.parse import unquote

from helpers import ROOT

PAGES = [p for pattern in ("*.md", "docs/*.md", "how-to-use/*.md", "how-we-make/*.md", "tests/hard/*.md", "examples/*.md")
         for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def anchors(text: str) -> set:
    """The names GitHub gives to the headings of a page."""
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    return {re.sub(r"[^\w\- ]", "", re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", h).lower()).strip().replace(" ", "-")
            for h in re.findall(r"^#+ (.+)$", text, re.M)}


class Documents(unittest.TestCase):
    def test_links(self):
        self.assertGreater(len(PAGES), 25)
        for page in PAGES:
            text = re.sub(r"```.*?```|`[^`\n]*`", "", read(page), flags=re.S)
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if re.match(r"[a-z]+:", target):
                    continue
                path, _, anchor = unquote(target).partition("#")
                full = os.path.normpath(os.path.join(os.path.dirname(page), path)) if path else page
                with self.subTest(page=os.path.relpath(page, ROOT), target=target):
                    self.assertTrue(os.path.exists(full))
                    if anchor and full.endswith(".md"):
                        self.assertIn(anchor, anchors(read(full)))

    def test_no_placeholder_was_left(self):
        for page in PAGES:
            self.assertEqual(re.findall(r"@[A-Z][A-Z_]*@", read(page)), [], page)

    def test_every_picture_is_used(self):
        text = "".join(map(read, PAGES))
        for picture in glob.glob(os.path.join(ROOT, "docs", "images", "*.png")):
            self.assertIn(os.path.basename(picture), text)


if __name__ == "__main__":
    unittest.main()
