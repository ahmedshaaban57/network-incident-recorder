"""Make the Word copies of the guides from their Markdown pages.

    pip install python-docx
    python3 tools/make_word.py FOLDER

Writes how-to-use-english.docx, how-to-use-arabic.docx and how-we-make-arabic.docx. Reads only the Markdown that
these guides use: headings, paragraphs, lists, tables, code, pictures, quotes, bold, `code` and links.
"""
from __future__ import annotations

import glob
import os
import re
import sys

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.opc.constants import RELATIONSHIP_TYPE
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = "https://github.com/ahmedshaaban57/network-incident-recorder/blob/master/"
TEXT, MONO, NAVY, BLUE = "Arial", "Consolas", RGBColor(0x12, 0x1A, 0x33), RGBColor(0x1D, 0x5F, 0xD1)
ARABIC = "\u0600-\u06ff\u0750-\u077f\ufb50-\ufdff\ufe70-\ufeff"
INLINE = re.compile(r"\*\*(.+?)\*\*|`([^`]+)`|\[((?:[^\[\]]|\[[^\]]*\])+)\]\(([^)]+)\)|(?<![\w*])\*([^*\n]+)\*(?![\w*])")
BOOKS = {
    "how-to-use-english": ("How to use Stallmark", "A guide for beginners", False, ["how-to-use/README.en.md"]),
    "how-to-use-arabic": ("إزاي تستخدم Stallmark", "دليل للمبتدئين، من الصفر", True, ["how-to-use/README.ar.md"]),
    "how-we-make-arabic": ("إزاي عملنا Stallmark", "كتاب المذاكرة والمناقشة", True, ["how-we-make/[01][0-9]-*.ar.md"]),
}


def element(name: str, **attributes):
    e = OxmlElement(name)
    for k, v in attributes.items():
        e.set(qn("w:" + k), str(v))
    return e


def put(properties, e, *after: str) -> None:
    """Add `e` to a properties element, in the order that Word's format asks for (`after`: what comes later)."""
    properties.insert_element_before(e, *("w:" + a for a in after))


class Book:
    def __init__(self, title: str, subtitle: str, rtl: bool):
        self.rtl, self.latin, self.doc = rtl, False, Document()
        section = self.doc.sections[0]
        section.page_width, section.page_height = Cm(21), Cm(29.7)
        section.left_margin = section.right_margin = Cm(2)
        section.top_margin = section.bottom_margin = Cm(2)
        self.width = 17.0   # cm between the margins
        for name, size, before, after in (("Normal", 11, 0, 6), ("Title", 30, 160, 6), ("Subtitle", 15, 0, 18), ("Heading 1", 20, 0, 10),
                                          ("Heading 2", 15, 16, 6), ("Heading 3", 12.5, 12, 4), ("Heading 4", 11.5, 8, 4)):
            style = self.doc.styles[name]
            style.font.name, style.font.size, style.font.italic = TEXT, Pt(size), False
            rpr = style.element.get_or_add_rPr()
            fonts = rpr.find(qn("w:rFonts"))
            for k in list(fonts.attrib):
                if "heme" in k:
                    del fonts.attrib[k]
            for k in ("ascii", "hAnsi", "cs", "eastAsia"):
                fonts.set(qn("w:" + k), TEXT)
            for old in rpr.findall(qn("w:szCs")):
                rpr.remove(old)
            put(rpr, element("w:szCs", val=int(size * 2)), "highlight", "u", "effect", "bdr", "shd", "vertAlign", "rtl", "cs", "lang")
            style.paragraph_format.space_before, style.paragraph_format.space_after = Pt(before), Pt(after)
            style.paragraph_format.line_spacing = 1.15
            if name != "Normal":
                style.font.color.rgb = NAVY
                style.font.bold = True
                style.paragraph_format.keep_with_next = name.startswith("Heading")
                border = style.element.pPr.find(qn("w:pBdr"))
                if border is not None:
                    style.element.pPr.remove(border)
        self.doc.core_properties.title, self.doc.core_properties.author = title, "Stallmark"
        self.doc.settings.element.find(qn("w:zoom")).set(qn("w:percent"), "100")
        self.paragraph(title, "Title")
        self.paragraph(subtitle, "Subtitle")
        self.contents: list = []
        self.contents_at = self.paragraph("", "Normal")
        self._page_numbers(section)

    def _page_numbers(self, section) -> None:
        p = section.footer.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        for kind, text in (("begin", None), (None, "PAGE"), ("end", None)):
            r = p.add_run()
            if kind:
                r._r.append(element("w:fldChar", fldCharType=kind))
            else:
                t = element("w:instrText")
                t.text = text
                r._r.append(t)

    # ---- text --------------------------------------------------------------------------------
    def direct(self, p):
        if self.rtl:
            put(p._p.get_or_add_pPr(), element("w:bidi"), "adjustRightInd", "snapToGrid", "spacing", "ind", "contextualSpacing",
                "mirrorIndents", "suppressOverlap", "jc", "textDirection", "textAlignment", "textboxTightWrap", "outlineLvl", "divId",
                "cnfStyle", "rPr", "sectPr", "pPrChange")
        return p

    def paragraph(self, text: str, style: str = "Normal", into=None):
        p = self.direct((into or self.doc).add_paragraph(style=style))
        self.inline(p, text)
        return p

    def pieces(self, text: str) -> list:
        """[(text, is Arabic)]: Word wants every stretch of Arabic marked, and everything else left to right."""
        if not self.rtl:
            return [(text, False)]
        out = []
        for m in re.finditer(rf"[^{ARABIC}]*[A-Za-z0-9][^{ARABIC}]*|[^A-Za-z0-9]+", text):
            s = m[0]
            if not re.search(r"[A-Za-z0-9]", s):
                out.append((s, True))
                continue
            head = re.match(r"[\s.,:;!?()\"'«»،؛؟\-–]*", s)[0]          # punctuation at the edge belongs to the Arabic sentence
            tail = re.search(r"[\s.,:;!?(\"'«»،؛؟]*$", s[len(head):])[0]
            if s[len(head):len(s) - len(tail)].count("(") > s[len(head):len(s) - len(tail)].count(")") and tail == "" and s.endswith(")"):
                tail = ""
            core = s[len(head):len(s) - len(tail)]
            if core.endswith(")") and core.count(")") > core.count("("):
                core, tail = core[:-1], ")" + tail
            out += [x for x in ((head, True), (core, False), (tail, True)) if x[0]]
        return out

    def run(self, p, text: str, bold=False, code=False, italic=False, color=None):
        if code and self.rtl:   # an invisible left-to-right mark keeps the signs at the edges of "http://" and "--yes" in order
            text = "\u200e" * (not text[:1].isalnum()) + text + "\u200e" * (not text[-1:].isalnum())
        for piece, arabic in ([(text, False)] if code or self.latin else self.pieces(text)):
            r = p.add_run(piece)
            r.bold, r.italic = bold or None, italic or None
            rpr = r._r.get_or_add_rPr()
            if bold:
                put(rpr, element("w:bCs"), "i", "iCs", "color", "sz", "szCs", "u", "shd", "rtl", "cs", "lang")
            if code:
                r.font.name, r.font.size = MONO, Pt(9.5)
                rpr.find(qn("w:rFonts")).set(qn("w:cs"), MONO)
                put(rpr, element("w:shd", val="clear", color="auto", fill="EEF1F8"), "vertAlign", "rtl", "cs", "lang")
            if color is not None:
                r.font.color.rgb = color
            if arabic:
                put(rpr, element("w:rtl"), "cs", "em", "lang")

    def inline(self, p, text: str, bold=False) -> None:
        if self.rtl and not self.latin and re.search("[A-Za-z]{3}", text) and " " in text.strip() and not text.rstrip().endswith(":") and not re.search(f"[{ARABIC}]", text):
            self.latin = True   # an English sentence in an Arabic page: its full stop stays at its end
            self.inline(p, text, bold)
            self.latin = False
            p.add_run("\u200e")
            return
        text, at = text.replace("<br>", " "), 0
        for m in INLINE.finditer(text):
            self.run(p, text[at:m.start()], bold)
            at = m.end()
            if m[1]:
                self.inline(p, m[1], True)
            elif m[2]:
                self.run(p, m[2], bold, code=True)
            elif m[3]:
                self.link(p, m[3], m[4], bold)
            else:
                self.run(p, m[5], bold, italic=True)
        self.run(p, text[at:], bold)

    def link(self, p, text: str, target: str, bold: bool) -> None:
        if not re.match(r"https?:", target):
            path = os.path.normpath(os.path.join(os.path.dirname(self.page), target.partition("#")[0]))
            inside = not target.partition("#")[0] or os.path.join(ROOT, path) in self.pages or path.startswith(("how-to-use", "how-we-make"))
            if inside:   # a page of this book, or of the other guide
                return self.inline(p, text, bold)
            target = REPO + path
        before = len(p._p)
        self.run(p, text.replace("`", ""), bold, color=BLUE)
        link = element("w:hyperlink")
        link.set(qn("r:id"), p.part.relate_to(target, RELATIONSHIP_TYPE.HYPERLINK, is_external=True))
        runs = list(p._p)[before:]
        p._p.append(link)
        for r in runs:
            link.append(r)

    # ---- blocks ------------------------------------------------------------------------------
    def code(self, lines: list) -> None:
        table = self.doc.add_table(rows=1, cols=1)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        cell = table.cell(0, 0)
        cell.width = Cm(self.width)
        cell._tc.get_or_add_tcPr().append(element("w:shd", val="clear", color="auto", fill="EEF1F8"))
        longest = max(map(len, lines), default=0)
        for i, line in enumerate(lines):
            p = cell.paragraphs[0] if i == 0 else cell.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_after, p.paragraph_format.line_spacing = Pt(0), 1.0
            r = p.add_run(line)
            r.font.name, r.font.size = MONO, Pt(9 if longest <= 90 else 7.5)
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def picture(self, path: str, caption: str) -> None:
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.keep_with_next = bool(caption)
        shape = p.add_run().add_picture(path, width=Cm(self.width - 1))
        limit = Cm(20)
        if shape.height > limit:
            shape.width, shape.height = int(shape.width * limit / shape.height), limit
        shape._inline.docPr.set("descr", caption)
        if caption:
            c = self.paragraph(caption)
            c.alignment = WD_ALIGN_PARAGRAPH.CENTER
            for r in c.runs:
                r.font.size, r.font.color.rgb = Pt(9.5), RGBColor(0x5A, 0x63, 0x7D)

    def table(self, rows: list) -> None:
        cols = max(map(len, rows))
        table = self.doc.add_table(rows=0, cols=cols, style="Table Grid")
        table.autofit = False
        margins = element("w:tblCellMar")   # room between the words and the lines of the table
        for side, room in (("top", 50), ("left", 100), ("bottom", 30), ("right", 100)):
            margins.append(element("w:" + side, w=room, type="dxa"))
        put(table._tbl.tblPr, margins, "tblLook")
        if self.rtl:
            put(table._tbl.tblPr, element("w:bidiVisual"), "tblStyleRowBandSize", "tblStyleColBandSize", "tblW", "jc", "tblCellSpacing",
                "tblInd", "tblBorders", "shd", "tblLayout", "tblCellMar", "tblLook")
        plain = [[re.sub(r"[*`]|\]\([^)]*\)|\[", "", c) for c in r + [""] * (cols - len(r))] for r in rows]
        need = [min(60, max(max(len(r[c]) for r in plain), 5)) for c in range(cols)]
        word = [max(len(w) for r in plain for w in (r[c].split() or [""])) for c in range(cols)]
        share = [max(n ** 0.75, w * 1.35) for n, w in zip(need, word)]
        widths = [self.width * s / sum(share) for s in share]
        for i, cells in enumerate(rows):
            row = table.add_row()
            trpr = row._tr.get_or_add_trPr()
            trpr.append(element("w:cantSplit"))
            if i == 0:
                trpr.append(element("w:tblHeader"))
            for c in range(cols):
                cell = row.cells[c]
                cell.width = Cm(widths[c])
                if i == 0:
                    cell._tc.get_or_add_tcPr().append(element("w:shd", val="clear", color="auto", fill="DCE6FA"))
                p = self.direct(cell.paragraphs[0])
                p.paragraph_format.space_after = Pt(2)
                self.inline(p, cells[c] if c < len(cells) else "", bold=i == 0)
        for c, w in enumerate(widths):
            table.columns[c].width = Cm(w)
        self.doc.add_paragraph().paragraph_format.space_after = Pt(2)

    def item(self, depth: int, mark: str, text: str) -> None:
        p = self.direct(self.doc.add_paragraph())
        side, hang = Cm(0.8 * (depth + 1)), Cm(-0.7)
        p.paragraph_format.left_indent, p.paragraph_format.first_line_indent = side, hang   # "left" is the start side in a bidi paragraph
        p.paragraph_format.space_after = Pt(3)
        p.paragraph_format.tab_stops.add_tab_stop(side)
        self.run(p, mark)
        p.add_run("\t")
        self.inline(p, text)

    # ---- pages -------------------------------------------------------------------------------
    def add(self, page: str, pages: list) -> None:
        self.page, self.pages = page, pages
        with open(os.path.join(ROOT, page), encoding="utf-8") as fh:
            lines = fh.read().split("\n")
        i, single = 0, len(pages) == 1
        while i < len(lines):
            line = lines[i]
            i += 1
            s = line.strip()
            if not s or s.startswith(("<div", "</div", "<!--")) or s == "---":
                continue
            if re.search(r"\]\(README\.md\)|\]\(\.\./how-we-make/README\.md\)$", s) and "·" in s:   # the line of links between the pages
                continue
            if s.startswith("```"):
                block = []
                while not lines[i].startswith("```"):
                    block.append(lines[i])
                    i += 1
                i += 1
                self.code(block)
            elif s.startswith("#"):
                level = len(s) - len(s.lstrip("#"))
                text = s.lstrip("# ")
                if level == 1:
                    if single:   # the title page already says it
                        self.doc.add_page_break()
                        continue
                    self.contents.append(text)
                elif single and level == 2:
                    self.contents.append(text)
                p = self.paragraph(text, f"Heading {min(level - single, 4)}")
                if level == 1:
                    p.paragraph_format.page_break_before = True
            elif s.startswith("|"):
                rows = [s]
                while i < len(lines) and lines[i].strip().startswith("|"):
                    rows.append(lines[i].strip())
                    i += 1
                cells = [[c.replace("\0", "|").strip() for c in r.replace("\\|", "\0").strip("|").split("|")] for r in rows]
                self.table([r for r in cells if not all(re.fullmatch(r":?-+:?", c) for c in r)])
            elif m := re.fullmatch(r"!\[([^\]]*)\]\(([^)]+)\)", s):
                self.picture(os.path.normpath(os.path.join(ROOT, os.path.dirname(page), m[2])), m[1])
            elif m := re.match(r"(\s*)([-*]|\d+\.) (.*)", line):
                text = m[3]
                while i < len(lines) and re.match(r"\s+\S", lines[i]) and not re.match(r"\s*([-*]|\d+\.) ", lines[i]):
                    text += " " + lines[i].strip()
                    i += 1
                self.item(len(m[1]) // 2 if len(m[1]) < 6 else 2, "•" if m[2] in "-*" else m[2], text)
            elif s.startswith(">"):
                block = [s.lstrip("> ")]
                while i < len(lines) and lines[i].startswith(">"):
                    block.append(lines[i].lstrip("> "))
                    i += 1
                p = self.paragraph(" ".join(block))
                p.paragraph_format.left_indent = Cm(1)
            else:
                block = [s]
                while i < len(lines) and lines[i].strip() and not re.match(r"\s*([-*] |\d+\. |[#|>`<]|!\[)", lines[i]):
                    block.append(lines[i].strip())
                    i += 1
                question = re.match(r"\*\*\d+\. ", block[0]) and len(block) > 1
                p = self.paragraph(block[0] if question else " ".join(block))
                if question:
                    p.paragraph_format.keep_with_next, p.paragraph_format.space_after = True, Pt(2)
                    self.paragraph(" ".join(block[1:]))

    def save(self, path: str) -> None:
        for text in self.contents:
            p = self.contents_at.insert_paragraph_before()
            self.direct(p)
            p.paragraph_format.space_after = Pt(3)
            self.inline(p, text)
        self.doc.save(path)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    os.makedirs(sys.argv[1], exist_ok=True)
    for name, (title, subtitle, rtl, patterns) in BOOKS.items():
        pages = [os.path.relpath(p, ROOT) for pattern in patterns for p in sorted(glob.glob(os.path.join(ROOT, pattern)))]
        book = Book(title, subtitle, rtl)
        for page in pages:
            book.add(page, [os.path.join(ROOT, p) for p in pages])
        book.save(os.path.join(sys.argv[1], name + ".docx"))
        print(name + ".docx", len(pages), "page(s) of Markdown")
    return 0


if __name__ == "__main__":
    sys.exit(main())
