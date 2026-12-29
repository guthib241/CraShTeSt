"""The one-page PDF writer: a valid file, honest about the letters it cannot print, and lines that fit."""
import os
import re
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crashtest.mini_pdf import Page, latin, width, wrap  # noqa: E402


def pdf_text(data):
    """The words of a mini_pdf file, in drawing order."""
    raw = re.findall(rb"\((.*?)(?<!\\)\) Tj", data)
    return "\n".join(re.sub(rb"\\(\d{3}|.)", lambda m: bytes([int(m[1], 8)]) if len(m[1]) == 3 else m[1], r).decode("cp1252")
                     for r in raw)


def check_pdf(data):
    assert data.startswith(b"%PDF-1.4\n") and data.endswith(b"%%EOF\n")
    start = int(re.search(rb"startxref\n(\d+)\n", data)[1])
    assert data[start:start + 4] == b"xref"
    entries = re.findall(rb"(\d{10}) (\d{5}) ([nf]) \n", data[start:])
    size = int(re.search(rb"/Size (\d+)", data)[1])
    assert len(entries) == size and entries[0] == (b"0000000000", b"65535", b"f")
    for i, (offset, _, kind) in enumerate(entries[1:], 1):
        assert kind == b"n" and data[int(offset):].startswith(b"%d 0 obj\n" % i)
    length, body = re.search(rb"/Length (\d+) >>\nstream\n(.*?)\nendstream", data, re.S).groups()
    assert int(length) == len(body) and len(re.findall(rb"/Type /Page\b", data)) == 1
    return pdf_text(data)


def sample():
    page = Page("letter")
    page.text(40, 60, "Crédit accordé (50 €) \\ “sí”", 12, bold=True)
    page.text(300, 90, "right", 10, anchor="end")
    page.path([(40, 100), (200, 120), (200, 100)], stroke=0, fill=.5, dash=(4, 2), close=True)
    page.path([(1, 1), (2, 2)])  # neither stroke nor fill: nothing
    return page.pdf("Título — 報告")


def test_the_file_is_well_formed():
    data = sample()
    assert check_pdf(data) == "Crédit accordé (50 €) \\ “sí”\nright"
    assert b"/MediaBox [0 0 612 792]" in data and data == sample(), "the same page gives the same bytes"


def test_other_readers_agree(tmp_path):
    f = tmp_path / "x.pdf"
    f.write_bytes(sample())
    tried = 0
    if shutil.which("pdftotext"):
        out = subprocess.run(["pdftotext", str(f), "-"], capture_output=True, text=True, check=True)
        assert "Crédit accordé (50 €) \\ “sí”" in out.stdout and not out.stderr
        tried += 1
    if shutil.which("qpdf"):
        subprocess.run(["qpdf", "--check", str(f)], check=True, capture_output=True)
        tried += 1
    try:
        import pypdf
    except ImportError:
        pypdf = None
    if pypdf:
        r = pypdf.PdfReader(str(f), strict=True)
        assert len(r.pages) == 1 and r.metadata.title == "Título — 報告" and "accordé" in r.pages[0].extract_text()
        tried += 1
    if not tried:
        pytest.skip("no pdftotext, qpdf or pypdf here")


def test_letters_outside_the_font_are_changed_or_replaced_and_reported():
    assert latin("Ayşe, Łódź: “Привет” → 3 €") == ("Ayse, Lódz: “?” -> 3 €", True, True)
    assert latin("São João — ok\n5 − 3") == ("São João — ok 5 - 3", False, False)
    assert latin("e\u0301t\u00e9 \u200f") == ("été ", False, False)
    assert latin("無料 שלום")[0] == "? ?"


def test_lines_fit_and_lose_nothing():
    text = "The fee is waived for Donaudampfschifffahrtsgesellschaft " * 4
    lines = wrap(text, 10, 120)
    assert all(width(line, 10) <= 120 for line in lines)
    assert "".join(lines).replace(" ", "") == text.replace(" ", "")
    assert width("iiii", 10) < width("MMMM", 10) and width("é", 10) == width("e", 10) and wrap("", 10, 50) == [""]
