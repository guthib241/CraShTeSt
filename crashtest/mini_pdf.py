"""A one-page PDF written with the standard library alone: text in Helvetica, lines, and filled or outlined shapes.

Helvetica is one of the 14 fonts every PDF reader has, so nothing is embedded. The price: only the letters of
Windows-1252 (Western European Latin) can be printed. latin() says what it had to change and what it could not print.
Coordinates are in points (1/72 inch) from the TOP left corner. The file is not tagged for screen readers.
"""
import unicodedata

SIZES = {"a4": (595.28, 841.89), "letter": (612.0, 792.0)}

# Advance widths of characters 32 to 126, in 1/1000 of the font size (Adobe's metrics for the base-14 fonts).
_REGULAR = [int(w) for w in """278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556
556 556 556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 778 722
667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 222 500 222 833 556 556
556 556 333 500 278 556 500 722 500 500 500 334 260 334 584""".split()]
_BOLD = [int(w) for w in """278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556
556 556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667
611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611
611 389 556 333 611 556 778 556 556 500 389 280 389 584""".split()]
_OTHER = {"–": (556, 556), "—": (1000, 1000), "‘": (222, 278), "’": (222, 278), "‚": (222, 278), "“": (333, 500),
          "”": (333, 500), "„": (333, 500), "•": (350, 350), "…": (1000, 1000), "€": (556, 556), "·": (278, 278),
          "«": (556, 556), "»": (556, 556), "‹": (333, 333), "›": (333, 333), "Æ": (1000, 1000), "æ": (889, 889),
          "Œ": (1000, 1000), "œ": (944, 944), "Ø": (778, 778), "ø": (611, 611), "ß": (611, 611), "ı": (278, 278),
          "°": (400, 400), "\xa0": (278, 278), "×": (584, 584), "±": (584, 584), "÷": (584, 584), "¡": (333, 333),
          "¿": (611, 611), "™": (1000, 1000), "©": (737, 737), "®": (737, 737), "¼": (834, 834), "½": (834, 834), "¾": (834, 834), "‰": (1000, 1000),
          "Ð": (722, 722), "Þ": (667, 667), **dict.fromkeys("ìíîï", (278, 278))}
# Letters that do not come apart into a base letter and an accent; signs whose stand-in reads the same.
_SWAP = {"ı": "i", "ł": "l", "Ł": "L", "đ": "d", "Đ": "D", "ħ": "h", "Ħ": "H", "ŋ": "n", "Ŋ": "N", "ŧ": "t", "Ŧ": "T",
         "ə": "e", "Ə": "E"}
_SAME = {"−": "-", "‐": "-", "‑": "-", "→": "->", "≤": "<=", "≥": ">=", "\u202f": "\xa0", "\u2009": " ", "\n": " ",
         "\t": " ", "\r": " "}


def _printable(c):
    if ord(c) < 32 or 127 <= ord(c) < 160:
        return False
    try:
        return bool(c.encode("cp1252"))
    except UnicodeEncodeError:
        return False


def latin(text):
    """(text in the font's letters, some letters were changed, some could not be printed). A letter with an accent the
    font lacks loses the accent; anything else becomes one "?" per run of unknown characters."""
    out, changed, lost = [], False, False
    for c in unicodedata.normalize("NFC", str(text)):
        if _printable(c):
            out.append(c)
            continue
        if c in _SAME:
            out.append(_SAME[c])
            continue
        if unicodedata.category(c) == "Cf":  # direction marks and joiners: nothing to print
            continue
        plain = _SWAP.get(c) or "".join(x for x in unicodedata.normalize("NFKD", c) if not unicodedata.combining(x))
        if plain and all(map(_printable, plain)):
            out.append(plain)
            changed = True
        else:
            lost = True
            if out[-1:] != ["?"]:
                out.append("?")
    return "".join(out), changed, lost


def width(text, size, bold=False):
    """How wide `text` (already latin()) prints."""
    table, total = _BOLD if bold else _REGULAR, 0
    for c in text:
        if c not in _OTHER and ord(c) > 126:
            c = unicodedata.normalize("NFKD", c)[0]  # an accent does not change a letter's width
        total += _OTHER[c][bold] if c in _OTHER else table[ord(c) - 32] if 32 <= ord(c) <= 126 else 600
    return total * size / 1000


def wrap(text, size, room, bold=False):
    """`text` as lines no wider than `room`; a word that is wider by itself is cut."""
    lines, cur = [], ""
    for word in text.split(" "):
        while width(word, size, bold) > room:
            cut = len(word)
            while cut > 1 and width(word[:cut], size, bold) > room:
                cut -= 1
            if cur:
                lines.append(cur)
                cur = ""
            lines.append(word[:cut])
            word = word[cut:]
        longer = f"{cur} {word}" if cur else word
        if cur and width(longer, size, bold) > room:
            lines.append(cur)
            cur = word
        else:
            cur = longer
    return lines + [cur] if cur or not lines else lines


def _string(text):
    out = []
    for b in text.encode("cp1252"):
        out.append("\\" + chr(b) if chr(b) in "()\\" else chr(b) if 32 <= b < 127 else f"\\{b:03o}")
    return "(" + "".join(out) + ")"


def _n(x):
    return f"{x:.2f}".rstrip("0").rstrip(".")


class Page:
    def __init__(self, size="a4"):
        self.w, self.h = SIZES[size]
        self.ops = []

    def text(self, x, y, text, size, bold=False, gray=0.0, anchor="start"):
        """One line; `y` is its baseline. `text` must already be latin()."""
        if anchor != "start":
            x -= width(text, size, bold) / (2 if anchor == "middle" else 1)
        self.ops.append(f"{_n(gray)} g BT /F{2 if bold else 1} {_n(size)} Tf {_n(x)} {_n(self.h - y)} Td "
                        f"{_string(text)} Tj ET")

    def path(self, points, stroke=None, fill=None, thick=1.0, dash=(), close=False):
        """Straight lines through `points`. `stroke` and `fill`: gray levels, 0 black to 1 white, or None."""
        if stroke is None and fill is None:
            return
        steps = [f"{_n(x)} {_n(self.h - y)} {'l' if i else 'm'}" for i, (x, y) in enumerate(points)]
        paint = {(True, True): "B", (True, False): "S", (False, True): "f"}[stroke is not None, fill is not None]
        self.ops.append(" ".join([f"{_n(stroke or 0)} G {_n(fill or 0)} g {_n(thick)} w [{' '.join(map(_n, dash))}] 0 d",
                                  *steps, *(["h"] if close else []), paint]))

    def pdf(self, title):
        """The file's bytes."""
        data = "\n".join(self.ops).encode("ascii")
        fonts = "".join(f"/F{i} << /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >> "
                        for i, name in ((1, "Helvetica"), (2, "Helvetica-Bold")))
        name = "<FEFF" + title.encode("utf-16-be").hex().upper() + ">"
        objects = [b"<< /Type /Catalog /Pages 2 0 R /ViewerPreferences << /DisplayDocTitle true >> >>",
                   b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                   (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {_n(self.w)} {_n(self.h)}] /Contents 4 0 R "
                    f"/Resources << /Font << {fonts}>> >> >>").encode("ascii"),
                   b"<< /Length %d >>\nstream\n%s\nendstream" % (len(data), data),
                   f"<< /Title {name} /Producer (CRASHTEST) >>".encode("ascii")]
        out, offsets = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for i, body in enumerate(objects, 1):
            offsets.append(len(out))
            out += b"%d 0 obj\n%s\nendobj\n" % (i, body)
        start = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
        out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
        out += b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
        return bytes(out)
