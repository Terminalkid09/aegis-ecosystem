"""Small dependency-free PDF writer for Kraken text/tabular reports.

This module intentionally uses only the Python standard library. Kraken reports
are text and tables, so it avoids a heavyweight PDF toolkit (and its imaging
dependencies) while producing valid PDF 1.4 documents with standard Helvetica
fonts, wrapping, simple tables, page breaks and optional page footers.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, List, Optional, Sequence, Tuple

A4_WIDTH = 595.276
A4_HEIGHT = 841.89
CM = 28.346456692913385

_HEX_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")

_SYMBOL_MAP = {
    "🦑": "",
    "◆": "•",
    "●": "•",
    "○": "o",
    "→": "->",
    "—": "—",
    "–": "–",
    "’": "’",
    "‘": "‘",
    "“": "“",
    "”": "”",
    "…": "…",
}

# Advance widths (1/1000 em) for printable ASCII in Helvetica and Helvetica-Bold.
_HELVETICA_WIDTHS = {
    " ": 278, "!": 278, '"': 355, "#": 556, "$": 556, "%": 889, "&": 667,
    "'": 191, "(": 333, ")": 333, "*": 389, "+": 584, ",": 278, "-": 333,
    ".": 278, "/": 278, "0": 556, "1": 556, "2": 556, "3": 556, "4": 556,
    "5": 556, "6": 556, "7": 556, "8": 556, "9": 556, ":": 278, ";": 278,
    "<": 584, "=": 584, ">": 584, "?": 556, "@": 1015, "A": 667, "B": 667,
    "C": 722, "D": 722, "E": 667, "F": 611, "G": 778, "H": 722, "I": 278,
    "J": 500, "K": 667, "L": 556, "M": 833, "N": 722, "O": 778, "P": 667,
    "Q": 778, "R": 722, "S": 667, "T": 611, "U": 722, "V": 667, "W": 944,
    "X": 667, "Y": 667, "Z": 611, "[": 278, "\\": 278, "]": 278, "^": 469,
    "_": 556, "`": 333, "a": 556, "b": 556, "c": 500, "d": 556, "e": 556,
    "f": 278, "g": 556, "h": 556, "i": 222, "j": 222, "k": 500, "l": 222,
    "m": 833, "n": 556, "o": 556, "p": 556, "q": 556, "r": 333, "s": 500,
    "t": 278, "u": 556, "v": 500, "w": 722, "x": 500, "y": 500, "z": 500,
    "{": 334, "|": 260, "}": 334, "~": 584,
}
_HELVETICA_BOLD_WIDTHS = {
    " ": 278, "!": 333, '"': 474, "#": 556, "$": 556, "%": 889, "&": 722,
    "'": 238, "(": 333, ")": 333, "*": 389, "+": 584, ",": 278, "-": 333,
    ".": 278, "/": 278, "0": 556, "1": 556, "2": 556, "3": 556, "4": 556,
    "5": 556, "6": 556, "7": 556, "8": 556, "9": 556, ":": 333, ";": 333,
    "<": 584, "=": 584, ">": 584, "?": 611, "@": 975, "A": 722, "B": 722,
    "C": 722, "D": 722, "E": 667, "F": 611, "G": 778, "H": 722, "I": 278,
    "J": 556, "K": 722, "L": 611, "M": 833, "N": 722, "O": 778, "P": 667,
    "Q": 778, "R": 722, "S": 667, "T": 611, "U": 722, "V": 667, "W": 944,
    "X": 667, "Y": 667, "Z": 611, "[": 333, "\\": 278, "]": 333, "^": 584,
    "_": 556, "`": 333, "a": 556, "b": 611, "c": 556, "d": 611, "e": 556,
    "f": 333, "g": 611, "h": 611, "i": 278, "j": 278, "k": 556, "l": 278,
    "m": 889, "n": 611, "o": 611, "p": 611, "q": 611, "r": 389, "s": 556,
    "t": 333, "u": 611, "v": 556, "w": 778, "x": 556, "y": 556, "z": 500,
    "{": 389, "|": 280, "}": 389, "~": 584,
}


def _hex_to_rgb(value: Any, default: str = "#000000") -> Tuple[float, float, float]:
    text = str(value or "").strip()
    match = _HEX_RE.fullmatch(text)
    if not match:
        text = default
        match = _HEX_RE.fullmatch(text)
        if not match:
            return (0.0, 0.0, 0.0)
    digits = match.group(1)
    if len(digits) == 3:
        digits = "".join(ch * 2 for ch in digits)
    elif len(digits) == 8:
        digits = digits[:6]
    return tuple(int(digits[i:i + 2], 16) / 255.0 for i in (0, 2, 4))  # type: ignore[return-value]


def _rgb_ops(rgb: Tuple[float, float, float], stroke: bool = False) -> bytes:
    op = b"RG" if stroke else b"rg"
    return f"{rgb[0]:.3f} {rgb[1]:.3f} {rgb[2]:.3f} ".encode("ascii") + op


def _prepare_text(value: Any) -> str:
    text = "" if value is None else str(value)
    for source, target in _SYMBOL_MAP.items():
        text = text.replace(source, target)
    # Keep only characters representable by the standard WinAnsi fonts.
    return text.encode("cp1252", "replace").decode("cp1252")


def _pdf_literal(text: str) -> bytes:
    raw = _prepare_text(text).encode("cp1252", "replace")
    out = bytearray(b"(")
    for byte in raw:
        if byte in (0x28, 0x29, 0x5C):
            out.append(0x5C)
            out.append(byte)
        elif byte < 0x20:
            out.append(0x20)
        else:
            out.append(byte)
    out.append(0x29)
    return bytes(out)


def _text_width(text: str, font_size: float, bold: bool = False) -> float:
    widths = _HELVETICA_BOLD_WIDTHS if bold else _HELVETICA_WIDTHS
    fallback = 611 if bold else 556
    prepared = _prepare_text(text)
    return sum(widths.get(ch, fallback) for ch in prepared) * font_size / 1000.0


def _wrap_text(text: Any, font_size: float, max_width: float, bold: bool = False) -> List[str]:
    prepared = _prepare_text(text).replace("\r\n", "\n").replace("\r", "\n")
    max_width = max(max_width, 8.0)
    lines: List[str] = []
    for raw_line in prepared.split("\n"):
        line = re.sub(r"[ \t]+", " ", raw_line).strip()
        if not line:
            lines.append("")
            continue
        words = line.split(" ")
        current = ""
        for word in words:
            candidate = word if not current else current + " " + word
            if _text_width(candidate, font_size, bold) <= max_width:
                current = candidate
                continue
            if current:
                lines.append(current)
                current = ""
            if _text_width(word, font_size, bold) <= max_width:
                current = word
                continue
            piece = ""
            for ch in word:
                if piece and _text_width(piece + ch, font_size, bold) > max_width:
                    lines.append(piece)
                    piece = ch
                else:
                    piece += ch
            current = piece
        if current:
            lines.append(current)
    return lines or [""]


@dataclass
class _Page:
    ops: List[bytes] = field(default_factory=list)


class PDFDocument:
    """Minimal flow-layout PDF document (A4 by default)."""

    def __init__(
        self,
        *,
        width: float = A4_WIDTH,
        height: float = A4_HEIGHT,
        margin_left: float = 2 * CM,
        margin_right: float = 2 * CM,
        margin_top: float = 2 * CM,
        margin_bottom: float = 2 * CM,
        footer_text: Optional[str] = None,
        title: Optional[str] = None,
    ) -> None:
        self.width = width
        self.height = height
        self.left = margin_left
        self.right = margin_right
        self.top = margin_top
        self.bottom = margin_bottom
        self.footer_text = footer_text
        self.title = title
        self.pages: List[_Page] = []
        self._y = margin_top
        self._new_page()

    @property
    def content_width(self) -> float:
        return self.width - self.left - self.right

    def _bottom_limit(self) -> float:
        return self.height - self.bottom

    def _new_page(self) -> None:
        self.pages.append(_Page())
        self._y = self.top

    def _ensure(self, height: float) -> None:
        if self._y + height > self._bottom_limit() + 0.01:
            self._new_page()

    def _append_text(
        self,
        page: _Page,
        x: float,
        baseline_from_top: float,
        text: Any,
        font_size: float,
        rgb: Tuple[float, float, float],
        bold: bool = False,
    ) -> None:
        font_key = b"/F2" if bold else b"/F1"
        y_pdf = self.height - baseline_from_top
        op = (
            b"BT "
            + font_key
            + f" {font_size:.2f} Tf ".encode("ascii")
            + _rgb_ops(rgb)
            + b" 1 0 0 1 "
            + f"{x:.2f} {y_pdf:.2f} Tm ".encode("ascii")
            + _pdf_literal(text)
            + b" Tj ET"
        )
        page.ops.append(op)

    def _draw_text(
        self,
        x: float,
        baseline_from_top: float,
        text: Any,
        font_size: float,
        rgb: Tuple[float, float, float],
        bold: bool = False,
    ) -> None:
        self._append_text(self.pages[-1], x, baseline_from_top, text, font_size, rgb, bold)

    def _rect(
        self,
        page: _Page,
        x: float,
        y_from_top: float,
        width: float,
        height: float,
        fill: Optional[Tuple[float, float, float]] = None,
        stroke: Optional[Tuple[float, float, float]] = None,
        line_width: float = 0.5,
    ) -> None:
        y_pdf = self.height - (y_from_top + height)
        parts = [b"q"]
        if fill is not None:
            parts.append(_rgb_ops(fill))
            parts.append(f" {x:.2f} {y_pdf:.2f} {width:.2f} {height:.2f} re f".encode("ascii"))
        if stroke is not None:
            parts.append(_rgb_ops(stroke, stroke=True))
            parts.append(f" {line_width:.2f} w {x:.2f} {y_pdf:.2f} {width:.2f} {height:.2f} re S".encode("ascii"))
        parts.append(b"Q")
        page.ops.append(b" ".join(parts))

    def _line(
        self,
        page: _Page,
        x1: float,
        x2: float,
        y_from_top: float,
        thickness: float,
        rgb: Tuple[float, float, float],
    ) -> None:
        y_pdf = self.height - y_from_top
        op = (
            b"q "
            + _rgb_ops(rgb, stroke=True)
            + f" {thickness:.2f} w {x1:.2f} {y_pdf:.2f} m {x2:.2f} {y_pdf:.2f} l S Q".encode("ascii")
        )
        page.ops.append(op)

    @staticmethod
    def _baseline_offset(font_size: float, leading: float) -> float:
        return (leading - font_size) / 2.0 + font_size * 0.8

    def paragraph(
        self,
        text: Any,
        *,
        font_size: float = 10.0,
        leading: Optional[float] = None,
        color: str = "#000000",
        bold: bool = False,
        space_before: float = 0.0,
        space_after: float = 0.0,
        indent: float = 0.0,
        keep_with_next: bool = False,
    ) -> None:
        leading = leading if leading is not None else font_size * 1.2
        rgb = _hex_to_rgb(color)
        if space_before:
            self._y += space_before
        lines = _wrap_text(text, font_size, self.content_width - indent, bold)
        if keep_with_next and self._y + leading * 2 > self._bottom_limit():
            self._new_page()
        for line in lines:
            self._ensure(leading)
            baseline = self._y + self._baseline_offset(font_size, leading)
            self._draw_text(self.left + indent, baseline, line, font_size, rgb, bold)
            self._y += leading
        if space_after:
            self._y += space_after

    def spacer(self, height: float) -> None:
        if height <= 0:
            return
        remaining = height
        while remaining > 0:
            available = self._bottom_limit() - self._y
            if available <= 0.01:
                self._new_page()
                continue
            step = min(remaining, available)
            self._y += step
            remaining -= step
            if remaining > 0:
                self._new_page()

    def hr(self, *, color: str = "#000000", thickness: float = 1.0, space_after: float = 0.0) -> None:
        self._ensure(thickness)
        self._line(self.pages[-1], self.left, self.left + self.content_width, self._y + thickness / 2.0,
                   thickness, _hex_to_rgb(color))
        self._y += thickness + space_after

    def table(
        self,
        rows: Sequence[Sequence[Any]],
        col_widths: Sequence[float],
        *,
        header_bg: str = "#6366f1",
        header_color: str = "#ffffff",
        alternate_bg: str = "#f1f5f9",
        grid_color: str = "#e2e8f0",
        font_size: float = 9.0,
        header_rows: int = 1,
        padding_x: float = 5.0,
        padding_y: float = 5.0,
        repeat_header: bool = True,
    ) -> None:
        if not rows:
            return
        ncols = len(col_widths)
        normalized: List[List[Any]] = []
        for row in rows:
            cells = list(row[:ncols])
            cells.extend([""] * (ncols - len(cells)))
            normalized.append(cells)
        if len(normalized) > 2000:
            normalized = normalized[:2000]
        header_rows = min(max(header_rows, 0), len(normalized))
        leading = round(font_size * 1.25, 2)
        max_page_lines = max(
            1, int((self._bottom_limit() - self.top - 2 * padding_y) / leading)
        )
        header_rgb = _hex_to_rgb(header_bg)
        header_text_rgb = _hex_to_rgb(header_color)
        alt_rgb = _hex_to_rgb(alternate_bg)
        grid_rgb = _hex_to_rgb(grid_color)
        white_rgb = (1.0, 1.0, 1.0)
        text_rgb = (0.0, 0.0, 0.0)

        layouts: List[Tuple[List[List[str]], float, bool, int]] = []
        for row_index, row in enumerate(normalized):
            is_header = row_index < header_rows
            cell_lines: List[List[str]] = []
            max_lines = 1
            for col_index in range(ncols):
                lines = _wrap_text(
                    row[col_index],
                    font_size,
                    col_widths[col_index] - 2 * padding_x,
                    bold=is_header,
                )
                if len(lines) > max_page_lines:
                    lines = lines[:max_page_lines]
                cell_lines.append(lines)
                max_lines = max(max_lines, len(lines))
            row_height = max_lines * leading + 2 * padding_y
            layouts.append((cell_lines, row_height, is_header, row_index))

        def draw_row(layout: Tuple[List[List[str]], float, bool, int]) -> None:
            cell_lines, row_height, is_header, row_index = layout
            row_top = self._y
            page = self.pages[-1]
            if is_header:
                bg_rgb = header_rgb
            else:
                bg_rgb = alt_rgb if (row_index - header_rows) % 2 == 1 else white_rgb
            x = self.left
            for col_index in range(ncols):
                self._rect(page, x, row_top, col_widths[col_index], row_height,
                           fill=bg_rgb, stroke=grid_rgb, line_width=0.5)
                x += col_widths[col_index]
            x = self.left
            for col_index in range(ncols):
                lines = cell_lines[col_index]
                total_text_h = len(lines) * leading
                text_top = row_top + (row_height - total_text_h) / 2.0
                for line_index, line in enumerate(lines):
                    if not line:
                        continue
                    baseline = (
                        text_top
                        + line_index * leading
                        + self._baseline_offset(font_size, leading)
                    )
                    self._append_text(
                        page,
                        x + padding_x,
                        baseline,
                        line,
                        font_size,
                        header_text_rgb if is_header else text_rgb,
                        bold=is_header,
                    )
                x += col_widths[col_index]
            self._y = row_top + row_height

        for index, layout in enumerate(layouts):
            _, row_height, _, row_index = layout
            if self._y + row_height > self._bottom_limit() + 0.01:
                self._new_page()
                if repeat_header and header_rows and row_index >= header_rows:
                    for header_layout in layouts[:header_rows]:
                        if self._y + header_layout[1] <= self._bottom_limit() + 0.01:
                            draw_row(header_layout)
            draw_row(layout)

    def _append_footer(self, page: _Page, page_number: int) -> None:
        if self.footer_text is None:
            return
        rgb = _hex_to_rgb("#94a3b8")
        size = 7.0
        baseline_from_top = self.height - 1.5 * CM
        self._append_text(page, self.left, baseline_from_top, self.footer_text, size, rgb, False)
        label = f"Page {page_number}"
        label_x = self.width - self.right - _text_width(label, size, False)
        self._append_text(page, label_x, baseline_from_top, label, size, rgb, False)

    def to_bytes(self) -> bytes:
        for page_number, page in enumerate(self.pages, start=1):
            self._append_footer(page, page_number)

        objects = {}
        objects[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[3] = (
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >>"
        )
        objects[4] = (
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
            b"/Encoding /WinAnsiEncoding >>"
        )
        next_id = 5
        page_ids: List[int] = []
        for page in self.pages:
            page_id = next_id
            content_id = next_id + 1
            next_id += 2
            page_ids.append(page_id)
            media_box = f"[0 0 {self.width:.2f} {self.height:.2f}]"
            objects[page_id] = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox {media_box} "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            content = b"\n".join(page.ops)
            objects[content_id] = (
                b"<< /Length " + str(len(content)).encode("ascii") + b" >>\nstream\n"
                + content + b"\nendstream"
            )
        kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
        objects[2] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode("ascii")
        info_id = next_id
        title_part = f" /Title {_pdf_literal(self.title).decode('latin-1')}" if self.title else ""
        objects[info_id] = (
            f"<< /Producer (Aegis Kraken PDF Writer){title_part} >>".encode("latin-1")
        )

        total_objects = next_id
        output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0] * (total_objects + 1)
        for obj_id in range(1, total_objects + 1):
            offsets[obj_id] = len(output)
            output.extend(f"{obj_id} 0 obj\n".encode("ascii"))
            output.extend(objects[obj_id])
            output.extend(b"\nendobj\n")
        xref_offset = len(output)
        output.extend(f"xref\n0 {total_objects + 1}\n".encode("ascii"))
        output.extend(b"0000000000 65535 f \n")
        for obj_id in range(1, total_objects + 1):
            output.extend(f"{offsets[obj_id]:010d} 00000 n \n".encode("ascii"))
        output.extend(
            f"trailer\n<< /Size {total_objects + 1} /Root 1 0 R /Info {info_id} 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
        )
        return bytes(output)
