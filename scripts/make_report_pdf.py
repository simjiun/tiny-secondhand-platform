#!/usr/bin/env python3
"""Render REPORT.md to a simple Korean-capable PDF using Pillow."""

from __future__ import annotations

import re
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "REPORT.md"
OUTPUT = ROOT / "dist" / "TinySecondhand_Report.pdf"

PAGE_W = 1240
PAGE_H = 1754
MARGIN_X = 92
MARGIN_Y = 86
LINE_GAP = 9
BG = (255, 255, 255)
TEXT = (26, 34, 31)
MUTED = (84, 99, 91)
PRIMARY = (29, 111, 95)
LINE = (216, 224, 218)

FONT_REGULAR_CANDIDATES = [
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
]
FONT_BOLD_CANDIDATES = [
    "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc",
    "/usr/share/fonts/truetype/noto/NotoSansCJK-Bold.ttc",
]


def font_path(candidates: list[str]) -> str:
    for candidate in candidates:
        if Path(candidate).exists():
            return candidate
    raise SystemExit("Noto Sans CJK font was not found.")


REGULAR_PATH = font_path(FONT_REGULAR_CANDIDATES)
BOLD_PATH = font_path(FONT_BOLD_CANDIDATES)

FONTS = {
    "title": ImageFont.truetype(BOLD_PATH, 42),
    "h1": ImageFont.truetype(BOLD_PATH, 31),
    "h2": ImageFont.truetype(BOLD_PATH, 24),
    "body": ImageFont.truetype(REGULAR_PATH, 20),
    "body_bold": ImageFont.truetype(BOLD_PATH, 20),
    "code": ImageFont.truetype("/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf", 18),
    "small": ImageFont.truetype(REGULAR_PATH, 16),
}


def text_width(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.ImageFont) -> int:
    if not text:
        return 0
    left, _top, right, _bottom = draw.textbbox((0, 0), text, font=font)
    return right - left


def line_height(font: ImageFont.ImageFont) -> int:
    left, top, right, bottom = ImageDraw.Draw(Image.new("RGB", (10, 10))).textbbox((0, 0), "가A", font=font)
    return bottom - top + LINE_GAP


def wrap_text(draw: ImageDraw.ImageDraw, text: str, font: ImageFont.ImageFont, max_width: int) -> list[str]:
    if not text:
        return [""]
    words = re.split(r"(\s+)", text)
    lines: list[str] = []
    current = ""
    for word in words:
        candidate = current + word
        if text_width(draw, candidate, font) <= max_width:
            current = candidate
            continue
        if current.strip():
            lines.append(current.rstrip())
            current = word.lstrip()
        while text_width(draw, current, font) > max_width and len(current) > 1:
            cut = len(current)
            while cut > 1 and text_width(draw, current[:cut], font) > max_width:
                cut -= 1
            lines.append(current[:cut])
            current = current[cut:]
    if current.strip():
        lines.append(current.rstrip())
    return lines or [""]


class Renderer:
    def __init__(self) -> None:
        self.pages: list[Image.Image] = []
        self.page = self.new_page()
        self.draw = ImageDraw.Draw(self.page)
        self.y = MARGIN_Y
        self.in_code = False

    def new_page(self) -> Image.Image:
        page = Image.new("RGB", (PAGE_W, PAGE_H), BG)
        draw = ImageDraw.Draw(page)
        draw.rectangle((0, 0, PAGE_W, 18), fill=PRIMARY)
        return page

    def finish_page(self) -> None:
        page_no = len(self.pages) + 1
        footer = f"Tiny Second-hand Shopping Platform Report · {page_no}"
        self.draw.text((MARGIN_X, PAGE_H - 56), footer, font=FONTS["small"], fill=MUTED)
        self.pages.append(self.page)
        self.page = self.new_page()
        self.draw = ImageDraw.Draw(self.page)
        self.y = MARGIN_Y

    def ensure_space(self, needed: int) -> None:
        if self.y + needed > PAGE_H - 90:
            self.finish_page()

    def add_gap(self, amount: int) -> None:
        self.y += amount

    def add_rule(self) -> None:
        self.ensure_space(22)
        self.draw.line((MARGIN_X, self.y, PAGE_W - MARGIN_X, self.y), fill=LINE, width=2)
        self.y += 22

    def draw_wrapped(
        self,
        text: str,
        font: ImageFont.ImageFont,
        fill: tuple[int, int, int] = TEXT,
        indent: int = 0,
        bullet: str | None = None,
    ) -> None:
        max_width = PAGE_W - MARGIN_X * 2 - indent
        bullet_width = 0
        if bullet:
            bullet_width = text_width(self.draw, bullet, font) + 10
            max_width -= bullet_width
        lines = wrap_text(self.draw, text, font, max_width)
        height = line_height(font)
        self.ensure_space(height * len(lines) + 4)
        x = MARGIN_X + indent
        for idx, line in enumerate(lines):
            if idx == 0 and bullet:
                self.draw.text((x, self.y), bullet, font=font, fill=fill)
            self.draw.text((x + (bullet_width if bullet else 0), self.y), line, font=font, fill=fill)
            self.y += height
        self.y += 2

    def render_line(self, raw: str) -> None:
        line = raw.rstrip()
        if line.startswith("```"):
            self.in_code = not self.in_code
            self.add_gap(7)
            return
        if self.in_code:
            self.draw_wrapped(line, FONTS["code"], fill=(35, 42, 39), indent=18)
            return
        if not line.strip():
            self.add_gap(10)
            return
        if line.startswith("# "):
            self.ensure_space(88)
            self.draw_wrapped(line[2:].strip(), FONTS["title"], fill=PRIMARY)
            self.add_rule()
            return
        if line.startswith("## "):
            self.ensure_space(58)
            self.add_gap(10)
            self.draw_wrapped(line[3:].strip(), FONTS["h1"], fill=TEXT)
            self.add_gap(4)
            return
        if line.startswith("### "):
            self.ensure_space(42)
            self.draw_wrapped(line[4:].strip(), FONTS["h2"], fill=PRIMARY)
            return
        if line.startswith("- "):
            self.draw_wrapped(line[2:].strip(), FONTS["body"], bullet="•")
            return
        if re.match(r"^\d+\. ", line):
            self.draw_wrapped(line, FONTS["body"])
            return
        self.draw_wrapped(line, FONTS["body"])

    def render(self, text: str) -> list[Image.Image]:
        for raw in text.splitlines():
            self.render_line(raw)
        self.finish_page()
        return self.pages


def main() -> int:
    if not SOURCE.exists():
        print(f"Missing source: {SOURCE}", file=sys.stderr)
        return 1
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    renderer = Renderer()
    pages = renderer.render(SOURCE.read_text(encoding="utf-8"))
    pages[0].save(OUTPUT, "PDF", resolution=160, save_all=True, append_images=pages[1:])
    print(OUTPUT)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
