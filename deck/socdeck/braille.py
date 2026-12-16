"""Braille-dot canvas for the hub's network spiderweb.

Each terminal cell is a 2x4 grid of sub-pixels (Unicode braille U+2800..U+28FF),
so a cell can carry eight dots and lines look smooth instead of blocky.
A terminal cell is roughly twice as tall as it is wide, which makes braille
sub-pixels square: a circle drawn in pixel space is a circle on screen.

Drawing is layered. A higher `layer` wins the colour of a cell, so live packet
pulses sit above the static edges, and node glyphs (overlays) sit above both.
"""

from __future__ import annotations

from rich.text import Text

# Dot bit for each (sub_row, sub_col) inside one braille cell.
_DOT_BITS = (
    (0x01, 0x08),
    (0x02, 0x10),
    (0x04, 0x20),
    (0x40, 0x80),
)


class BrailleCanvas:
    def __init__(self, cols: int, rows: int) -> None:
        self.cols = max(1, cols)
        self.rows = max(1, rows)
        self.px_w = self.cols * 2
        self.px_h = self.rows * 4
        self._bits = [[0] * self.cols for _ in range(self.rows)]
        self._style: list[list[str | None]] = [[None] * self.cols for _ in range(self.rows)]
        self._layer = [[-1] * self.cols for _ in range(self.rows)]
        self._overlay: dict[tuple[int, int], tuple[str, str]] = {}

    def clear(self) -> None:
        for r in range(self.rows):
            self._bits[r] = [0] * self.cols
            self._style[r] = [None] * self.cols
            self._layer[r] = [-1] * self.cols
        self._overlay.clear()

    def plot(self, x: int, y: int, style: str | None = None, layer: int = 0) -> None:
        """Light one sub-pixel at pixel coordinates (x, y)."""
        if not (0 <= x < self.px_w and 0 <= y < self.px_h):
            return
        c, r = x // 2, y // 4
        self._bits[r][c] |= _DOT_BITS[y % 4][x % 2]
        if style is not None and layer >= self._layer[r][c]:
            self._style[r][c] = style
            self._layer[r][c] = layer

    def line(self, x0: int, y0: int, x1: int, y1: int,
             style: str | None = None, layer: int = 0) -> None:
        """Bresenham line between two pixel points, inclusive."""
        dx, dy = abs(x1 - x0), -abs(y1 - y0)
        sx = 1 if x0 < x1 else -1
        sy = 1 if y0 < y1 else -1
        err = dx + dy
        x, y = x0, y0
        while True:
            self.plot(x, y, style, layer)
            if x == x1 and y == y1:
                break
            e2 = 2 * err
            if e2 >= dy:
                err += dy
                x += sx
            if e2 <= dx:
                err += dx
                y += sy

    def circle(self, cx: int, cy: int, radius: int, style: str | None = None,
               layer: int = 0) -> None:
        """Midpoint circle outline (used for the orbit rings)."""
        x, y, err = radius, 0, 1 - radius
        while x >= y:
            for px, py in ((x, y), (y, x), (-y, x), (-x, y),
                           (-x, -y), (-y, -x), (y, -x), (x, -y)):
                self.plot(cx + px, cy + py, style, layer)
            y += 1
            if err < 0:
                err += 2 * y + 1
            else:
                x -= 1
                err += 2 * (y - x) + 1

    def overlay(self, col: int, row: int, char: str, style: str) -> None:
        """Place a real character (node glyph, label) above the dot layer."""
        if 0 <= col < self.cols and 0 <= row < self.rows:
            self._overlay[(col, row)] = (char, style)

    def label(self, col: int, row: int, text: str, style: str, max_len: int = 12) -> None:
        for i, ch in enumerate(text[:max_len]):
            self.overlay(col + i, row, ch, style)

    def cell_of(self, x: int, y: int) -> tuple[int, int]:
        return x // 2, y // 4

    def render(self) -> Text:
        out = Text()
        for r in range(self.rows):
            for c in range(self.cols):
                ov = self._overlay.get((c, r))
                if ov is not None:
                    out.append(ov[0], style=ov[1])
                    continue
                bits = self._bits[r][c]
                if bits:
                    out.append(chr(0x2800 + bits), style=self._style[r][c] or "grey42")
                else:
                    out.append(" ")
            if r < self.rows - 1:
                out.append("\n")
        return out
