"""Tiny terminal chart primitives.

Deliberately dependency-free: Unicode blocks in, Rich Text out. Textual ships
Rich, so nothing else is required and nothing breaks on a new Python version.
"""

from __future__ import annotations

from rich.text import Text

BLOCKS = " ▁▂▃▄▅▆▇█"


def sparkline(values: list[float], width: int = 0) -> str:
    if not values:
        return ""
    if width and len(values) > width:
        step = len(values) / width
        values = [values[min(len(values) - 1, int(i * step))] for i in range(width)]
    peak = max(values) or 1
    out = []
    for v in values:
        idx = int(round((v / peak) * (len(BLOCKS) - 1)))
        out.append(BLOCKS[max(0, min(len(BLOCKS) - 1, idx))])
    return "".join(out)


def bar(value: float, maximum: float, width: int = 20, fill: str = "█", empty: str = "░") -> Text:
    maximum = maximum or 1
    ratio = max(0.0, min(1.0, value / maximum))
    filled = int(round(ratio * width))
    t = Text()
    t.append(fill * filled)
    t.append(empty * (width - filled), style="dim")
    return t


def area_chart(
    values: list[float],
    width: int = 40,
    height: int = 6,
    colors: tuple[str, str] = ("cyan", "blue"),
) -> Text:
    """Simple filled area chart. One series, rendered bottom-up with blocks."""
    if not values:
        values = [0]
    if len(values) > width:
        step = len(values) / width
        values = [values[min(len(values) - 1, int(i * step))] for i in range(width)]
    values = values + [0] * (width - len(values))
    peak = max(values) or 1
    grid = [[" " for _ in range(width)] for _ in range(height)]
    for x, v in enumerate(values):
        col_h = (v / peak) * height
        full = int(col_h)
        frac = col_h - full
        for y in range(full):
            grid[height - 1 - y][x] = "█"
        if full < height and frac > 0.05:
            grid[height - 1 - full][x] = BLOCKS[min(7, max(1, int(frac * 8)))]

    out = Text()
    for y, row in enumerate(grid):
        shade = colors[0] if y < height // 2 else colors[1]
        out.append("".join(row) + "\n", style=shade)
    return out


def heat_row(values: list[int], width: int = 24) -> Text:
    """Compact activity heat strip: darker = busier."""
    if not values:
        return Text("")
    if len(values) > width:
        step = len(values) / width
        values = [sum(values[int(i * step) : int((i + 1) * step)]) for i in range(width)]
    peak = max(values) or 1
    shades = ["grey23", "grey30", "grey39", "yellow3", "orange3", "red3"]
    out = Text()
    for v in values:
        idx = int((v / peak) * (len(shades) - 1))
        out.append("█", style=shades[idx])
    return out
