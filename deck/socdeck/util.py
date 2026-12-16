"""Small formatting helpers shared by the hub, the map and the panels."""

from __future__ import annotations

import time
from pathlib import Path

from rich.text import Text

from . import palette as pl


def fmt_bytes(n: float) -> str:
    v = float(n)
    for unit in ("B", "kB", "MB", "GB"):
        if abs(v) < 1000:
            return f"{v:,.0f} {unit}" if unit == "B" else f"{v:,.1f} {unit}"
        v /= 1000
    return f"{v:,.1f} TB"


def fmt_rate(bps: float) -> str:
    return fmt_bytes(bps) + "/s"


def age_text(seconds: float | None) -> str:
    if seconds is None:
        return "never"
    s = int(seconds)
    if s < 90:
        return f"{s}s ago"
    if s < 5400:
        return f"{s // 60}m ago"
    return f"{s // 3600}h ago"


def file_age(path: Path) -> float | None:
    try:
        return time.time() - path.stat().st_mtime
    except OSError:
        return None


def pad(text: str, width: int) -> str:
    return (text[:width]).ljust(width)


def kv(label: str, value: str, colour: str | None = None, width: int = 11) -> Text:
    colour = colour or pl.TEXT
    t = Text()
    t.append(pad(label, width), style=pl.DIM)
    t.append(value, style=colour)
    return t


def gauge(label: str, pct: float, width: int, detail: str = "") -> Text:
    t = Text()
    t.append(pad(label, 6), style=pl.DIM)
    t.append_text(pl.solid_bar(pct, 100, width, pl.load_colour(pct)))
    t.append(f" {pct:4.0f}%", style=pl.TEXT)
    if detail:
        t.append(f"  {detail}", style=pl.DIM)
    return t


def pip(state: str) -> tuple[str, str]:
    """Glyph and colour for a component state."""
    return {"live": ("●", pl.OK), "warn": ("◐", pl.WARN), "down": ("○", pl.BAD),
            "off": ("○", pl.FAINT), "info": ("●", pl.INFO)}.get(state, ("○", pl.FAINT))


