"""Calm, professional colour system for the hub.

Muted slate surfaces with soft teal, steel-blue, sage and sand accents. Nothing
here is neon: every colour keeps a low saturation so the screen stays easy on
the eyes during long sessions. Colours are 24-bit hex (Windows Terminal and
VS Code render them; Rich downgrades them automatically elsewhere).

Ramps run from a cool slate-blue (idle) through teal and sage to sand and a soft
terracotta (hot), so a bar or chart reads as a gradient without any bright hue.
"""

from __future__ import annotations

from rich.text import Text

# ---- surfaces and text ------------------------------------------------------
BG = "#10151b"          # screen
PANEL = "#151c24"       # panel body
PANEL_HI = "#1a232d"    # header strip inside a panel
BORDER = "#2b3947"      # panel border
BORDER_HI = "#3d5266"   # focused / title border
TEXT = "#c3cdd8"        # primary text
DIM = "#7d8b99"         # secondary text
FAINT = "#4a5866"       # tracks, grid, idle lines

# ---- accents ----------------------------------------------------------------
TEAL = "#6fb7b0"
STEEL = "#7aa5cf"
SAGE = "#9bbf9b"
SAND = "#d3b676"
CLAY = "#cf8f6e"        # warning, soft orange
ROSE = "#c97b86"        # critical, soft red
LAV = "#a496c9"
SKY = "#8fc1d8"

OK = SAGE
WARN = SAND
BAD = ROSE
INFO = STEEL

# Cool to hot, muted.
HEAT = ["#41566b", "#4a6b80", "#53808f", "#5f9498", "#72a89e", "#8bb89c",
        "#a6c196", "#c3c58c", "#d3b676", "#d29c6b", "#cf8f6e", "#c97b86"]
# Slow loop used for the title shimmer and node glow (blues and teals only).
GLOW = ["#5b7a99", "#65889f", "#6fa0b0", "#78b5b4", "#86c0b2", "#78b5b4",
        "#6fa0b0", "#65889f"]
EDGE_LAN = ["#3f6f78", "#4a8088", "#58928f", "#4a8088"]
EDGE_NET = ["#5a5f86", "#68709a", "#7682ad", "#68709a"]
EDGE_VM = ["#6a8a6a", "#7aa07a", "#8cb28a", "#7aa07a"]

PROTO = {"TCP": STEEL, "UDP": SAGE, "ICMP": CLAY, "ARP": LAV, "IPv6": SKY, "OTHER": SAND}
APP = {"DNS": SAND, "HTTPS": STEEL, "HTTP": SKY, "QUIC": LAV, "mDNS": TEAL, "SSDP": CLAY,
       "NBNS": TEAL, "DHCP": SKY, "SSH": ROSE, "NTP": SKY, "RDP": ROSE, "SMB": CLAY}
SEV = {"critical": ROSE, "high": CLAY, "medium": SAND, "low": STEEL}

BLOCKS = " ▁▂▃▄▅▆▇█"


def hexrgb(h: str) -> tuple[int, int, int]:
    h = h.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def mix(a: str, b: str, t: float) -> str:
    """Blend two hex colours; t=0 gives a, t=1 gives b."""
    t = max(0.0, min(1.0, t))
    ra, ga, ba = hexrgb(a)
    rb, gb, bb = hexrgb(b)
    return "#{:02x}{:02x}{:02x}".format(int(ra + (rb - ra) * t), int(ga + (gb - ga) * t),
                                         int(ba + (bb - ba) * t))


def ramp_at(stops: list[str], t: float) -> str:
    """Smoothly interpolated colour on a ramp, t in [0, 1]."""
    t = max(0.0, min(1.0, t))
    pos = t * (len(stops) - 1)
    i = int(pos)
    if i >= len(stops) - 1:
        return stops[-1]
    return mix(stops[i], stops[i + 1], pos - i)


def fade(colour: str, t: float, towards: str | None = None) -> str:
    """Dim a colour towards the panel background (t=1 keeps it, t=0 hides it)."""
    return mix(towards, colour, t)
    towards = towards or PANEL


def gbar(value: float, maximum: float, width: int = 20, ramp: list[str] | None = None) -> Text:
    """Bar whose filled cells step through the ramp: cool at the start, warm at the end."""
    maximum = maximum or 1
    width = max(1, width)
    ramp = ramp or HEAT
    filled = int(round(max(0.0, min(1.0, value / maximum)) * width))
    out = Text()
    for i in range(filled):
        out.append("█", style=ramp_at(ramp, i / max(1, width - 1)))
    out.append("░" * (width - filled), style=FAINT)
    return out


def solid_bar(value: float, maximum: float, width: int, colour: str) -> Text:
    maximum = maximum or 1
    width = max(1, width)
    filled = int(round(max(0.0, min(1.0, value / maximum)) * width))
    out = Text()
    out.append("█" * filled, style=colour)
    out.append("░" * (width - filled), style=FAINT)
    return out


def load_colour(pct: float) -> str:
    """Gauge colour by load: sage below 60 %, sand to 85 %, rose above."""
    return SAGE if pct < 60 else SAND if pct < 85 else ROSE


def gradient_area(values: list[float], width: int, height: int,
                  ramp: list[str] | None = None, peak: float | None = None) -> Text:
    """Area chart: the base is cool, the top of each column is warm."""
    width = max(4, width)
    ramp = ramp or HEAT
    height = max(2, height)
    if not values:
        values = [0.0]
    if len(values) > width:
        step = len(values) / width
        values = [values[min(len(values) - 1, int(i * step))] for i in range(width)]
    values = [0.0] * (width - len(values)) + list(values)
    top = peak or max(values) or 1.0
    grid: list[list[tuple[str, str] | None]] = [[None] * width for _ in range(height)]
    for x, v in enumerate(values):
        col_h = min(1.0, v / top) * height
        full = int(col_h)
        frac = col_h - full
        for y in range(full):
            grid[height - 1 - y][x] = ("█", ramp_at(ramp, y / max(1, height - 1)))
        if full < height and frac > 0.08:
            grid[height - 1 - full][x] = (BLOCKS[min(8, max(1, int(frac * 8)))],
                                          ramp_at(ramp, full / max(1, height - 1)))
    out = Text()
    for r, row in enumerate(grid):
        for cell in row:
            out.append(" " if cell is None else cell[0], style=None if cell is None else cell[1])
        if r < height - 1:
            out.append("\n")
    return out


def sparkline(values: list[float], width: int, colour: str | None = None) -> Text:
    width = max(4, width)
    colour = colour or TEAL
    vals = list(values)[-width:]
    vals = [0.0] * (width - len(vals)) + vals
    peak = max(vals) or 1.0
    out = Text()
    for v in vals:
        out.append(BLOCKS[min(8, int(round(v / peak * 8)))] if v > 0 else "▁",
                   style=colour if v > 0 else FAINT)
    return out


def heat_strip(values: list[float], width: int, ramp: list[str] | None = None) -> Text:
    """One-row heat strip: each cell's colour follows its value on the ramp."""
    width = max(4, width)
    ramp = ramp or HEAT
    if not values:
        return Text("░" * width, style=FAINT)
    if len(values) > width:
        step = len(values) / width
        values = [sum(values[int(i * step): int((i + 1) * step)] or [0]) for i in range(width)]
    values = list(values) + [0] * (width - len(values))
    peak = max(values) or 1
    out = Text()
    for v in values:
        out.append("█" if v > 0 else "░", style=ramp_at(ramp, v / peak) if v > 0 else FAINT)
    return out


def shimmer(text: str, offset: int = 0, ramp: list[str] | None = None) -> Text:
    """Slowly moving blue-teal colour wash across text."""
    out = Text()
    ramp = ramp or GLOW
    n = len(ramp)
    for i, ch in enumerate(text):
        out.append(ch, style="bold " + ramp[(i // 2 + offset) % n])
    return out


# Upload chart: sage to sand, so it reads differently from the download chart.
UPLOAD = ["#44584f", "#587061", "#6f8b70", "#8da67a", "#b0b87c", "#d3b676"]


# ---------------------------------------------------------------- themes
# Each look of the hub picks a theme before it builds its screen. The classic
# theme is the set of values above; apply_theme() swaps the module's colours in
# place, and every drawing function reads them at call time.
_THEME_KEYS = ("BG", "PANEL", "PANEL_HI", "BORDER", "BORDER_HI", "TEXT", "DIM", "FAINT",
               "TEAL", "STEEL", "SAGE", "SAND", "CLAY", "ROSE", "LAV", "SKY",
               "HEAT", "GLOW", "EDGE_LAN", "EDGE_NET", "EDGE_VM", "UPLOAD")
THEMES = {"classic": {k: globals()[k] for k in _THEME_KEYS}}

# Dusk: deep navy with lavender, soft amber and sea-green accents. Same low
# saturation as classic, so it stays easy on the eyes.
THEMES["dusk"] = {
    "BG": "#0e111a", "PANEL": "#131826", "PANEL_HI": "#181e2f", "BORDER": "#283048",
    "BORDER_HI": "#3c4766", "TEXT": "#cdd2de", "DIM": "#8a91a6", "FAINT": "#485068",
    "TEAL": "#7dbdb5", "STEEL": "#8ea8d6", "SAGE": "#a2c39b", "SAND": "#dcb87a",
    "CLAY": "#d6977c", "ROSE": "#cf8590", "LAV": "#ae9ad4", "SKY": "#94c4dc",
    "HEAT": ["#3b4066", "#4a5080", "#5b6299", "#6f74ad", "#8781bb", "#a08ac0",
             "#b995bb", "#cfa2ab", "#dcb091", "#dcb87a", "#d6977c", "#cf8590"],
    "GLOW": ["#7a78ad", "#8686b8", "#9a94c4", "#ae9ad4", "#bba5d8", "#ae9ad4", "#9a94c4", "#8686b8"],
    "EDGE_LAN": ["#5a5f8a", "#6a6f9c", "#7c80b0", "#6a6f9c"],
    "EDGE_NET": ["#8a7457", "#9c8461", "#b0966c", "#9c8461"],
    "EDGE_VM": ["#5f8a83", "#6e9e96", "#7fb2a8", "#6e9e96"],
    "UPLOAD": ["#33505a", "#3f6670", "#4f7d84", "#629497", "#78aaa8", "#8fbfb6"],
}


def apply_theme(name: str) -> None:
    """Switch every colour in this module to the named theme."""
    g = globals()
    for k, v in THEMES[name].items():
        g[k] = v
    g["OK"], g["WARN"], g["BAD"], g["INFO"] = g["SAGE"], g["SAND"], g["ROSE"], g["STEEL"]
    g["PROTO"] = {"TCP": g["STEEL"], "UDP": g["SAGE"], "ICMP": g["CLAY"], "ARP": g["LAV"],
                  "IPv6": g["SKY"], "OTHER": g["SAND"]}
    g["APP"] = {"DNS": g["SAND"], "HTTPS": g["STEEL"], "HTTP": g["SKY"], "QUIC": g["LAV"],
                "mDNS": g["TEAL"], "SSDP": g["CLAY"], "NBNS": g["TEAL"], "DHCP": g["SKY"],
                "SSH": g["ROSE"], "NTP": g["SKY"], "RDP": g["ROSE"], "SMB": g["CLAY"]}
    g["SEV"] = {"critical": g["ROSE"], "high": g["CLAY"], "medium": g["SAND"], "low": g["STEEL"]}
