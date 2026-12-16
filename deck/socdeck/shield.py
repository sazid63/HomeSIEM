"""A posture-reactive shield banner for the dashboard.

Drawn from Unicode block characters with a vertical ANSI-256 gradient, so it
reads as one solid glowing shield rather than ASCII art. The palette follows
the posture, and the caller passes `pulse` on every render: while ALERT the
shield flashes bright/dark red once per tick, so a breach is visible before
you read a single number.
"""

from __future__ import annotations

from rich.text import Text

# Ten rows, ten columns wide. Top and bottom use ▄/▀ for a soft edge.
SHIELD_ROWS = [
    " ▄▄▄▄▄▄▄▄ ",
    "▐████████▌",
    "▐████████▌",
    "▐████████▌",
    "▐████████▌",
    " ▐██████▌ ",
    "  ▐████▌  ",
    "   ▐██▌   ",
    "    ▌▐    ",
    "    ▀▀    ",
]

POSTURE_BASE = {
    "SECURE": "green",
    "WATCH": "yellow",
    "ALERT": "red",
}

# Vertical gradient, top row -> tip. pulse=True is the "bright" phase.
_GRADIENTS = {
    "SECURE": {
        True: [82, 78, 70, 62, 58, 48, 46, 38, 32, 24],
        False: [74, 66, 58, 50, 44, 40, 36, 30, 26, 22],
    },
    "WATCH": {
        True: [229, 226, 220, 216, 212, 206, 194, 184, 170, 154],
        False: [214, 206, 196, 186, 176, 166, 156, 146, 136, 126],
    },
    "ALERT": {
        True: [231, 196, 196, 160, 124, 88, 88, 88, 88, 88],
        False: [124, 88, 88, 88, 88, 88, 88, 88, 88, 88],
    },
}


def shield(posture: str, label: str = "HOME", pulse: bool = True) -> Text:
    """Render the shield. `posture` selects the palette; `pulse` the blink phase."""
    base = POSTURE_BASE.get(posture, "white")
    pal = _GRADIENTS.get(posture, _GRADIENTS["SECURE"])[pulse]
    t = Text()
    t.append(f" {label} ", style="bold")
    t.append(posture, style=f"bold {base}")
    for i, row in enumerate(SHIELD_ROWS):
        t.append("\n")
        t.append(row, style=f"color({pal[i]})")
    return t


def status_ring(states: dict[str, str]) -> Text:
    """Service pips: a filled dot when running, an empty one otherwise."""
    order = ["Sysmon64", "WinDefend", "Tailscale", "npcap", "Suricata"]
    labels = ["SYS", "DEF", "TS", "NP", "SUR"]
    t = Text()
    for key, lab in zip(order, labels):
        state = (states.get(key) or "").lower()
        ok = state.startswith("running")
        t.append(f" {lab} ", style="bold white on grey23")
        t.append("●" if ok else "○", style="green" if ok else "grey50")
        t.append(" ")
    return t
