"""HomeSIEM overview. Standalone execution is always an offline, fixed demo."""
from datetime import datetime

from rich.text import Text
from textual.app import App
from textual.containers import VerticalScroll
from textual.widgets import Static

BASE = "#09121f"
PANEL = "#101f31"
RULE = "#254057"
WHITE = "#edf5ff"
GRAY = "#99b2c9"
MINT = "#58ebc1"
BLUE = "#76baff"
GOLD = "#ffca77"
RED = "#ff8783"
LILAC = "#c6adff"
LEVEL = {"critical": RED, "high": GOLD, "medium": LILAC, "low": BLUE, "acked": MINT}


def fixture():
    """A made-up training shift. No imports from the private collector."""
    history = [2, 5, 3, 4, 6, 3, 1, 2, 4, 7, 11, 8, 5, 3, 6, 4, 7, 10, 16, 12, 7, 4, 6, 3]
    events = [
        ("18:54", "high", "Unrecognized sign-in", "Sample A"),
        ("18:48", "medium", "Policy change detected", "Sample C"),
        ("18:32", "acked", "New device reviewed", "Sample B"),
        ("18:05", "low", "Session expired", "Sample A"),
        ("17:42", "medium", "File permission change", "Sample D"),
        ("17:01", "acked", "Service restart reviewed", "Sample B"),
    ]
    return dict(clock="19:00", history=history,
                counts=dict(critical=0, high=2, medium=6, low=14, acked=sum(history)-22),
                devices=[("Sample A", True, 9), ("Sample B", True, 6),
                         ("Sample C", False, 4), ("Sample D", True, 3)],
                cpu=24, memory=57, disk=36, events=events)


def ink(value, color=WHITE, strong=False):
    return Text(" ".join(str(value).splitlines()), style=("bold " if strong else "") + color)


def fit(line, width, bg=PANEL):
    line = line.copy()
    line.truncate(width, overflow="ellipsis", pad=True)
    line.stylize_before("on " + bg)
    return line


def pair(left, right, width):
    return fit(left, max(0, width-right.cell_len)) + right


def meter(value, total, width, color):
    count = min(width, max(int(value > 0), round(width * value / max(total, 1))))
    return ink("━" * count, color) + ink("━" * (width-count), RULE)


def render(data, width, demo=True, paused=False):
    out = Text(no_wrap=True, overflow="crop")
    w = max(36, width) - 4
    def line(t=Text()):
        out.append_text(fit(ink("  ") + t, w+4, BASE))
        out.append("\n")

    def panel(title, note, size, rows):
        n = size - 4
        items = [Text(), pair(ink(title, WHITE, True), ink(note, GRAY), n),
                 ink("─"*n, RULE), *rows, Text()]
        return [fit(ink("  ")+fit(t, n), size) for t in items]

    def split(left, right):
        if w < 94:
            for row in left + [Text()] + right:
                line(row)
            return
        for a, b in zip(left, right, strict=True):
            line(a+ink("  ")+b)

    a = w if w < 94 else int((w-2)*.61)
    b = w if w < 94 else w-2-a
    counts = data["counts"]
    total = sum(counts.values())
    open_n = total-counts["acked"]
    devices = data["devices"]
    history = data["history"]
    mode = " DEMO / SYNTHETIC DATA " if demo else " LOCAL / PRIVATE "
    title = ink(">_ ", MINT) + ink("HomeSIEM", WHITE, True)
    if w >= 72:
        title += ink("   /   Operations overview", GRAY)
    badge = Text(mode, style="bold "+BASE+" on "+(MINT if demo else GOLD))
    if w >= 54:
        badge = Text.assemble(badge, ink("   "+data["clock"], WHITE, True))
    line()
    if w < 42:
        line(title)
        line(badge)
    else:
        line(fit(title,w-badge.cell_len,BASE)+badge)
    line()
    metrics = [("EVENTS / 24H", total, BLUE), ("OPEN", open_n, GOLD),
               ("ACKNOWLEDGED", counts["acked"], MINT), ("DEVICES", len(devices), LILAC)]
    cols = 4 if w >= 84 else 2
    slot = (w - 2*(cols-1))//cols
    for i in range(0, 4, cols):
        cards = []
        for j,(label,number,color) in enumerate(metrics[i:i+cols]):
            size = slot if j < cols-1 else w-(slot+2)*(cols-1)
            cards.append([fit(ink("▌",color)+t, size) for t in
                          [Text(), ink("  "+label, GRAY), ink("  "+str(number), color, True), Text()]])
        for row in zip(*cards):
            line(Text("  ").join(row))
    line()
    n = a-4
    sample_count = min(len(history), n//2)
    values = history[-sample_count:]
    peak = max(max(values),1)
    chart = []
    for level in range(6,0,-1):
        t = Text()
        for i, value in enumerate(values):
            height = max(0,min(8,round(48*value/peak)-(level-1)*8))
            ch = " ▁▂▃▄▅▆▇█"[height]
            span = (i+1)*n//sample_count - i*n//sample_count
            t += ink(ch*(span-1)+" ", MINT if value==peak else BLUE)
        chart.append(t)
    chart += [ink("─"*n,RULE),pair(ink(f"-{sample_count}h", GRAY),ink("now", GRAY), n)]
    breakdown = []
    for key, color in LEVEL.items():
        num = counts[key]
        breakdown.append(ink(f"{key.upper():<10}",color)+meter(num,total,b-21,color)+ink(f"{num:>7}",WHITE,True))
    breakdown += [Text(),ink("─"*(b-4),RULE),
                  pair(ink("Reviewed",GRAY),ink(f"{counts['acked']/total:.0%}" if total else "n/a",MINT,True), b-4)]
    split(panel("Event volume",f"peak {max(values)} / hr",a,chart),
          panel("Triage", "24h mix", b, breakdown))
    line()
    events = []
    for clock, level, rule, target in data["events"]:
        lead = ink(clock+"  ", GRAY)+ink(f"{level.upper():<10}",LEVEL.get(level,GRAY),True)
        if a >= 56:
            events.append(lead+fit(ink(rule),a-36)+fit(ink(target,GRAY),15))
        else:
            events.append(lead+ink(rule))
    if not events:
        events = [ink("No recent events available",GRAY)]
    events += [Text()]*(6-len(events))
    rows = []
    for alias,known,count in devices[:4]:
        rows.append(fit(ink(alias),b-22)+ink("KNOWN   " if known else "REVIEW  ",MINT if known else GOLD)+ink(f"{count:>7}",WHITE))
    if not rows:
        rows.append(ink("No device records", GRAY))
    rows += [Text()]*(4-len(rows))
    rows += [ink("─"*(b-4),RULE),ink(f"{sum(1 for d in devices if not d[1])} unrecognized", GOLD)]
    split(panel("Recent events","newest first",a, events),
          panel("Devices","top 4 / alerts",b, rows))
    line()
    health = []
    for key, color in [("cpu", MINT),("memory",BLUE),("disk",LILAC)]:
        v = data[key]
        size = (w-4)//3 if w >= 80 else w
        health.append(fit(ink(f"  {key.upper():<8}", GRAY)+meter(v,100,size-17,color)+ink(f"{v:>4.0f}%",color,True),size))
    if w >= 80:
        line(Text("  ").join(health))
    else:
        for stat in health:
            line(stat)
    line()
    line(ink("Q ",MINT,True)+ink("quit    ",GRAY)+ink("R ",MINT,True)+ink("refresh    ",GRAY)+
         ink("SPACE ",MINT,True)+ink("resume" if paused else "pause",GRAY))
    out.rstrip()
    return out


class Overview(App):
    CSS = "Screen, VerticalScroll, Static {background: #09121f;} Static {height: auto;}"
    BINDINGS = [("q","quit","Quit"),("r","refresh_data","Refresh"),("space","hold","Pause")]

    def __init__(self):
        super().__init__()
        self.held = False
        self.data = None

    def compose(self):
        with VerticalScroll():
            yield Static(id="overview", markup=False)

    def on_mount(self):
        self.action_refresh_data()

    def tick(self):
        if not self.held:
            self.action_refresh_data()

    def action_refresh_data(self):
        try:
            self.data = fixture()
        except (OSError, ValueError, KeyError):
            self.data = None
        self.draw()

    def action_hold(self):
        self.held = not self.held
        self.draw()

    def on_resize(self):
        if self.is_mounted:
            self.draw()

    def draw(self):
        box = self.query_one("#overview", Static)
        if self.data is None:
            box.update("HomeSIEM | Source unavailable. R retry / Q quit")
            return
        box.update(render(self.data, max(36,self.size.width-2), True, self.held))


if __name__ == "__main__":
    Overview().run()

