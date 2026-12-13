"""Colours, formatting and clipped drawing helpers shared by the TUI views."""

from __future__ import annotations

import curses
import zlib

SPARK = "▁▂▃▄▅▆▇█"


class C:
    """Colour pair attributes, filled in by init_colors()."""
    title = accent = dim = text = ok = warn = err = sel = border = 0
    g1000 = g100 = g10 = down = disabled = poe = led_blue = chassis = 0
    field = field_focus = heading = tab = tab_active = 0
    vlan: list[int] = []


def init_colors() -> None:
    curses.start_color()
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    rich = curses.COLORS >= 256
    n = [0]

    def pair(fg256, fg8, back=None, back8=None, attr=0):
        n[0] += 1
        b = bg if back is None else (back if rich else back8)
        curses.init_pair(n[0], fg256 if rich else fg8, b)
        return curses.color_pair(n[0]) | attr

    black = curses.COLOR_BLACK
    C.text = pair(252, curses.COLOR_WHITE)
    C.dim = pair(242, curses.COLOR_WHITE, attr=0 if rich else curses.A_DIM)
    C.accent = pair(45, curses.COLOR_CYAN, attr=curses.A_BOLD)
    C.heading = pair(45, curses.COLOR_CYAN, attr=curses.A_BOLD | curses.A_UNDERLINE)
    C.border = pair(31, curses.COLOR_BLUE)
    C.ok = pair(42, curses.COLOR_GREEN, attr=curses.A_BOLD)
    C.warn = pair(214, curses.COLOR_YELLOW, attr=curses.A_BOLD)
    C.err = pair(203, curses.COLOR_RED, attr=curses.A_BOLD)
    C.g1000 = pair(46, curses.COLOR_GREEN, attr=curses.A_BOLD)
    C.g100 = pair(214, curses.COLOR_YELLOW, attr=curses.A_BOLD)
    C.g10 = pair(208, curses.COLOR_RED)
    C.down = pair(240, curses.COLOR_WHITE, attr=0 if rich else curses.A_DIM)
    C.disabled = pair(196, curses.COLOR_RED, attr=curses.A_BOLD)
    C.poe = pair(226, curses.COLOR_YELLOW, attr=curses.A_BOLD)
    C.led_blue = pair(39, curses.COLOR_BLUE, attr=curses.A_BOLD)
    C.chassis = pair(250, curses.COLOR_WHITE)
    C.title = pair(16, black, back=39, back8=curses.COLOR_CYAN, attr=curses.A_BOLD)
    C.tab = pair(250, curses.COLOR_WHITE, back=24, back8=curses.COLOR_BLUE)
    C.tab_active = pair(16, black, back=45, back8=curses.COLOR_CYAN, attr=curses.A_BOLD)
    C.sel = pair(16, black, back=117, back8=curses.COLOR_CYAN)
    C.field = pair(255, curses.COLOR_WHITE, back=237, back8=curses.COLOR_BLUE)
    C.field_focus = pair(16, black, back=153, back8=curses.COLOR_CYAN, attr=curses.A_BOLD)
    palette = [(81, curses.COLOR_CYAN), (213, curses.COLOR_MAGENTA), (149, curses.COLOR_GREEN),
               (221, curses.COLOR_YELLOW), (147, curses.COLOR_BLUE), (209, curses.COLOR_RED),
               (115, curses.COLOR_CYAN), (183, curses.COLOR_MAGENTA)]
    C.vlan = [pair(a, b, attr=curses.A_BOLD) for a, b in palette]


def vlan_color(vid) -> int:
    if not C.vlan:
        return 0
    return C.vlan[0] if int(vid) == 1 else C.vlan[1 + zlib.crc32(str(vid).encode()) % (len(C.vlan) - 1)]


def speed_color(p: dict) -> int:
    if p.get("enabled") is False:
        return C.disabled
    if not p.get("up"):
        return C.down
    sp = p.get("speed") or 0
    return C.g1000 if sp >= 1000 else C.g100 if sp >= 100 else C.g10


def fmt_rate(bps: float | None) -> str:
    if bps is None:
        return "-"
    for unit, div in (("G", 1e9), ("M", 1e6), ("k", 1e3)):
        if bps >= div:
            return f"{bps / div:.1f}{unit}"
    return f"{bps:.0f}"


def link_text(p: dict) -> str:
    if p.get("enabled") is False:
        return "disabled"
    if not p.get("up"):
        return "down"
    sp = p.get("speed") or 0
    return (f"{sp // 1000}G" if sp >= 1000 else f"{sp}M") + ("" if p.get("full_duplex", True) else " half")


def sparkline(vals: list[float], width: int) -> str:
    vals = vals[-width:]
    if not vals:
        return ""
    top = max(vals) or 1
    return "".join(SPARK[min(len(SPARK) - 1, int(v / top * (len(SPARK) - 1) + (0.5 if v else 0)))] for v in vals)


def ports_text(ports) -> str:
    """[1,2,3,5,7,8] -> '1-3,5,7-8'"""
    ports = sorted({int(p) for p in ports})
    out, i = [], 0
    while i < len(ports):
        j = i
        while j + 1 < len(ports) and ports[j + 1] == ports[j] + 1:
            j += 1
        out.append(str(ports[i]) if i == j else f"{ports[i]}-{ports[j]}")
        i = j + 1
    return ",".join(out)


def parse_ports(text: str) -> list[int]:
    """'1-3, 5' -> [1, 2, 3, 5]; raises ValueError."""
    out = []
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        lo, _, hi = part.partition("-")
        lo_i, hi_i = int(lo), int(hi or lo)
        if hi_i < lo_i:
            raise ValueError(f"bad range {part}")
        out += range(lo_i, hi_i + 1)
    return sorted(set(out))


class Screen:
    def __init__(self, win):
        self.w = win

    @property
    def size(self) -> tuple[int, int]:
        return self.w.getmaxyx()

    def put(self, y: int, x: int, s: str, attr: int = 0, maxw: int | None = None) -> int:
        """Write clipped text; returns the x after it."""
        h, w = self.size
        if y < 0 or y >= h or x >= w or x < 0:
            return x
        lim = w - x if maxw is None else min(maxw, w - x)
        s = s[:max(0, lim)]
        try:
            self.w.addstr(y, x, s, attr)
        except curses.error:
            pass  # writing the bottom-right cell raises after succeeding
        return x + len(s)

    def fill(self, y: int, x: int, h: int, w: int, attr: int = 0) -> None:
        for i in range(h):
            self.put(y + i, x, " " * w, attr)

    def box(self, y: int, x: int, h: int, w: int, attr: int, title: str = "", heavy: bool = False,
            title_attr: int | None = None) -> None:
        tl, tr, bl, br, hz, vt = ("╔", "╗", "╚", "╝", "═", "║") if heavy else ("╭", "╮", "╰", "╯", "─", "│")
        self.put(y, x, tl + hz * (w - 2) + tr, attr)
        for i in range(1, h - 1):
            self.put(y + i, x, vt, attr)
            self.put(y + i, x + w - 1, vt, attr)
        self.put(y + h - 1, x, bl + hz * (w - 2) + br, attr)
        if title:
            self.put(y, x + 2, f" {title} ", C.accent if title_attr is None else title_attr, maxw=w - 4)

    def hbar(self, y: int, x: int, width: int, frac: float, attr: int) -> None:
        frac = max(0.0, min(1.0, frac))
        full = int(frac * width)
        self.put(y, x, "█" * full, attr)
        self.put(y, x + full, "░" * (width - full), C.dim)

    def popup(self, bh: int, bw: int, title: str, attr: int | None = None) -> tuple[int, int, int, int]:
        """Clear and frame a centred box; returns (y, x, h, w) clipped to the screen."""
        h, w = self.size
        bh, bw = min(bh, h - 2), min(bw, w - 2)
        y, x = max(1, (h - bh) // 2), max(1, (w - bw) // 2)
        self.fill(y, x, bh, bw, C.text)
        self.box(y, x, bh, bw, C.accent if attr is None else attr, title=title)
        return y, x, bh, bw
