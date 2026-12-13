"""Terminal user interface: a live front-panel view of a switch.

    unifictl tui [DEVICE]

Uses only the standard library (curses).  Works with the service (polls the
control socket) and on demand (runs the controller in-process; devices keep
informing it while the TUI is open).
"""

from __future__ import annotations

import collections
import curses
import os
import threading
import time
import zlib

from .cli import APIError, ServiceBackend, fmt_bytes, fmt_dur

SPARK = "▁▂▃▄▅▆▇█"
MIN_W, MIN_H = 80, 24
DETAIL_W = 46


# ----------------------------------------------------------------------
# colours
# ----------------------------------------------------------------------
class C:
    """Colour pair attributes, filled in by init_colors()."""
    title = accent = dim = text = ok = warn = err = sel = border = 0
    g1000 = g100 = g10 = down = disabled = poe = led_blue = chassis = 0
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

    def pair(fg256, fg8, back=None, attr=0):
        n[0] += 1
        curses.init_pair(n[0], fg256 if rich else fg8, bg if back is None else back)
        return curses.color_pair(n[0]) | attr

    C.text = pair(252, curses.COLOR_WHITE)
    C.dim = pair(242, curses.COLOR_WHITE, attr=0 if rich else curses.A_DIM)
    C.accent = pair(45, curses.COLOR_CYAN, attr=curses.A_BOLD)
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
    C.title = pair(16 if rich else curses.COLOR_BLACK, curses.COLOR_BLACK,
                   back=39 if rich else curses.COLOR_CYAN, attr=curses.A_BOLD)
    C.sel = pair(16 if rich else curses.COLOR_BLACK, curses.COLOR_BLACK,
                 back=117 if rich else curses.COLOR_CYAN)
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


# ----------------------------------------------------------------------
# data
# ----------------------------------------------------------------------
class Model:
    def __init__(self):
        self.lock = threading.Lock()
        self.devices: list[dict] = []
        self.mac: str | None = None
        self.device: dict = {}
        self.ports: list[dict] = []
        self.events: list[dict] = []
        self.clients: list[dict] = []
        self.error = ""
        self.updated = 0.0
        # (mac, port) -> deque of (rx_bps, tx_bps); last byte counters per device
        self.history: dict[tuple, collections.deque] = {}
        self.rates: dict[tuple, tuple[float, float]] = {}
        self._last: dict[str, tuple[float, dict]] = {}

    def ingest_ports(self, mac: str, seen: float, ports: list[dict]) -> None:
        prev = self._last.get(mac)
        if prev and seen > prev[0]:
            dt = seen - prev[0]
            for p in ports:
                old = prev[1].get(p["port"])
                if not old or p.get("rx_bytes") is None or old[0] is None:
                    continue
                drx, dtx = p["rx_bytes"] - old[0], p["tx_bytes"] - old[1]
                if drx < 0 or dtx < 0:  # counters cleared
                    continue
                r = (drx * 8 / dt, dtx * 8 / dt)
                self.rates[(mac, p["port"])] = r
                self.history.setdefault((mac, p["port"]), collections.deque(maxlen=40)).append(r)
        if not prev or seen > prev[0]:
            self._last[mac] = (seen, {p["port"]: (p.get("rx_bytes"), p.get("tx_bytes")) for p in ports})


class Poller(threading.Thread):
    def __init__(self, be, model: Model, interval: float):
        super().__init__(daemon=True)
        self.be, self.m, self.interval = be, model, interval
        self.wake = threading.Event()
        self.stop = False
        self.kicked: set[str] = set()

    def run(self) -> None:
        while not self.stop:
            try:
                self.poll()
            except APIError as e:
                with self.m.lock:
                    self.m.error = str(e)
            except Exception as e:  # noqa: BLE001  keep the UI alive
                with self.m.lock:
                    self.m.error = f"{type(e).__name__}: {e}"
            self.wake.wait(self.interval)
            self.wake.clear()

    def poll(self) -> None:
        devs = [d for d in self.be.call("devices") if d["state"] == "adopted"] or self.be.call("devices")
        with self.m.lock:
            self.m.devices = devs
            if devs and self.m.mac not in [d["mac"] for d in devs]:
                self.m.mac = devs[0]["mac"]
            mac = self.m.mac
        if not mac:
            with self.m.lock:
                self.m.error, self.m.updated = "no devices known; adopt one with 'unifictl adopt'", time.time()
            return
        if self.be.mode == "on-demand" and mac not in self.kicked:
            # The in-process controller receives the device's regular informs
            # while the TUI is open; ask for one now so the screen fills fast.
            self.kicked.add(mac)
            try:
                self.be.call("kick", device=mac)
            except APIError:
                pass
        dev = self.be.call("device", device=mac)
        ports = self.be.call("ports", device=mac)
        events = self.be.call("events", limit=30, device=mac)
        clients = self.be.call("clients", device=mac, max_age=600)
        with self.m.lock:
            self.m.device, self.m.ports = dev, ports
            self.m.events = sorted(events, key=lambda e: e["id"], reverse=True)
            self.m.clients = clients
            self.m.ingest_ports(mac, dev.get("last_seen") or 0, ports)
            self.m.error, self.m.updated = "", time.time()


# ----------------------------------------------------------------------
# drawing helpers
# ----------------------------------------------------------------------
class Screen:
    def __init__(self, win):
        self.w = win

    @property
    def size(self) -> tuple[int, int]:
        return self.w.getmaxyx()

    def put(self, y: int, x: int, s: str, attr: int = 0, maxw: int | None = None) -> int:
        """Write clipped text; returns the x after it."""
        h, w = self.size
        if y < 0 or y >= h or x >= w:
            return x
        lim = w - x if maxw is None else min(maxw, w - x)
        s = s[:max(0, lim)]
        try:
            self.w.addstr(y, x, s, attr)
        except curses.error:
            pass  # writing the bottom-right cell raises after succeeding
        return x + len(s)

    def box(self, y: int, x: int, h: int, w: int, attr: int, title: str = "", heavy: bool = False) -> None:
        tl, tr, bl, br, hz, vt = ("╔", "╗", "╚", "╝", "═", "║") if heavy else ("╭", "╮", "╰", "╯", "─", "│")
        self.put(y, x, tl + hz * (w - 2) + tr, attr)
        for i in range(1, h - 1):
            self.put(y + i, x, vt, attr)
            self.put(y + i, x + w - 1, vt, attr)
        self.put(y + h - 1, x, bl + hz * (w - 2) + br, attr)
        if title:
            self.put(y, x + 2, f" {title} ", C.accent)

    def hbar(self, y: int, x: int, width: int, frac: float, attr: int) -> None:
        frac = max(0.0, min(1.0, frac))
        full = int(frac * width)
        self.put(y, x, "█" * full, attr)
        self.put(y, x + full, "░" * (width - full), C.dim)


def sparkline(vals: list[float], width: int) -> str:
    vals = vals[-width:]
    if not vals:
        return ""
    top = max(vals) or 1
    return "".join(SPARK[min(len(SPARK) - 1, int(v / top * (len(SPARK) - 1) + (0.5 if v else 0)))] for v in vals)


# ----------------------------------------------------------------------
# the UI
# ----------------------------------------------------------------------
class TUI:
    def __init__(self, win, be, settings, model: Model, poller: Poller):
        self.s = Screen(win)
        self.win, self.be, self.settings, self.m, self.poller = win, be, settings, model, poller
        self.sel = 0
        self.frame = 0
        self.status = ("", 0, 0.0)  # text, attr, time
        self.confirm: tuple[str, callable] | None = None
        self.show_detail = False
        self.show_help = False
        self.busy = 0

    # -- actions --------------------------------------------------------
    def say(self, text: str, attr: int = 0) -> None:
        self.status = (text, attr or C.text, time.time())

    def action(self, label: str, method: str, **params) -> None:
        mac = self.m.mac
        if not mac:
            return

        def work():
            self.busy += 1
            be = ServiceBackend(self.settings.socket) if self.be.mode == "service" else self.be
            try:
                self.say(f"{label}: sending...", C.warn)
                be.call(method, device=mac, **params)
                r = be.call("wait", device=mac, timeout=60, kick=True)
                if r.get("ok"):
                    self.say(f"{label}: done", C.ok)
                else:
                    self.say(f"{label}: queued ({r.get('status')})", C.warn)
            except (APIError, OSError) as e:
                self.say(f"{label}: {e}", C.err)
            finally:
                if be is not self.be:
                    be.close()
                self.busy -= 1
                self.poller.wake.set()
        threading.Thread(target=work, daemon=True).start()

    def selected_port(self) -> dict | None:
        ports = self.m.ports
        if not ports:
            return None
        self.sel = max(0, min(self.sel, len(ports) - 1))
        return ports[self.sel]

    def key(self, ch: int) -> bool:
        """Handle a key; returns False to quit."""
        if self.confirm:
            prompt, fn = self.confirm
            self.confirm = None
            if ch in (ord("y"), ord("Y")):
                fn()
            else:
                self.say("cancelled", C.dim)
            return True
        if self.show_help:
            self.show_help = False
            return True
        n = len(self.m.ports)
        p = self.selected_port()
        if ch in (ord("q"), ord("Q"), 27):
            if self.show_detail and ch == 27:
                self.show_detail = False
                return True
            return False
        elif ch in (curses.KEY_RIGHT, curses.KEY_DOWN, ord("j"), 9) and n:
            self.sel = (self.sel + 1) % n
        elif ch in (curses.KEY_LEFT, curses.KEY_UP, ord("k"), curses.KEY_BTAB) and n:
            self.sel = (self.sel - 1) % n
        elif ch in (curses.KEY_HOME, ord("g")):
            self.sel = 0
        elif ch in (curses.KEY_END, ord("G")) and n:
            self.sel = n - 1
        elif ord("1") <= ch <= ord("9"):
            idx = [i for i, q in enumerate(self.m.ports) if q["port"] == ch - ord("0")]
            if idx:
                self.sel = idx[0]
        elif ch in (ord("]"), ord("["), ord("d")):
            macs = [d["mac"] for d in self.m.devices]
            if len(macs) > 1 and self.m.mac in macs:
                step = -1 if ch == ord("[") else 1
                with self.m.lock:
                    self.m.mac = macs[(macs.index(self.m.mac) + step) % len(macs)]
                    self.m.ports, self.m.device, self.m.events, self.m.clients = [], {}, [], []
                self.sel = 0
                self.poller.wake.set()
        elif ch in (ord("r"), curses.KEY_F5):
            self.say("refreshing...", C.dim)
            if self.be.mode == "on-demand" and self.m.mac:
                self.poller.kicked.discard(self.m.mac)
            self.poller.wake.set()
        elif ch in (10, 13, curses.KEY_ENTER, ord(" ")):
            self.show_detail = not self.show_detail
        elif ch == ord("L"):
            on = not self.m.device.get("locating")
            self.action("locate " + ("on" if on else "off"), "locate", on=on)
        elif ch == ord("p") and p:
            if not p.get("poe_capable"):
                self.say(f"port {p['port']} has no PoE", C.warn)
            else:
                self.confirm = (f"Power-cycle PoE on port {p['port']} ({p['name']})? [y/N]",
                                lambda port=p["port"]: self.action(f"power-cycle port {port}",
                                                                   "power_cycle", port=port))
        elif ch == ord("c") and p:
            self.action(f"clear counters port {p['port']}", "clear_counters", port=p["port"])
        elif ch == ord("?"):
            self.show_help = True
        elif ch == curses.KEY_RESIZE:
            curses.update_lines_cols()
        return True

    # -- drawing --------------------------------------------------------
    def draw(self) -> None:
        self.frame += 1
        self.win.erase()
        h, w = self.s.size
        if h < MIN_H or w < MIN_W:
            self.s.put(0, 0, f"unifi-native needs at least {MIN_W}x{MIN_H} (now {w}x{h})", C.warn)
            self.s.put(1, 0, "enlarge the terminal, or press q to quit", C.dim)
            self.win.noutrefresh()
            curses.doupdate()
            return
        with self.m.lock:
            self._draw(h, w)
        self.win.noutrefresh()
        curses.doupdate()

    def _draw(self, h: int, w: int) -> None:
        d = self.m.device
        self.draw_title(w)
        y = 1
        if not d:
            msg = self.m.error or "connecting..."
            self.s.put(3, 2, msg, C.err if self.m.error else C.dim)
            self.draw_footer(h, w)
            return
        self.draw_devline(y, w, d)
        y += 1
        y = self.draw_chassis(y, w, d) + 1
        wide = w >= 150
        table_w = w - DETAIL_W - 1 if wide else w
        table_h = len(self.m.ports) + 1
        self.draw_table(y, 0, table_w, table_h)
        p = self.selected_port()
        if wide:
            dh = max(table_h, 15)
            self.draw_detail(y, table_w + 1, DETAIL_W, min(dh, h - y - 1), p)
            y += max(table_h, min(dh, h - y - 1)) + 0
        else:
            y += table_h
            if not self.show_detail and h - 1 - y >= 18:
                self.draw_detail(y, 0, w, 9, p, two_col=True)
                y += 9
        if h - 1 - y >= 3:
            self.draw_events(y, 0, w, h - 1 - y)
        if self.show_detail and not wide:
            bh = min(18, h - 4)
            self.draw_detail((h - bh) // 2, (w - DETAIL_W) // 2, DETAIL_W, bh, p, overlay=True)
        if self.show_help:
            self.draw_help(h, w)
        self.draw_footer(h, w)

    def draw_title(self, w: int) -> None:
        mode = self.be.mode
        n = len(self.m.devices)
        left = f" ◆ unifi-native │ {mode} mode │ {n} device{'s' if n != 1 else ''} "
        right = time.strftime(" %H:%M:%S ")
        self.s.put(0, 0, left.ljust(w - len(right)) + right, C.title)

    def draw_devline(self, y: int, w: int, d: dict) -> None:
        x = self.s.put(y, 1, d.get("name") or d["mac"], C.accent)
        model = d.get("model_display") or d.get("model") or ""
        if model and model != d.get("name"):
            x = self.s.put(y, x + 1, model, C.text)
        x = self.s.put(y, x + 2, d.get("ip") or "-", C.text)
        x = self.s.put(y, x + 2, "fw " + (d.get("version") or "?"), C.dim)
        if d.get("online"):
            x = self.s.put(y, x + 2, "● online", C.ok)
            x = self.s.put(y, x + 1, "up " + fmt_dur(d.get("uptime")), C.dim)
        else:
            x = self.s.put(y, x + 2, "● offline", C.err)
        if d.get("provision_error"):
            x = self.s.put(y, x + 2, "✕ provisioning failed", C.err)
        elif d.get("in_sync") is False:
            x = self.s.put(y, x + 2, "⟳ applying config", C.warn)
        elif d.get("in_sync"):
            x = self.s.put(y, x + 2, "✓ in sync", C.ok)
        if d.get("locating"):
            x = self.s.put(y, x + 2, "◎ locating", C.led_blue if self.frame // 3 % 2 else C.text)
        for label, val in (("cpu", d.get("cpu")), ("mem", d.get("mem"))):
            if val is None or x + 16 > w:
                continue
            f = float(val)
            x = self.s.put(y, x + 2, label + " ", C.dim)
            self.s.hbar(y, x, 6, f / 100, C.ok if f < 70 else C.warn if f < 90 else C.err)
            x = self.s.put(y, x + 6, f" {f:.0f}%", C.text)

    def draw_chassis(self, y: int, w: int, d: dict) -> int:
        ports = self.m.ports
        n = max(1, len(ports))
        # widest layout that fits: roomy jacks, then narrow side panels and
        # jacks, then two rows of ports (odd on top, as on the hardware)
        for left_w, right_w, jack_w, rows in ((16, 16, 8, 1), (13, 15, 7, 1), (12, 14, 6, 1),
                                              (16, 16, 8, 2), (12, 14, 6, 2), (12, 14, 5, 2)):
            per_row = n if rows == 1 else (n + 1) // 2
            if per_row * jack_w <= w - 4 - left_w - right_w:
                break
        body_h = 7 * rows
        box_w = min(w - 2, left_w + per_row * jack_w + right_w + 4)
        x0 = 1
        self.s.box(y, x0, body_h + 2, box_w, C.chassis, heavy=True)
        # badge + status LED
        cy = y + 1
        name = d.get("name") or ""
        if len(name) > left_w - 3:
            name = name[:left_w - 4] + "…"
        self.s.put(cy + 1, x0 + 3, name, C.chassis | curses.A_BOLD)
        if not d.get("online"):
            led, la = "◉", C.err
        elif d.get("locating"):
            led, la = "◉", C.led_blue if self.frame // 2 % 2 else C.text
        elif d.get("in_sync") is False:
            led, la = "◉", C.led_blue if self.frame // 4 % 2 else C.dim
        else:
            led, la = "◉", C.led_blue
        self.s.put(cy + 3, x0 + 3, led, la)
        self.s.put(cy + 3, x0 + 5, "status", C.dim)
        model = d.get("model_display") or d.get("model") or ""
        label = d.get("ip") if model == d.get("name") else model
        if label and len(label) <= left_w - 3:  # never show a cut-off address
            self.s.put(cy + body_h - 2, x0 + 3, label, C.dim)
        # ports: single row in order; two rows odd on top, even below
        layout = []
        if rows == 1:
            layout = [(0, i, p) for i, p in enumerate(ports)]
        else:
            for i, p in enumerate(ports):
                layout.append((i % 2, i // 2, p))
        px0 = x0 + 2 + left_w
        sel = self.selected_port()
        for row, col, p in layout:
            self.draw_jack(cy + row * 7, px0 + col * jack_w, jack_w, p, p is sel)
        # PoE budget
        used = sum(float(p.get("poe_power") or 0) for p in ports if p.get("poe_enable"))
        budget = d.get("total_max_power")
        rx = px0 + per_row * jack_w + 1
        if any(p.get("poe_capable") for p in ports):
            self.s.put(cy + 1, rx, "ϟ PoE budget", C.poe)
            if budget:
                self.s.hbar(cy + 2, rx, 12, used / budget, C.poe if used / budget < 0.8 else C.err)
                self.s.put(cy + 3, rx, f"{used:.1f}/{budget:.0f} W", C.text)
            else:
                self.s.put(cy + 3, rx, f"{used:.1f} W", C.text)
        up = sum(1 for p in ports if p.get("up"))
        self.s.put(cy + 5, rx, f"{up}/{n} links up", C.text)
        # legend under the chassis
        ly = y + body_h + 2
        x = self.s.put(ly, 2, "● ", C.g1000)
        x = self.s.put(ly, x, "1G  ", C.dim)
        x = self.s.put(ly, x, "● ", C.g100)
        x = self.s.put(ly, x, "100M  ", C.dim)
        x = self.s.put(ly, x, "● ", C.g10)
        x = self.s.put(ly, x, "10M  ", C.dim)
        x = self.s.put(ly, x, "○ ", C.down)
        x = self.s.put(ly, x, "down  ", C.dim)
        x = self.s.put(ly, x, "✕ ", C.disabled)
        x = self.s.put(ly, x, "disabled  ", C.dim)
        x = self.s.put(ly, x, "ϟ ", C.poe)
        x = self.s.put(ly, x, "PoE on  ", C.dim)
        x = self.s.put(ly, x, "▲ ", C.accent)
        self.s.put(ly, x, "selected", C.dim)
        return ly

    def draw_jack(self, y: int, x: int, jw: int, p: dict, selected: bool) -> None:
        col = speed_color(p)
        frame = C.accent if selected else (C.disabled if p.get("enabled") is False else C.chassis)
        inner = jw - 4  # width inside the jack walls
        rate = self.m.rates.get((self.m.mac, p["port"]), (0, 0))
        active = p.get("up") and (rate[0] + rate[1]) > 2000
        # LEDs: link/speed on the left, activity blinking, PoE on the right
        link_led = ("●" if p.get("up") else "○") if p.get("enabled") is not False else "✕"
        led_attr = col
        if active and self.frame % 2:
            led_attr = C.text
        self.s.put(y, x + 1, link_led, led_attr)
        if p.get("poe_capable"):
            powered = p.get("poe_enable") and float(p.get("poe_power") or 0) > 0
            self.s.put(y, x + jw - 3, "ϟ" if powered else "·", C.poe if powered else C.down)
        # the jack
        self.s.put(y + 1, x, "┌" + "─" * (jw - 2) + "┐", frame)
        self.s.put(y + 2, x, "│", frame)
        if p.get("enabled") is False:
            pins = "╳" * (jw - 2)
        else:
            pins = " " + "▌" * inner + " " if inner > 0 else "▌" * (jw - 2)
        self.s.put(y + 2, x + 1, pins[:jw - 2], col)
        self.s.put(y + 2, x + jw - 1, "│", frame)
        notch = max(1, (jw - 2) // 3)
        side = (jw - 2 - notch) // 2
        self.s.put(y + 3, x, "└" + "─" * side + "┐" + " " * (jw - 4 - 2 * side) + "┌" + "─" * side + "┘"
                   if jw - 4 - 2 * side >= 0 else "└" + "─" * (jw - 2) + "┘", frame)
        self.s.put(y + 4, x + side + 1, "└" + "─" * (jw - 4 - 2 * side) + "┘", frame)
        num = str(p["port"])
        self.s.put(y + 5, x + (jw - 1 - len(num)) // 2, num, C.accent if selected else C.text)
        tag = "▲" if selected else ("U" if p.get("uplink") else
                                    f"L{p['lag']}" if p.get("lag") else
                                    "M" if "mirror<-" in (p.get("role") or "") else
                                    "X" if p.get("dot1x_mode") else "")
        if tag:
            self.s.put(y + 6, x + (jw - 1 - len(tag)) // 2, tag, C.accent if selected else C.dim)

    def vlan_chips(self, y: int, x: int, p: dict, width: int) -> int:
        """Native VLAN as a solid chip, tagged VLANs as outlined chips."""
        end = x + width
        vl = p.get("vlans") or {}
        nat = [v for v, m in vl.items() if m == "untagged"]
        tagged = sorted((v for v, m in vl.items() if m == "tagged"), key=int)
        if p.get("dot1x_mode") and p.get("dot1x_mode") != "force_authorized":
            pass
        if not vl:
            return self.s.put(y, x, "-", C.dim)
        for v in nat:
            x = self.s.put(y, x, f" {v} ", vlan_color(v) | curses.A_REVERSE, maxw=end - x)
        for v in tagged:
            if x + len(v) + 2 > end:
                x = self.s.put(y, x, "…", C.dim, maxw=end - x)
                break
            x = self.s.put(y, x + 1, v, vlan_color(v), maxw=end - x - 1)
        return x

    def draw_table(self, y: int, x: int, w: int, h: int) -> None:
        mode_w = max([len(p.get("role") or "") for p in self.m.ports] + [0])
        cols = [("#", 2, "r"), ("NAME", 12, "l"), ("LINK", 7, "l"), ("POE", 6, "l"), ("VLANS", 11, "l"),
                ("RX/s", 6, "r"), ("TX/s", 6, "r"), ("ACTIVITY", 10, "l"), ("MACS", 4, "r")]
        if mode_w:
            cols.append(("MODE", max(4, min(mode_w, 26)), "l"))
        need = sum(c[1] + 1 for c in cols) + 1
        for drop in ("MACS", "ACTIVITY", "MODE"):
            if need <= w:
                break
            if any(c[0] == drop for c in cols):
                need -= next(c[1] + 1 for c in cols if c[0] == drop)
                cols = [c for c in cols if c[0] != drop]
        extra = max(0, w - need - 1)
        grow = {}
        for name, cap in (("ACTIVITY", 26), ("NAME", 6), ("VLANS", 6), ("POE", 2), ("LINK", 2)):
            if extra and any(c[0] == name for c in cols):
                grow[name] = min(cap, extra)
                extra -= grow[name]
        cols = [(n, wd + grow.get(n, 0), a) for n, wd, a in cols]
        xs, cx = {}, x + 1
        for name, wd, align in cols:
            xs[name] = (cx, wd, align)
            self.s.put(y, cx, name.rjust(wd) if align == "r" else name, C.dim | curses.A_UNDERLINE)
            cx += wd + 1
        sel = self.selected_port()
        for i, p in enumerate(self.m.ports[:h - 1]):
            ry = y + 1 + i
            is_sel = p is sel
            base = C.sel if is_sel else C.text
            if is_sel:
                self.s.put(ry, x, " " * (cx - x), C.sel)
            rate = self.m.rates.get((self.m.mac, p["port"]))
            hist = [a + b for a, b in self.m.history.get((self.m.mac, p["port"]), [])]
            poe = "-"
            if p.get("poe_capable"):
                poe = p.get("poe_mode") or "?"
                if p.get("poe_enable") and float(p.get("poe_power") or 0) > 0:
                    poe = f"{float(p['poe_power']):.1f}W"
            cells = {
                "#": (str(p["port"]), base),
                "NAME": (p.get("name") or "", base),
                "LINK": (link_text(p) + (" ↑" if p.get("uplink") else ""), base if is_sel else speed_color(p)),
                "POE": (poe, base if is_sel or poe in ("-", "off") else C.poe if poe.endswith("W") else C.text),
                "RX/s": (fmt_rate(rate[0]) if rate and p.get("up") else "-", base),
                "TX/s": (fmt_rate(rate[1]) if rate and p.get("up") else "-", base),
                "MACS": (str(p.get("macs") or 0), base),
                "MODE": (p.get("role") or "", base if is_sel else C.warn),
            }
            for name, (cx0, wd, align) in xs.items():
                if name == "VLANS":
                    if is_sel:
                        vl = p.get("vlans") or {}
                        nat = ",".join(v for v, m in vl.items() if m == "untagged")
                        tg = ",".join(sorted((v for v, m in vl.items() if m == "tagged"), key=int))
                        self.s.put(ry, cx0, f"{nat}/{tg or '-'}"[:wd], C.sel)
                    else:
                        self.vlan_chips(ry, cx0, p, wd)
                    continue
                if name == "ACTIVITY":
                    self.s.put(ry, cx0, sparkline(hist, wd).rjust(wd) if p.get("up") else "·" * wd,
                               base if is_sel else (C.g1000 if p.get("up") else C.down))
                    continue
                text, attr = cells[name]
                text = text[:wd]
                self.s.put(ry, cx0, text.rjust(wd) if align == "r" else text, attr)

    def draw_detail(self, y: int, x: int, w: int, h: int, p: dict | None, two_col: bool = False,
                    overlay: bool = False) -> None:
        if overlay:
            for i in range(h):
                self.s.put(y + i, x, " " * w, C.text)
        title = f"port {p['port']} · {p.get('name')}" if p else "port"
        self.s.box(y, x, h, w, C.border, title=title)
        if not p:
            return
        rate = self.m.rates.get((self.m.mac, p["port"]))
        vl = p.get("vlans") or {}
        tagged = sorted((v for v, m in vl.items() if m == "tagged"), key=int)
        poe = "not supported"
        if p.get("poe_capable"):
            poe = p.get("poe_mode") or "?"
            if p.get("poe_enable") and float(p.get("poe_power") or 0) > 0:
                poe += f", delivering {float(p['poe_power']):.1f} W (class {p.get('poe_class')})"
        fields = [
            ("link", link_text(p) + (f"  {p.get('media')}" if p.get("media") else "")
             + ("  uplink" if p.get("uplink") else ""), speed_color(p)),
            ("stp", p.get("stp_state") or "-", C.text),
            ("poe", poe, C.poe if "delivering" in poe else C.text),
            ("native vlan", str(p.get("native_vlan") if p.get("native_vlan") is not None else "none"),
             vlan_color(p["native_vlan"]) if p.get("native_vlan") is not None else C.dim),
            ("tagged", ", ".join(tagged) or "none", C.text),
            ("traffic", (f"rx {fmt_rate(rate[0])}b/s  tx {fmt_rate(rate[1])}b/s" if rate and p.get("up")
                         else "-"), C.text),
            ("totals", f"rx {fmt_bytes(p.get('rx_bytes'))}  tx {fmt_bytes(p.get('tx_bytes'))}", C.text),
            ("errors", str((p.get("rx_errors") or 0) + (p.get("tx_errors") or 0)),
             C.err if (p.get("rx_errors") or 0) + (p.get("tx_errors") or 0) else C.text),
        ]
        if p.get("lag"):
            fields.append(("lag", f"lag{p['lag']} LACP " + ("active" if p.get("lacp_active") else "not negotiated"),
                           C.warn))
        if p.get("role") and "mirror" in p["role"]:
            fields.append(("mirror", p["role"], C.warn))
        if p.get("dot1x_mode"):
            fields.append(("802.1X", f"{p['dot1x_mode']} ({p.get('dot1x_status')})", C.warn))
        clients = [c for c in self.m.clients if c.get("port") == p["port"]]
        inner_w = w - 4
        if two_col:
            half = (inner_w - 2) // 2
            if clients:
                shown = ", ".join(f"{c['mac']} {c.get('ip') or ''}".strip() for c in clients[:3])
                fields.append(("clients", shown + (f" +{len(clients) - 3}" if len(clients) > 3 else ""), C.text))
            rows = h - 2
            for i, (k, v, a) in enumerate(fields[:2 * rows]):
                full = k == "clients"
                cx = x + 2 + (0 if full else (i % 2) * (half + 2))
                cy = y + 1 + (i // 2 if not full else (i + 1) // 2)
                self.s.put(cy, cx, f"{k:<12}", C.dim)
                self.s.put(cy, cx + 12, v, a, maxw=(inner_w if full else half) - 12)
            return
        cy = y + 1
        for k, v, a in fields:
            if cy >= y + h - 1:
                return
            self.s.put(cy, x + 2, f"{k:<12}", C.dim)
            self.s.put(cy, x + 14, v, a, maxw=inner_w - 12)
            cy += 1
        if cy < y + h - 2:
            self.s.put(cy, x + 2, f"clients ({len(clients)})", C.dim)
            cy += 1
            for c in clients[:max(0, y + h - 1 - cy)]:
                line = f"{c['mac']}  {c.get('ip') or ''}"
                self.s.put(cy, x + 4, line, C.text, maxw=inner_w - 2)
                if c.get("vlan") is not None:
                    self.s.put(cy, x + 4 + len(line) + 1, f"vlan {c['vlan']}", vlan_color(c["vlan"]),
                               maxw=max(0, inner_w - len(line) - 3))
                cy += 1

    def draw_events(self, y: int, x: int, w: int, h: int) -> None:
        self.s.box(y, x, h, w, C.border, title="events")
        colors = {"provisioned": C.ok, "online": C.ok, "adopted": C.ok, "offline": C.err,
                  "provision_failed": C.err, "provision_held": C.warn, "port_up": C.ok, "port_down": C.warn,
                  "config": C.accent, "command": C.text}
        for i, e in enumerate(self.m.events[:h - 2]):
            cy = y + 1 + i
            cx = self.s.put(cy, x + 2, time.strftime("%H:%M:%S", time.localtime(e["ts"])), C.dim)
            cx = self.s.put(cy, cx + 2, f"{e['kind']:<16}", colors.get(e["kind"], C.text))
            self.s.put(cy, cx + 1, e["message"], C.text, maxw=w - (cx - x) - 3)

    def draw_help(self, h: int, w: int) -> None:
        lines = [
            ("←/→ ↑/↓ Tab", "select a port"), ("1-9", "jump to a port"), ("Enter", "port details"),
            ("[ ]", "previous / next device"), ("L", "locate (flash LEDs) on/off"),
            ("p", "power-cycle PoE on the port"), ("c", "clear the port's counters"),
            ("r / F5", "refresh now"), ("q / Esc", "quit"),
        ]
        bw, bh = 50, len(lines) + 4
        by, bx = (h - bh) // 2, (w - bw) // 2
        for i in range(bh):
            self.s.put(by + i, bx, " " * bw, C.text)
        self.s.box(by, bx, bh, bw, C.accent, title="keys")
        for i, (k, v) in enumerate(lines):
            self.s.put(by + 2 + i, bx + 3, f"{k:<14}", C.accent)
            self.s.put(by + 2 + i, bx + 18, v, C.text)

    def draw_footer(self, h: int, w: int) -> None:
        y = h - 1
        if self.confirm:
            self.s.put(y, 0, " " + self.confirm[0].ljust(w - 1), C.title)
            return
        text, attr, t = self.status
        if self.m.error:
            text, attr, t = self.m.error, C.err, time.time()
        if not (text and time.time() - t < 8):
            text, attr = "", C.dim
            if self.m.updated:
                age = time.time() - (self.m.device.get("last_seen") or self.m.updated)
                text = f"data {age:.0f}s old"
        right = len(text) + 2 if text else 0
        keys = [("?", "help"), ("q", "quit"), ("←→", "port"), ("⏎", "details"), ("L", "locate"),
                ("p", "PoE cycle"), ("c", "clear"), ("r", "refresh")]
        x = 1
        for k, v in keys:
            if x + len(k) + len(v) + 5 > w - right:
                break
            x = self.s.put(y, x, f" {k} ", C.sel)
            x = self.s.put(y, x, f" {v} ", C.dim) + 1
        if text:
            self.s.put(y, w - len(text) - 2, text, attr)


def run(be, settings, device: str | None = None, interval: float = 2.0) -> int:
    model = Model()
    if device:
        model.mac = be.call("device", device=device)["mac"]
    poller = Poller(be, model, interval)
    poller.start()

    def main(win):
        curses.curs_set(0)
        init_colors()
        win.keypad(True)
        win.timeout(250)
        ui = TUI(win, be, settings, model, poller)
        while True:
            ui.draw()
            ch = win.getch()
            if ch == -1:
                continue
            if not ui.key(ch):
                break

    os.environ.setdefault("ESCDELAY", "25")  # Esc closes panels without a 1 s lag
    try:
        curses.wrapper(main)
    except KeyboardInterrupt:
        pass
    finally:
        poller.stop = True
        poller.wake.set()
    return 0
