"""The TUI application: tabs, overlays, actions, and the main loop."""

from __future__ import annotations

import curses
import os
import threading
import time

from ..cli import APIError, ServiceBackend, fmt_dur
from .common import C, Screen, init_colors
from .forms import TAB, BTAB, Message
from .model import Model, Poller
from .ports import PortsView
from .backups import BackupsView
from .clients import ClientsView, TopologyView
from .templates import TemplatesView
from .views import DevicesView, EventsView, SecurityView, SiteView, StatsView, SwitchView, VlansView

MIN_W, MIN_H = 80, 24
GLOBAL_HELP = [("Tab / Shift-Tab", "next / previous tab"), ("F1-F12", "jump to a tab: F1-F7 the whole "
               "network (Devices Map Clients Networks Templates Events Backups), F8-F12 the selected device (Ports "
               "VLANs Device Security Stats)"),
               ("[ ]", "previous / next device"),
               ("A", "the open alerts (counted in the top bar as '! N alerts · A'), from any tab: x acknowledges "
                     "the selected one, X all, ! back to the event log"), ("r", "refresh now"), ("?", "this help"),
               ("q", "quit"), ("Esc", "close a dialog")]


class TUI:
    def __init__(self, win, be, settings, model: Model, poller: Poller, on_device: bool = False):
        self.s = Screen(win)
        self.win, self.be, self.settings, self.m, self.poller = win, be, settings, model, poller
        self.frame = 0
        self.status = ("", 0, 0.0, False)  # text, attr, time, sticky
        self.overlay = None
        # the whole network first, then the selected device (a │ between them in the tab bar)
        self.views = [DevicesView(self), TopologyView(self), ClientsView(self), SiteView(self),
                      TemplatesView(self), EventsView(self), BackupsView(self),
                      PortsView(self), VlansView(self), SwitchView(self), SecurityView(self), StatsView(self)]
        self.device_tabs = 7          # index of the first per-device tab
        try:
            self.roles = {d["name"]: d["role"] for d in be.call("drivers")}
        except Exception:  # noqa: BLE001 - older service
            self.roles = {}
        self.tab = self.device_tabs if on_device else 0   # unicli tui DEVICE: start on its ports
        self.open_alerts = 0
        self._alerts_at = 0.0
        self.firmware: dict[str, dict] = {}   # mac -> the last firmware check's row (unicli firmware)

    @property
    def view(self):
        return self.views[self.tab]

    # -- open alerts, counted in the top bar ----------------------------
    def show_alerts(self) -> None:
        """A, from any tab: the open alerts (the Events tab's alert list)."""
        i = next(i for i, v in enumerate(self.views) if type(v) is EventsView)
        v = self.views[i]
        self.tab = i
        v.alerts_mode, v.sel, v.loaded_at = True, 0, 0


    def refresh_alerts(self) -> None:
        self._alerts_at = time.time()

        def work():
            try:
                self.open_alerts = len(self.call("alerts"))
            except Exception:  # noqa: BLE001 -- an older service: no badge
                self.open_alerts = 0
            try:
                self.firmware = {r["mac"]: r for r in self.call("firmware_status").get("devices", [])}
            except Exception:  # noqa: BLE001
                self.firmware = {}
        threading.Thread(target=work, daemon=True).start()

    # -- talking to the controller --------------------------------------
    def say(self, text: str, attr: int = 0, sticky: bool = False) -> None:
        self.status = (text, attr or C.text, time.time(), sticky)

    def call(self, method: str, **params):
        """A synchronous API call on its own connection (the poller keeps its own)."""
        if self.be.mode == "service":
            be = ServiceBackend(self.settings.socket)
            try:
                return be.call(method, **params)
            finally:
                be.close()
        return self.be.call(method, **params)

    def follow(self, label: str, mac: str, timeout: float = 180) -> None:
        """Report in the footer until the device has the change."""
        def work():
            self.say(f"{label}: applying...", C.warn, sticky=True)
            try:
                r = self.call("wait", device=mac, timeout=timeout, kick=True)
                if r.get("ok"):
                    self.say(f"{label}: applied ✓", C.ok)
                else:
                    self.say(f"{label}: still {r.get('status')}; the controller keeps trying", C.warn)
            except (APIError, OSError) as e:
                self.say(f"{label}: {e}", C.err)
            finally:
                self.poller.wake.set()
        threading.Thread(target=work, daemon=True).start()

    def change(self, label: str, method: str, **params) -> str | None:
        """Store a configuration change now (errors go back to the form),
        then follow its delivery in the background."""
        try:
            r = self.call(method, **params)
        except (APIError, OSError) as e:
            return str(e)
        self.follow(label, (r or {}).get("mac") or self.m.mac)
        self.poller.wake.set()
        return None

    def update_config(self, label: str, mutate) -> str | None:
        """Read-modify-write the whole desired configuration."""
        mac = self.m.mac
        try:
            cfg = self.call("get_config", device=mac)
            mutate(cfg)
        except (APIError, OSError, ValueError, KeyError, IndexError) as e:
            return str(e)
        return self.change(label, "set_config", device=mac, config=cfg)

    def command(self, label: str, method: str, follow: bool = True, **params) -> None:
        """A device command (locate, reboot, ...), run in the background."""
        mac = self.m.mac

        def work():
            self.say(f"{label}: sending...", C.warn, sticky=True)
            try:
                self.call(method, device=mac, **params)
            except (APIError, OSError) as e:
                self.say(f"{label}: {e}", C.err)
                return
            if follow:
                self.follow(label, mac, timeout=60)
            else:
                self.say(f"{label}: sent", C.ok)
                self.poller.wake.set()
        threading.Thread(target=work, daemon=True).start()

    def toggle_locate(self) -> None:
        on = not self.m.device.get("locating")
        self.command("locate " + ("on" if on else "off"), "locate", on=on)

    def select_device(self, mac: str) -> None:
        with self.m.lock:
            self.m.select(mac)
        for v in self.views:
            if hasattr(v, "sel") and not isinstance(v, DevicesView):
                v.sel = 0
        self.poller.wake.set()

    def goto(self, name: str) -> None:
        for i, v in enumerate(self.views):
            if v.name == name:
                self.tab = i

    # -- keys -----------------------------------------------------------
    def key(self, ch) -> bool:
        """Handle a key; returns False to quit."""
        if self.overlay is not None:
            self.overlay.key(ch)
            if self.overlay is not None and getattr(self.overlay, "closed", False):
                self.overlay = None
            return True
        if ch == curses.KEY_RESIZE:
            curses.update_lines_cols()
            return True
        with self.m.lock:
            handled = False if self.not_here() else self.view.key(ch)
        if handled:
            return True
        if ch in ("q", "Q"):
            return False
        if ch == TAB:
            self.tab = (self.tab + 1) % len(self.views)
        elif ch == BTAB:
            self.tab = (self.tab - 1) % len(self.views)
        elif isinstance(ch, int) and curses.KEY_F1 <= ch < curses.KEY_F1 + len(self.views):
            self.tab = ch - curses.KEY_F1
        elif ch in ("[", "]"):
            macs = [d["mac"] for d in self.m.devices]
            if len(macs) > 1:
                i = macs.index(self.m.mac) if self.m.mac in macs else 0
                self.select_device(macs[(i + (1 if ch == "]" else -1)) % len(macs)])
                self.say(f"now showing {self.m.mac}", C.accent)
            else:
                self.say("only one device to show; adopt more in the Devices tab", C.dim)
        elif ch == "A":
            self.show_alerts()
        elif ch == "r":
            self.say("refreshing...", C.dim)
            if self.be.mode == "on-demand" and self.m.mac:
                self.poller.kicked.discard(self.m.mac)
            self.poller.wake.set()
        elif ch == "?":
            lines = [(f"{k:<16} {v}", C.text) for k, v in GLOBAL_HELP]
            lines += [("", 0), (f"{self.view.name} tab", C.heading)]
            lines += [(f"{k:<16} {v}", C.text) for k, v in self.view.help]
            self.overlay = Message("keys", lines, width=70)
        return True

    # -- drawing --------------------------------------------------------
    def draw(self) -> None:
        self.frame += 1
        self.win.erase()
        h, w = self.s.size
        if h < MIN_H or w < MIN_W:
            self.s.put(0, 0, f"UniCLI needs at least {MIN_W}x{MIN_H} (now {w}x{h})", C.warn)
            self.s.put(1, 0, "enlarge the terminal, or press q to quit", C.dim)
        else:
            with self.m.lock:
                self.draw_tabs(w)
                self.draw_devline(1, w)
                if self.not_here():
                    role = {"ap": "access point"}.get(self.device_role() or "", self.device_role() or "")
                    self.s.put(3, 2, f"{self.view.name}: switch settings; this device is a"
                                     f"{'n' if role[:1] in 'aeiou' else ''} {role or 'device'} "
                                     f"({self.m.device.get('model_display') or ''}).", C.dim, maxw=w - 4)
                    self.s.put(4, 2, "Its VLANs come from the site networks: see the Networks tab (F4).", C.dim,
                               maxw=w - 4)
                else:
                    self.view.draw(2, h - 3, w)
                if self.overlay is not None:
                    self.overlay.draw(self.s)
                self.draw_footer(h, w)
        self.win.noutrefresh()
        curses.doupdate()

    def not_here(self) -> bool:
        """The current tab is for switches and the selected device is not one."""
        return bool(getattr(self.view, "switch_only", False) and self.device_role() not in (None, "switch"))

    def device_role(self) -> str | None:
        """switch, ap, router... of the selected device: per device, since one
        driver (UniFi) runs both switches and access points."""
        d = self.m.device or {}
        if not d.get("driver") and not d.get("role"):
            return None
        return d.get("kind") or d.get("role") or self.roles.get(d.get("driver"), "switch")

    def draw_tabs(self, w: int) -> None:
        self.s.put(0, 0, " " * w, C.tab)
        x = self.s.put(0, 0, " ◆ UniCLI ", C.title)
        if time.time() - self._alerts_at > 20:
            self.refresh_alerts()
        right = f" {self.be.mode} · {time.strftime('%H:%M:%S')} "
        badge = (f" ! {self.open_alerts} alert{'s' if self.open_alerts != 1 else ''} · A "
                 if self.open_alerts else "")
        room_right = len(right) + len(badge)
        labels = [f" {v.name} " for v in self.views]
        end = w - len(badge)   # the alert badge keeps its place
        x0 = x
        x = self._draw_tab_labels(labels, x0, end, self._first_tab(labels, x0, end))
        if x + room_right + 2 <= w:
            self.s.put(0, w - len(right), right, C.tab)
            if badge:
                self.s.put(0, w - room_right, badge, C.warn | curses.A_BOLD)
        elif badge:   # too narrow for the clock: the alerts still show
            self.s.put(0, w - len(badge), badge, C.warn | curses.A_BOLD)

    def _tab_layout(self, labels: list[str], x: int, end: int, first: int) -> tuple[list, bool]:
        """Where each tab goes when the bar starts at tab `first`: ([(i, x,
        separator before it)], more tabs to the right).  The one place that
        decides what fits: scrolling and drawing both use it."""
        out = []
        if first:
            x += 2                                   # "‹ "
        for i in range(first, len(labels)):
            sep = i == self.device_tabs and i != first
            need = (2 if sep else 0) + 1 + len(labels[i])
            last = i == len(labels) - 1
            if x + need > end - (0 if last else 2):  # room for " ›" unless it's the last tab
                return out, True
            out.append((i, x + (2 if sep else 0) + 1, sep))
            x += need
        return out, False

    def _first_tab(self, labels: list[str], x: int, end: int) -> int:
        """The first tab shown: the smallest scroll that shows the active one."""
        for first in range(0, self.tab + 1):
            shown, _ = self._tab_layout(labels, x, end, first)
            if any(i == self.tab for i, _, _ in shown):
                return first
        return self.tab

    def _draw_tab_labels(self, labels: list[str], x: int, end: int, first: int) -> int:
        shown, more = self._tab_layout(labels, x, end, first)
        if first:
            self.s.put(0, x + 1, "‹", C.tab)
        for i, tx, sep in shown:
            if sep:
                self.s.put(0, tx - 2, "│", C.tab)   # network-wide tabs │ the selected device's
            x = self.s.put(0, tx, labels[i], C.tab_active if i == self.tab else C.tab)
        if more:
            x = self.s.put(0, x + 1, "›", C.tab)
        return x

    def draw_devline(self, y: int, w: int) -> None:
        d = self.m.device
        if not d:
            msg = self.m.error or ("connecting..." if not self.m.updated else
                                   "no devices yet: open the Devices tab and press s to scan")
            self.s.put(y, 1, msg, C.err if self.m.error else C.dim)
            return
        x = self.s.put(y, 1, d.get("name") or d["mac"], C.accent)
        n = len(self.m.devices)
        if n > 1:
            idx = next((i for i, x2 in enumerate(self.m.devices) if x2["mac"] == d["mac"]), 0)
            x = self.s.put(y, x + 1, f"({idx + 1}/{n} [ ])", C.dim)
        model = d.get("model_display") or d.get("model") or ""
        if model and model != d.get("name"):
            x = self.s.put(y, x + 1, model, C.text)
        x = self.s.put(y, x + 2, d.get("ip") or "-", C.text)
        x = self.s.put(y, x + 2, "fw " + (d.get("version") or "?"), C.dim)
        if d.get("state") != "adopted":
            x = self.s.put(y, x + 2, d.get("state", "?"), C.warn)
        if d.get("online"):
            x = self.s.put(y, x + 2, "● online", C.ok)
            x = self.s.put(y, x + 1, "up " + fmt_dur(d.get("uptime")), C.dim)
        else:
            x = self.s.put(y, x + 2, "● offline", C.err)
        if d.get("provision_error"):
            x = self.s.put(y, x + 2, "✕ " + d["provision_error"][:40], C.err)
        elif d.get("in_sync") is False:
            x = self.s.put(y, x + 2, "⟳ applying", C.warn)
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

    def draw_footer(self, h: int, w: int) -> None:
        y = h - 1
        text, attr, t, sticky = self.status
        if self.m.error:
            text, attr, t, sticky = self.m.error, C.err, time.time(), False
        if not (text and (sticky or time.time() - t < 8)):
            text, attr = "", C.dim
            if self.m.updated and self.m.device:
                age = time.time() - (self.m.device.get("last_seen") or self.m.updated)
                text = f"data {age:.0f}s old"
        right = len(text) + 2 if text else 0
        keys = [("Tab", "tabs")] + list(self.view.hints) + [("?", "help"), ("q", "quit")]
        x = 1
        for k, v in keys:
            if x + len(k) + len(v) + 5 > w - right:
                break
            x = self.s.put(y, x, f" {k} ", C.sel)
            x = self.s.put(y, x, f" {v} ", C.dim) + 1
        if text:
            self.s.put(y, max(x, w - len(text) - 2), text, attr, maxw=w - x - 1)


def normalise(ch):
    """get_wch result -> printable str, or int for control/special keys."""
    if isinstance(ch, str):
        if len(ch) == 1 and (ord(ch) < 32 or ord(ch) == 127):
            return ord(ch)
        return ch
    return ch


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
        ui = TUI(win, be, settings, model, poller, on_device=bool(device))
        while True:
            ui.draw()
            try:
                ch = win.get_wch()
            except curses.error:
                continue  # timeout: redraw (clock, LEDs, fresh data)
            if not ui.key(normalise(ch)):
                break

    os.environ.setdefault("ESCDELAY", "25")  # Esc closes dialogs without a 1 s lag
    try:
        curses.wrapper(main)
    except KeyboardInterrupt:
        pass
    finally:
        poller.stop = True
        poller.wake.set()
    return 0
