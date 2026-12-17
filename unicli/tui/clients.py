"""Clients tab: every host on the site networks (the merged `unicli clients`
view), sortable and filterable, with actions on the selected host."""

from __future__ import annotations

import curses
import re
import threading
import time

from ..cli import _sort_hosts, fmt_ago
from .common import C
from .forms import ENTER, ESC, Confirm, Field, Form, Message, info
from .views import ListView

SORTS = ["ip", "name", "mac", "vendor", "vlan", "where", "dhcp", "seen"]
LINKS = [None, "wifi", "wired"]
RELOAD = 15  # seconds between reloads (each asks the routers for their leases)


def _vlan(h: dict) -> str:
    v = h.get("vlan")
    return "-" if v is None else "untag" if v == "0" else v


def _where(h: dict) -> str:
    w = h.get("where") or ("via " + ", ".join(h["seen_by"]) if h.get("seen_by") else "-")
    if h.get("link") == "wifi":
        extra = [h.get("ssid"), h.get("band"), f"{h['signal']}dBm" if h.get("signal") is not None else None]
        w += " " + " ".join(str(x) for x in extra if x)
    return w


def _dhcp(h: dict) -> str:
    if h.get("reserved"):
        return "reserved"
    return h.get("dhcp") or "-"


def matches(h: dict, text: str) -> bool:
    """Free-text filter over the visible fields (case-insensitive)."""
    t = text.lower()
    return any(t in str(h.get(k) or "").lower() for k in ("mac", "ip", "name", "vendor", "where", "ssid",
                                                         "network", "reserved", "mac_auth"))


HISTORY_TEXT = {"new": "first seen", "ip": "address", "moved": "moved", "network": "network", "name": "name",
                "online": "online", "offline": "offline"}


def history_line(e: dict) -> str:
    when = time.strftime("%m-%d %H:%M", time.localtime(e["ts"]))
    detail = f"{e['old']} → {e['new']}" if e.get("old") and e.get("new") else (e.get("new") or e.get("old") or "")
    return f"{when}  {HISTORY_TEXT.get(e['kind'], e['kind']):<10} {detail}"


class Picker:
    """A pick list: ↑↓ to choose, Enter to take it, Esc to cancel."""

    def __init__(self, title: str, items: list[tuple], on_pick, width: int = 56):
        self.title, self.items, self.on_pick, self.width = title, items, on_pick, width
        self.sel, self.closed = 0, False

    def key(self, ch) -> None:
        if ch == ESC:
            self.closed = True
        elif ch in (curses.KEY_DOWN, "j"):
            self.sel = min(len(self.items) - 1, self.sel + 1)
        elif ch in (curses.KEY_UP, "k"):
            self.sel = max(0, self.sel - 1)
        elif ch in ENTER and self.items:
            self.closed = True
            self.on_pick(self.items[self.sel][0])

    def draw(self, s) -> None:
        h, _ = s.size
        rows = max(1, min(len(self.items), h - 8))
        y, x, bh, bw = s.popup(rows + 4, self.width, self.title)
        top = max(0, min(self.sel - rows // 2, len(self.items) - rows))
        for i, (_, label) in enumerate(self.items[top:top + rows]):
            sel = top + i == self.sel
            s.put(y + 1 + i, x + 1, (" ▸ " if sel else "   ") + label.ljust(bw - 6), C.sel if sel else C.text,
                  maxw=bw - 2)
        s.put(y + bh - 1, x + bw - 26, " ⏎ choose  esc cancel ", C.accent)


class HostDetails(Message):
    """The host's details; d D m M close it and start that action."""

    def __init__(self, view, host, title, lines, width):
        super().__init__(title, lines, width)
        self.view, self.host = view, host

    def key(self, ch) -> None:
        self.closed = True
        if ch in ("d", "D", "m", "M", "h", "e", "x"):
            self.view.act(ch, self.host)


class ClientsView(ListView):
    name = "Clients"
    hints = [("↑↓", "host"), ("⏎", "details"), ("a", "at device"), ("/", "filter"), ("e", "name"),
             ("h", "history"), ("x", "ack alert"), ("d", "reserve"), ("m", "mac auth")]
    help = [("↑↓ PgUp PgDn", "select a host"), ("Enter", "details of the host"),
            ("s / S", "next sort column / reverse the sort"), ("/", "filter by text (empty: all)"),
            ("o", "toggle: online hosts only"), ("w", "cycle: all / Wi-Fi / wired"),
            ("u", "toggle: leave out devices UniCLI manages"),
            ("a", "only hosts connected now to one access point or switch (port): e.g. before "
                  "decommissioning it; again to clear"),
            ("n", "toggle: only hosts first seen in the last 7 days"),
            ("h", "the host's history: first seen, address and place changes, online / offline"),
            ("e", "give the host a friendly name (shown instead of its own; makes it known)"),
            ("x", "acknowledge the host's open alerts (! before its name)"),
            ("!", "toggle: only hosts with an open alert"),
            ("d", "reserve the host's address on its network's DHCP server"),
            ("D", "remove the host's DHCP reservation"),
            ("m", "allow the host by MAC authentication (RADIUS MAC rule), or change its VLAN"),
            ("M", "remove the host's MAC authentication rule (ends its sessions)"),
            ("r", "reload now")]

    def __init__(self, app):
        super().__init__(app)
        self.hosts: list[dict] = []
        self.warnings: list[str] = []
        self.loaded_at = 0.0
        self.loading = False
        self.sort, self.reverse = 0, False
        self.filter, self.online, self.link, self.unmanaged = "", False, 0, False
        self.at: tuple | None = None   # (device name, port or None)
        self.new_only, self.new_macs = False, set()
        self.alerts: dict = {}   # MAC -> its open alerts
        self.alert_only = False
        self.open_alerts = 0

    # -- data -----------------------------------------------------------
    def maybe_load(self, force: bool = False) -> None:
        if self.loading or (not force and time.time() - self.loaded_at < RELOAD):
            return
        self.loading = True

        def work():
            try:
                r = self.app.call("hosts")
                self.hosts, self.warnings = r["hosts"], r.get("warnings") or []
                try:
                    self.new_macs = {x["mac"] for x in self.app.call("hosts_new", days=7)}
                except Exception:  # noqa: BLE001 -- an older service without history
                    self.new_macs = set()
                self.load_alerts()
            except Exception as e:  # noqa: BLE001
                self.app.say(f"clients: {e}", C.err)
            finally:
                self.loaded_at = time.time()
                self.loading = False
        threading.Thread(target=work, daemon=True).start()

    def rows(self) -> list[dict]:
        hs = self.hosts
        if self.online:
            hs = [h for h in hs if h.get("online")]
        if LINKS[self.link]:
            hs = [h for h in hs if h.get("link") == LINKS[self.link]]
        if self.unmanaged:
            hs = [h for h in hs if not h.get("managed")]
        if self.at:
            hs = [h for h in hs if h.get("at") == self.at[0] and (self.at[1] is None or h.get("port") == self.at[1])]
        if self.new_only:
            hs = [h for h in hs if h["mac"] in self.new_macs]
        if self.alert_only:
            hs = [h for h in hs if h["mac"] in self.alerts]
        if self.filter:
            hs = [h for h in hs if matches(h, self.filter)]
        return _sort_hosts(hs, SORTS[self.sort], self.reverse)

    def count(self) -> int:
        return len(self.rows())

    def current(self) -> dict | None:
        rs = self.rows()
        return rs[min(self.sel, len(rs) - 1)] if rs else None

    # -- keys -----------------------------------------------------------
    def key(self, ch) -> bool:
        if self.move(ch):
            return True
        h = self.current()
        if ch == "s":
            self.sort = (self.sort + 1) % len(SORTS)
            self.app.say(f"sorted by {SORTS[self.sort]}", C.dim)
        elif ch == "S":
            self.reverse = not self.reverse
        elif ch == "o":
            self.online, self.sel = not self.online, 0
        elif ch == "w":
            self.link, self.sel = (self.link + 1) % len(LINKS), 0
        elif ch == "u":
            self.unmanaged, self.sel = not self.unmanaged, 0
        elif ch == "/":
            self.form_filter()
        elif ch == "a":
            if self.at:
                self.at, self.sel = None, 0
                self.app.say("showing hosts anywhere", C.dim)
            else:
                self.pick_at()
        elif ch == "n":
            self.new_only, self.sel = not self.new_only, 0
        elif ch == "!":
            self.alert_only, self.sel = not self.alert_only, 0
        elif ch == "r":
            self.maybe_load(force=True)
            self.app.say("reloading clients…", C.dim)
        elif h is None:
            return ch in ENTER or ch in ("d", "D", "m", "M", "h", "e", "x")
        elif ch in ENTER:
            self.details(h)
        elif ch in ("d", "D", "m", "M", "h", "e", "x"):
            self.act(ch, h)
        else:
            return False
        return True

    def act(self, ch, h: dict) -> None:
        {"d": self.form_reserve, "D": self.confirm_unreserve, "m": self.form_mac_auth,
         "M": self.confirm_no_mac_auth, "h": self.history, "e": self.form_label, "x": self.ack}[ch](h)

    def pick_at(self) -> None:
        """Choose an access point or switch (then a port) the hosts are connected to now."""
        count: dict = {}
        ports: dict = {}
        for h in self.hosts:
            if h.get("at"):
                count[h["at"]] = count.get(h["at"], 0) + 1
                if h.get("port") is not None:
                    ports.setdefault(h["at"], {}).setdefault(h["port"], 0)
                    ports[h["at"]][h["port"]] += 1
        if not count:
            self.app.say("no host is placed on an access point or switch port yet", C.warn)
            return

        def take_port(dev, port):
            self.at, self.sel = (dev, port), 0
            self.app.say(f"hosts at {dev}" + (f" port {port}" if port is not None else ""), C.accent)

        def took(dev):
            ps = ports.get(dev) or {}
            if len(ps) > 1:
                items = [(None, f"all ports ({count[dev]} hosts)")] + [
                    (p, f"port {p}  ({n} host{'s' if n != 1 else ''})") for p, n in sorted(ps.items())]
                self.app.overlay = Picker(f"{dev}: which port", items, lambda p: take_port(dev, p))
            else:
                take_port(dev, None)
        kind = {h["at"]: ("Wi-Fi" if h.get("link") == "wifi" else "wired") for h in self.hosts if h.get("at")}
        items = [(d, f"{d}  ({n} host{'s' if n != 1 else ''}, {kind[d]})")
                 for d, n in sorted(count.items(), key=lambda x: (-x[1], x[0].lower()))]
        self.app.overlay = Picker("hosts connected to", items, took)

    def history(self, h: dict) -> None:
        try:
            ev = self.app.call("host_history", mac=h["mac"], limit=200)
        except Exception as e:  # noqa: BLE001
            self.app.say(f"history: {e}", C.err)
            return
        rows, _ = self.s.size
        lines = [(history_line(e), C.text) for e in ev[:max(3, rows - 8)]] or [
            ("nothing recorded yet (changes are recorded every 2 minutes in service mode)", C.dim)]
        if len(ev) > rows - 8:
            lines.append((f"… {len(ev) - (rows - 8)} older: unicli clients history {h['mac']}", C.dim))
        self.app.overlay = Message(f"history of {h.get('name') or h['mac']}", lines, width=90)

    def _done(self, text: str) -> None:
        self.app.say(text, C.ok)
        self.maybe_load(force=True)
        self.app.poller.wake.set()

    def form_filter(self) -> None:
        def submit(v):
            self.filter, self.sel = v["text"].strip(), 0
            return None
        self.app.overlay = Form("filter clients", [
            Field("text", "contains", self.filter, help="MAC, IP, name, vendor, where, SSID or network"),
        ], submit, width=60, submit_label="filter")

    def load_alerts(self) -> None:
        try:
            al = self.app.call("alerts")
        except Exception:  # noqa: BLE001 -- an older service without alerts
            al = []
        self.open_alerts = len(al)
        self.alerts = {}
        for x in al:
            if x.get("mac"):
                self.alerts.setdefault(x["mac"], []).append(x)

    def form_label(self, h: dict) -> None:
        if h.get("managed"):
            self.app.say(f"{h['mac']} is UniCLI's device {h['managed']}: name it in its configuration", C.warn)
            return

        def submit(v):
            try:
                r = self.app.call("host_label", mac=h["mac"], label=v["label"])
            except Exception as e:  # noqa: BLE001
                return str(e)
            self._done(f"{r['mac']}: " + (f"friendly name {r['label']!r}" if r["label"] else
                                          "friendly name removed"))
            return None
        self.app.overlay = Form(f"friendly name for {h['mac']}", [
            info("its own name: " + (h.get("hostname") or "none")),
            Field("label", "friendly name", h.get("label") or "", help="empty: remove it"),
            info("Shown instead of its own name everywhere in UniCLI; only UniCLI knows it "
                 "(not DHCP or DNS). Naming a host makes it known: its new-device alerts are acknowledged."),
        ], submit, width=66)

    def ack(self, h: dict) -> None:
        if not self.alerts.get(h["mac"]):
            self.app.say(f"{h['mac']} has no open alert", C.dim)
            return
        try:
            r = self.app.call("alert_ack", mac=h["mac"])
        except Exception as e:  # noqa: BLE001
            self.app.say(f"acknowledge: {e}", C.err)
            return
        self.load_alerts()
        self.app.say(f"{h['mac']}: {r['acked']} alert(s) acknowledged; {r['open']} open", C.ok)

    def details(self, h: dict) -> None:
        rows = [("MAC", h["mac"] + ("  (random)" if h.get("random") else "")), ("IP", h.get("ip")),
                ("name", h.get("label")), ("host name", h.get("hostname")), ("vendor", h.get("vendor")),
                ("network", f"{_vlan(h)} {h.get('network') or ''}".strip()), ("where", _where(h)),
                ("DHCP", _dhcp(h) + (f", expires {time.strftime('%Y-%m-%d %H:%M', time.localtime(h['expire']))}"
                                     if h.get("expire") else "")),
                ("reserved", h.get("reserved")), ("MAC auth", h.get("mac_auth")),
                ("managed", h.get("managed")), ("first seen", fmt_ago(h.get("first_seen")) if h.get("first_seen")
                                                else None),
                ("last seen", fmt_ago(h.get("last_seen")) if h.get("last_seen") else None),
                ("seen by", ", ".join(h.get("seen_by") or []))]
        lines = [(f"{k:<11} {v}", C.text) for k, v in rows if v not in (None, "", "-")]
        try:
            ev = self.app.call("host_history", mac=h["mac"], limit=5)
        except Exception:  # noqa: BLE001
            ev = []
        if self.alerts.get(h["mac"]):
            lines += [("", 0)] + [(f"! {x['message']}", C.warn) for x in self.alerts[h["mac"]]]
        if ev:
            lines += [("", 0), ("recent changes", C.heading)] + [(history_line(e), C.text) for e in ev]
        lines += [("", 0), ("e friendly name · h history · x acknowledge alert · d/D reserve · m/M MAC auth", C.dim)]
        self.app.overlay = HostDetails(self, h, h.get("name") or h["mac"], lines, width=72)

    def form_reserve(self, h: dict) -> None:
        def submit(v):
            try:
                r = self.app.call("host_reserve", mac=h["mac"], ip=v["ip"].strip() or None,
                                  name=v["name"].strip(), network=v["network"].strip() or None)
            except Exception as e:  # noqa: BLE001
                return str(e)
            label = "untagged" if r["network"] == "0" else f"VLAN {r['network']}"
            self._done(f"{r['mac']}: {r['ip']} reserved on {label}; the router applies it shortly")
            return None
        name = h.get("name") or ""
        self.app.overlay = Form(f"reserve an address for {h['mac']}", [
            info(f"{name or 'unnamed host'} · now {h.get('ip') or 'no address'} on {_vlan(h)}"),
            Field("ip", "address", h.get("reserved") or h.get("ip") or "", help="inside the network's subnet"),
            Field("name", "host name", name, help="letters, digits, - _ . (others become -)"),
            Field("network", "network", "" if h.get("vlan") is None else ("untagged" if h["vlan"] == "0"
                                                                           else h["vlan"]),
                  help="VLAN id or untagged; empty: the host's"),
            info("The router of that network serves the address from its next lease."),
        ], submit, width=66, submit_label="reserve")

    def confirm_unreserve(self, h: dict) -> None:
        if not h.get("reserved"):
            self.app.say(f"{h['mac']} has no DHCP reservation", C.warn)
            return

        def yes():
            try:
                self.app.call("host_unreserve", mac=h["mac"])
            except Exception as e:  # noqa: BLE001
                return str(e)
            self._done(f"{h['mac']}: reservation removed")
            return None
        self.app.overlay = Confirm("remove reservation",
                                   [f"Remove the reservation of {h['reserved']} for {h.get('name') or h['mac']}?",
                                    "The host keeps its address until its lease runs out."], yes)

    def form_mac_auth(self, h: dict) -> None:
        cur = h.get("mac_auth")

        def submit(v):
            vlan = v["vlan"].strip()
            try:
                r = self.app.call("host_mac_auth", mac=h["mac"], name=v["name"].strip(),
                                  vlan=None if vlan in ("", "none") else vlan)
            except Exception as e:  # noqa: BLE001
                return str(e)
            self._done(f"{r['mac']}: " + ("allowed by MAC authentication" if r["added"] else "MAC authentication changed")
                       + (f", VLAN {r['vlan']}" if r.get("vlan") else ""))
            return None
        vlan = cur.split()[1] if cur and cur.startswith("vlan ") else ""
        self.app.overlay = Form(f"MAC authentication for {h['mac']}", [
            info("currently: " + (f"allowed ({cur})" if cur else "not allowed")),
            Field("name", "name", h.get("name") or "", help="shown in RADIUS events"),
            Field("vlan", "VLAN", vlan, help="the VLAN RADIUS assigns; empty: the port's or SSID's own"),
            info("Used by switch ports in mac_based mode and SSIDs with MAC authentication."),
            info("A VLAN change ends the host's current session so it gets the new one."),
        ], submit, width=66, submit_label="allow" if not cur else "save")

    def confirm_no_mac_auth(self, h: dict) -> None:
        if not h.get("mac_auth"):
            self.app.say(f"{h['mac']} has no MAC authentication rule", C.warn)
            return

        def yes():
            try:
                self.app.call("host_mac_auth_remove", mac=h["mac"])
            except Exception as e:  # noqa: BLE001
                return str(e)
            self._done(f"{h['mac']}: removed from MAC authentication")
            return None
        self.app.overlay = Confirm("remove MAC authentication",
                                   [f"Stop allowing {h.get('name') or h['mac']} by MAC authentication?",
                                    "If it is connected now, its session is ended (see Events)."], yes, danger=True,
                                   yes_label="remove")

    # -- drawing --------------------------------------------------------
    def draw(self, y: int, h: int, w: int) -> None:
        self.maybe_load()
        rows = self.rows()
        flt = [f"sort {SORTS[self.sort]}{' ↓' if self.reverse else ''}"]
        if self.online:
            flt.append("online")
        if LINKS[self.link]:
            flt.append(LINKS[self.link])
        if self.unmanaged:
            flt.append("unmanaged")
        if self.at:
            flt.append(f"at {self.at[0]}" + (f" port {self.at[1]}" if self.at[1] is not None else ""))
        if self.new_only:
            flt.append("new this week")
        if self.alert_only:
            flt.append("open alerts")
        if self.filter:
            flt.append(f"/{self.filter}")
        status = "loading…" if not self.loaded_at else f"{len(rows)} of {len(self.hosts)} hosts"
        x = self.s.put(y, 2, status, C.text)
        x = self.s.put(y, x + 2, " · ".join(flt), C.dim)
        if self.open_alerts:
            x = self.s.put(y, x + 2, f"! {self.open_alerts} open alert{'s' if self.open_alerts != 1 else ''}"
                           " (! to show, x to acknowledge)", C.warn)
        if self.warnings:
            self.s.put(y, x + 2, "⚠ " + self.warnings[0], C.warn, maxw=max(0, w - x - 4))
        wide = w >= 150  # the vendor column only when WHERE keeps ~30 columns
        cols = [("MAC", 17), ("IP", 15), ("NAME", 20)] + ([("VENDOR", 16)] if wide else []) + [
            ("VLAN", 5), ("DHCP", 8), ("AUTH", 7), ("SEEN", 8)]
        fixed = sum(n for _, n in cols) + len(cols) + 2
        where_w = max(10, w - fixed - 1)
        hdr = "  " + " ".join(f"{c:<{n}}" for c, n in cols[:3]) + " "
        hdr += " ".join(f"{c:<{n}}" for c, n in cols[3:]) + " " + "WHERE"
        self.s.put(y + 1, 0, hdr.ljust(w), C.dim | curses.A_UNDERLINE)
        if not rows:
            self.s.put(y + 3, 4, "no hosts match" if self.hosts else ("loading…" if not self.loaded_at else
                                                                     "no hosts seen yet"), C.dim)
            return
        n = h - 3
        self.sel = min(self.sel, len(rows) - 1)
        top = max(0, min(self.sel - n // 2, len(rows) - n))
        now = time.time()
        for i, hst in enumerate(rows[top:top + n]):
            ry = y + 2 + i
            sel = top + i == self.sel
            if sel:
                self.s.put(ry, 0, " " * w, C.sel)
            base = C.sel if sel else C.text
            dim = C.sel if sel else C.dim
            self.s.put(ry, 0, "●" if hst.get("online") else " ", base if sel else C.ok)
            if hst["mac"] in self.alerts:
                self.s.put(ry, 1, "!", base if sel else C.warn)
            seen = hst.get("last_seen")
            vals = [(hst["mac"], dim if hst.get("random") else base), (hst.get("ip") or "-", base),
                    ((hst.get("managed") and "◆ " or "") + (hst.get("name") or "-"),
                     (C.sel if sel else C.accent) if hst.get("managed") else base)]
            if wide:
                vals.append((hst.get("vendor") or "-", dim))
            vals += [(_vlan(hst), base), (_dhcp(hst), base),
                     ("vlan " + hst["mac_auth"].split()[1] if (hst.get("mac_auth") or "").startswith("vlan ")
                      else hst.get("mac_auth") or "-", base),
                     (fmt_ago(seen) if seen and now - seen >= 300 else ("now" if seen else "-"), dim)]
            cx = 2
            for (text, attr), (_, width) in zip(vals, cols):
                self.s.put(ry, cx, str(text)[:width], attr)
                cx += width + 1
            self.s.put(ry, cx, _where(hst), dim, maxw=where_w)


# ======================================================================
# Topology map
# ======================================================================
class TopologyView:
    """The topology map (unicli topology --map), scrollable."""
    name = "Map"
    hints = [("↑↓←→", "scroll"), ("PgUp/PgDn", "page"), ("t", "layout"), ("f", "fit width"), ("r", "reload")]
    help = [("↑↓ ←→", "scroll the map"), ("PgUp PgDn Home End", "page / top / bottom"),
            ("t", "layout: auto (across when it fits) → across (left to right) → down (indented)"),
            ("f", "toggle: fit the map to the window width (narrower boxes) / full size"),
            ("r", "reload now (it reloads every 30 s)"),
            ("", "● online ○ offline; lines carry the port at each end; ┄ a wireless mesh uplink, "
                 "╌ a guessed link; wired / Wi-Fi: hosts that are not UniCLI devices")]

    def __init__(self, app):
        self.app = app
        self.data = None
        self.loaded_at, self.loading = 0.0, False
        self.top = self.left = 0
        self.fit = True
        self.layout = "auto"

    @property
    def s(self):
        return self.app.s

    def maybe_load(self, force: bool = False) -> None:
        if self.loading or (not force and time.time() - self.loaded_at < 30):
            return
        self.loading = True

        def work():
            try:
                self.data = (self.app.call("topology"), self.app.call("devices"),
                             self.app.call("hosts")["hosts"])
            except Exception as e:  # noqa: BLE001
                self.app.say(f"topology: {e}", C.err)
            finally:
                self.loaded_at, self.loading = time.time(), False
        threading.Thread(target=work, daemon=True).start()

    def key(self, ch) -> bool:
        step = {curses.KEY_DOWN: (1, 0), "j": (1, 0), curses.KEY_UP: (-1, 0), "k": (-1, 0),
                curses.KEY_RIGHT: (0, 8), "l": (0, 8), curses.KEY_LEFT: (0, -8), "h": (0, -8),
                curses.KEY_NPAGE: (15, 0), curses.KEY_PPAGE: (-15, 0)}.get(ch)
        if step:
            self.top = max(0, self.top + step[0])
            self.left = max(0, self.left + step[1])
        elif ch in (curses.KEY_HOME, "g"):
            self.top = self.left = 0
        elif ch in (curses.KEY_END, "G"):
            self.top = 10 ** 6
        elif ch == "f":
            self.fit, self.left = not self.fit, 0
        elif ch == "t":
            self.layout = {"auto": "across", "across": "down", "down": "auto"}[self.layout]
            self.top = self.left = 0
        elif ch == "r":
            self.maybe_load(force=True)
        else:
            return False
        return True

    def draw(self, y: int, h: int, w: int) -> None:
        from .. import topomap
        self.maybe_load()
        if not self.data:
            self.s.put(y + 1, 2, "loading…", C.dim)
            return
        lines, marks = topomap.render(*self.data, width=w - 3 if self.fit else None,
                                      layout="auto" if self.layout == "auto" and not self.fit else self.layout)
        if self.layout == "auto" and not self.fit:
            lines, marks = topomap.render(*self.data, width=None, layout="across")
        if not lines:
            self.s.put(y + 1, 2, "no devices placed yet: unicli topology, unicli link add", C.dim)
            return
        rows = h - 1
        self.top = max(0, min(self.top, len(lines) - rows))
        widest = max(map(len, lines))
        self.left = max(0, min(self.left, widest - (w - 3)))
        info = f"{len(lines)} rows" + (f" · {self.top + 1}-{min(len(lines), self.top + rows)}" if len(lines) > rows
                                       else "") + (f" · column {self.left + 1}" if self.left else "")
        self.s.put(y, 2, info + f" · layout {self.layout}" + ("" if self.fit else " · full size (f: fit)"), C.dim)
        attr = {"online": C.ok, "offline": C.err, "box": C.text, "line": C.accent, "mesh": C.warn,
                "guess": C.dim, "title": C.warn}
        by_row: dict = {}
        for r, c, n, kind in marks:
            by_row.setdefault(r, []).append((c, n, kind))
        for i, line in enumerate(lines[self.top:self.top + rows]):
            ry, r = y + 1 + i, self.top + i
            seg = line[self.left:self.left + w - 3]
            for m in re.finditer(r"[─│┌┐└┘├┤┬┴┄╌]+|[^─│┌┐└┘├┤┬┴┄╌]+", seg):
                self.s.put(ry, 2 + m.start(), m.group(), C.border if m.group()[0] in "─│┌┐└┘├┤┬┴┄╌" else C.text)
            for c, n, kind in by_row.get(r, ()):
                a, b = max(c, self.left), min(c + n, self.left + w - 3)
                if b > a:
                    self.s.put(ry, 2 + a - self.left, line[a:b], attr[kind])
