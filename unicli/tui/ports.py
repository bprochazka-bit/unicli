"""Ports tab: front panel, port table, port details, and the port editor."""

from __future__ import annotations

import curses
import time

from .. import devcfg
from ..cli import fmt_bytes
from .common import C, fmt_rate, link_text, sparkline, speed_color, vlan_color
from .forms import ENTER, Confirm, Field, Form, heading, info

DETAIL_W = 46
SPEEDS = [("auto", "auto-negotiate"), ("1000-full", "1G full"), ("100-full", "100M full"),
          ("100-half", "100M half"), ("10-full", "10M full"), ("10-half", "10M half")]
POE = [("auto", "auto (802.3af/at)"), ("off", "off"), ("pasv24", "passive 24V"),
       ("passthrough", "passthrough")]
DOT1X = [("force_authorized", "no authentication"), ("auto", "802.1X (multi-host)"),
         ("multi_host", "802.1X"), ("mac_based", "802.1X + MAC bypass"),
         ("force_unauthorized", "blocked")]


def port_vlan_changes(values: dict, vids: list[int]) -> dict:
    """Turn the editor's per-VLAN choices into native_vlan / tagged."""
    native = [v for v in vids if values.get(f"v{v}") == "untagged"]
    if len(native) > 1:
        raise ValueError("only one VLAN can be untagged (native)")
    if values.get("tag_all"):
        tagged = "all"
    else:
        tagged = [v for v in vids if values.get(f"v{v}") == "tagged"] or "none"
    return {"native_vlan": native[0] if native else None, "tagged": tagged}


def vlan_rows_changed(values: dict, key: str, vids: list[int]) -> None:
    """Editor rules: one native VLAN; 'tag all' tags everything else."""
    if key.startswith("v") and values.get(key) == "untagged":
        for v in vids:
            if f"v{v}" != key and values.get(f"v{v}") == "untagged":
                values[f"v{v}"] = "tagged" if values.get("tag_all") else "excluded"
    if values.get("tag_all"):
        for v in vids:
            if values.get(f"v{v}") == "excluded":
                values[f"v{v}"] = "tagged"


class PortsView:
    name = "Ports"
    hints = [("←→", "port"), ("⏎", "edit"), ("L", "locate"), ("p", "PoE cycle"), ("c", "clear")]
    help = [("←→ ↑↓ 1-9", "select a port"), ("Enter / e", "edit the port (name, PoE, speed, VLANs, 802.1X)"),
            ("i", "port details (small screens)"), ("L", "locate the switch (flash LEDs) on/off"),
            ("p", "power-cycle PoE on the port"), ("c", "clear the port's counters")]

    def __init__(self, app):
        self.app = app
        self.sel = 0
        self.show_detail = False

    @property
    def m(self):
        return self.app.m

    @property
    def s(self):
        return self.app.s

    def selected_port(self) -> dict | None:
        ports = self.m.ports
        if not ports:
            return None
        self.sel = max(0, min(self.sel, len(ports) - 1))
        return ports[self.sel]

    # -- keys -----------------------------------------------------------
    def key(self, ch) -> bool:
        n = len(self.m.ports)
        p = self.selected_port()
        if ch in (curses.KEY_RIGHT, curses.KEY_DOWN, "j", "l") and n:
            self.sel = (self.sel + 1) % n
        elif ch in (curses.KEY_LEFT, curses.KEY_UP, "k", "h") and n:
            self.sel = (self.sel - 1) % n
        elif ch in (curses.KEY_HOME, "g"):
            self.sel = 0
        elif ch in (curses.KEY_END, "G") and n:
            self.sel = n - 1
        elif isinstance(ch, str) and ch.isdigit() and ch != "0":
            idx = [i for i, q in enumerate(self.m.ports) if q["port"] == int(ch)]
            if idx:
                self.sel = idx[0]
        elif ch in ENTER or ch == "e":
            if p:
                self.edit_port(p)
        elif ch == "i":
            self.show_detail = not self.show_detail
        elif ch == "L":
            self.app.toggle_locate()
        elif ch == "p" and p:
            if not p.get("poe_capable"):
                self.app.say(f"port {p['port']} has no PoE", C.warn)
            else:
                port = p["port"]
                self.app.overlay = Confirm(
                    "PoE power-cycle", [f"Cut power to port {port} ({p['name']}) for a few seconds?",
                                        "The connected device will restart."],
                    lambda: self.app.command(f"power-cycle port {port}", "power_cycle", port=port))
        elif ch == "c" and p:
            self.app.command(f"clear counters port {p['port']}", "clear_counters", port=p["port"])
        else:
            return False
        return True

    # -- port editor ----------------------------------------------------
    def edit_port(self, p: dict) -> None:
        cfg = self.m.cfg
        if not self.m.adopted or not cfg:
            self.app.say("adopt the device before changing its ports", C.warn)
            return
        n = p["port"]
        if "ports" not in cfg:
            self.app.say("this device's ports follow the site networks; they are not set per port", C.warn)
            return
        pc = cfg["ports"].get(str(n))
        if pc is None:
            self.app.say(f"port {n} is not in the configuration yet", C.warn)
            return
        vids = sorted(int(v) for v in cfg["vlans"])
        native = pc.get("native_vlan")
        t = pc.get("tagged", "all")
        dot1x_on = (cfg.get("dot1x") or {}).get("enabled")
        lag = next((lid for lid, lag in (cfg.get("lags") or {}).items() if n in lag["ports"]), None)
        fields = [
            heading(f"Port {n}"),
            Field("name", "name", pc.get("name") or f"Port {n}"),
            Field("enabled", "enabled", pc.get("enabled", True), "bool",
                  help="a disabled port has no link at all" + (" — this is the uplink!" if p.get("uplink") else "")),
        ]
        if pc.get("poe") is not None:
            fields.append(Field("poe", "PoE", pc["poe"], "choice", POE,
                                help="passive 24V can damage devices that do not expect it"))
        fields += [
            Field("speed", "speed", pc.get("speed", "auto"), "choice", SPEEDS),
            Field("isolation", "port isolation", pc.get("isolation", False), "bool",
                  help="isolated ports can only talk to non-isolated ports"),
            Field("dot1x", "802.1X", pc.get("dot1x", "force_authorized"), "choice", DOT1X,
                  help="" if dot1x_on else "takes effect once 802.1X is enabled (Security tab)"),
            heading("VLANs"),
            Field("tag_all", "tag all VLANs", t == "all", "bool",
                  help="carry every VLAN tagged, including ones created later"),
        ]
        for v in vids:
            state = "untagged" if v == native else ("tagged" if t == "all" or (isinstance(t, list) and v in t)
                                                     else "excluded")
            name = (cfg["vlans"][str(v)] or {}).get("name", "")
            fields.append(Field(
                f"v{v}", f"{v} {name}".strip(), state, "choice",
                lambda vals: [("untagged", "untagged (native)"), ("tagged", "tagged")]
                + ([] if vals.get("tag_all") else [("excluded", "not a member")])))
        if lag:
            fields.insert(1, info(f"member of lag {lag}: VLAN settings must match the other members", C.warn))
        if p.get("uplink"):
            fields.insert(1, info("uplink: a wrong VLAN setting here cuts the switch off", C.warn))

        def submit(vals: dict) -> str | None:
            try:
                changes = port_vlan_changes(vals, vids)
            except ValueError as e:
                return str(e)
            changes.update(name=vals["name"].strip() or f"Port {n}", enabled=vals["enabled"],
                           speed=vals["speed"], isolation=vals["isolation"], dot1x=vals["dot1x"])
            if "poe" in vals:
                changes["poe"] = vals["poe"]
            return self.app.change(f"port {n}", "set_port", device=self.m.mac, port=n, changes=changes)

        form = Form(f"edit port {n}", fields, submit, width=66)
        form.on_change = lambda key: vlan_rows_changed(form.values, key, vids)
        self.app.overlay = form

    # -- drawing --------------------------------------------------------
    def draw(self, y: int, h: int, w: int) -> None:
        d = self.m.device
        if not self.m.ports:
            if d and d.get("role") not in (None, "switch") and d.get("last_seen"):
                self.s.put(y + 1, 2, "this device reports no wired ports to manage", C.dim)
                self.s.put(y + 2, 2, "reboot, upgrade and its other actions are on the Device tab", C.dim)
            else:
                self.s.put(y + 1, 2, "no port data yet" if d else "no device selected", C.dim)
            return
        bottom = y + h
        y = self.draw_chassis(y, w, d) + 1
        wide = w >= 150
        table_w = w - DETAIL_W - 1 if wide else w
        table_h = len(self.m.ports) + 1
        self.draw_table(y, 0, table_w, table_h)
        p = self.selected_port()
        if wide:
            dh = min(max(table_h, 15), bottom - y)
            self.draw_detail(y, table_w + 1, DETAIL_W, dh, p)
            y += max(table_h, dh)
        else:
            y += table_h
            if not self.show_detail and bottom - y >= 17:
                self.draw_detail(y, 0, w, 9, p, two_col=True)
                y += 9
        if bottom - y >= 3:
            self.draw_events(y, 0, w, bottom - y)
        if self.show_detail and not wide:
            bh = min(18, h)
            self.draw_detail(max(1, (self.s.size[0] - bh) // 2), (w - DETAIL_W) // 2, DETAIL_W, bh, p,
                             overlay=True)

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
        cy = y + 1
        name = d.get("name") or ""
        if len(name) > left_w - 3:
            name = name[:left_w - 4] + "…"
        self.s.put(cy + 1, x0 + 3, name, C.chassis | curses.A_BOLD)
        frame = self.app.frame
        if not d.get("online"):
            la = C.err
        elif d.get("locating"):
            la = C.led_blue if frame // 2 % 2 else C.text
        elif d.get("in_sync") is False:
            la = C.led_blue if frame // 4 % 2 else C.dim
        else:
            la = C.led_blue
        self.s.put(cy + 3, x0 + 3, "◉", la)
        self.s.put(cy + 3, x0 + 5, "status", C.dim)
        model = d.get("model_display") or d.get("model") or ""
        label = d.get("ip") if model == d.get("name") else model
        if label and len(label) <= left_w - 3:  # never show a cut-off address
            self.s.put(cy + body_h - 2, x0 + 3, label, C.dim)
        if rows == 1:
            layout = [(0, i, p) for i, p in enumerate(ports)]
        else:
            layout = [(i % 2, i // 2, p) for i, p in enumerate(ports)]
        px0 = x0 + 2 + left_w
        sel = self.selected_port()
        for row, col, p in layout:
            self.draw_jack(cy + row * 7, px0 + col * jack_w, jack_w, p, p is sel)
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
        real = sum(1 for p in ports if p.get("media") != "virtual")   # not counting virtual interfaces
        self.s.put(cy + 5, rx, f"{up}/{real} links up", C.text)
        ly = y + body_h + 2
        x = 2
        for sym, attr, label in (("●", C.g1000, "1G"), ("●", C.g100, "100M"), ("●", C.g10, "10M"),
                                 ("○", C.down, "down"), ("✕", C.disabled, "disabled"), ("ϟ", C.poe, "PoE on"),
                                 ("▲", C.accent, "selected")):
            x = self.s.put(ly, x, sym + " ", attr)
            x = self.s.put(ly, x, label + "  ", C.dim)
        return ly

    def draw_jack(self, y: int, x: int, jw: int, p: dict, selected: bool) -> None:
        col = speed_color(p)
        frame = C.accent if selected else (C.disabled if p.get("enabled") is False else C.chassis)
        inner = jw - 4
        rate = self.m.rates.get((self.m.mac, p["port"]), (0, 0))
        active = p.get("up") and (rate[0] + rate[1]) > 2000
        link_led = ("●" if p.get("up") else "○") if p.get("enabled") is not False else "✕"
        self.s.put(y, x + 1, link_led, C.text if active and self.app.frame % 2 else col)
        if p.get("poe_capable"):
            powered = p.get("poe_enable") and float(p.get("poe_power") or 0) > 0
            self.s.put(y, x + jw - 3, "ϟ" if powered else "·", C.poe if powered else C.down)
        if p.get("media") == "virtual":   # no hardware: a dashed outline, no pins
            self.s.put(y + 1, x, "┌" + "╌" * (jw - 2) + "┐", frame)
            for r in (2, 3):
                self.s.put(y + r, x, "╎", frame)
                self.s.put(y + r, x + jw - 1, "╎", frame)
            self.s.put(y + 2, x + 1, "virt".center(jw - 2)[:jw - 2], C.dim)
            self.s.put(y + 4, x, "└" + "╌" * (jw - 2) + "┘", frame)
            num = str(p["port"])
            self.s.put(y + 5, x + (jw - 1 - len(num)) // 2, num, C.accent if selected else C.text)
            if selected:
                self.s.put(y + 6, x + (jw - 2) // 2, "▲", C.accent)
            return
        self.s.put(y + 1, x, "┌" + "─" * (jw - 2) + "┐", frame)
        self.s.put(y + 2, x, "│", frame)
        if p.get("enabled") is False:
            pins = "╳" * (jw - 2)
        else:
            pins = " " + "▌" * inner + " " if inner > 0 else "▌" * (jw - 2)
        self.s.put(y + 2, x + 1, pins[:jw - 2], col)
        self.s.put(y + 2, x + jw - 1, "│", frame)
        if "SFP" in str(p.get("media") or ""):   # a cage: rectangular, no latch notch
            self.s.put(y + 3, x, "│", frame)
            self.s.put(y + 3, x + 1, (pins if p.get("enabled") is False else "▁" * (jw - 2))[:jw - 2], col)
            self.s.put(y + 3, x + jw - 1, "│", frame)
            self.s.put(y + 4, x, "└" + "─" * (jw - 2) + "┘", frame)
        else:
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
        """Native VLAN as a solid chip, tagged VLANs as coloured numbers."""
        end = x + width
        vl = p.get("vlans") or {}
        if not vl:
            return self.s.put(y, x, "-", C.dim)
        nat = [v for v, m in vl.items() if m == "untagged"]
        tagged = sorted((v for v, m in vl.items() if m == "tagged"), key=int)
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
                        self.s.put(ry, cx0, f"{nat or '-'}/{tg or '-'}"[:wd], C.sel)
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
            self.s.fill(y, x, h, w, C.text)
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
        pc = (self.m.cfg.get("ports") or {}).get(str(p["port"]), {}) if self.m.cfg else {}
        fields = [
            ("link", link_text(p) + (f"  {p.get('media')}" if p.get("media") else "")
             + ("  uplink" if p.get("uplink") else ""), speed_color(p)),
            ("stp", p.get("stp_state") or "-", C.text),
            ("poe", poe, C.poe if "delivering" in poe else C.text),
            ("native vlan", str(p.get("native_vlan") if p.get("native_vlan") is not None else "none"),
             vlan_color(p["native_vlan"]) if p.get("native_vlan") is not None else C.dim),
            ("tagged", ", ".join(tagged) or "none", C.text),
            ("speed", pc.get("speed", "auto") + ("  isolated" if pc.get("isolation") else ""), C.text),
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
            for i, (k, v, a) in enumerate(fields[:2 * (h - 2)]):
                full = k == "clients"
                cx = x + 2 + (0 if full else (i % 2) * (half + 2))
                cy = y + 1 + (i // 2 if not full else (i + 1) // 2)
                if cy >= y + h - 1:
                    break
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
        for i, e in enumerate(self.m.events[:h - 2]):
            draw_event(self.s, y + 1 + i, x + 2, w - 4, e)


EVENT_COLORS = {"provisioned": "ok", "online": "ok", "adopted": "ok", "offline": "err",
                "provision_failed": "err", "provision_held": "warn", "port_up": "ok", "port_down": "warn",
                "config": "accent", "forgotten": "warn", "upgrade": "warn", "discovered": "accent"}


def draw_event(s, y: int, x: int, w: int, e: dict, show_device: bool = False, names: dict | None = None) -> None:
    t = e["ts"]
    stamp = time.strftime("%H:%M:%S" if time.time() - t < 86400 else "%m-%d %H:%M", time.localtime(t))
    cx = s.put(y, x, stamp, C.dim)
    if show_device:
        who = (names or {}).get(e.get("mac")) or e.get("mac") or "controller"
        cx = s.put(y, cx + 2, f"{who[:17]:<17}", C.text)
    cx = s.put(y, cx + 2, f"{e['kind']:<16}", getattr(C, EVENT_COLORS.get(e["kind"], "text")))
    s.put(y, cx + 1, e["message"], C.text, maxw=max(0, w - (cx - x) - 1))


# re-exported for the VLAN view
port_membership = devcfg.port_vlan_membership
