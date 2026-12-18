"""VLANs, Device, Security, Devices, Stats and Events tabs."""

from __future__ import annotations

import curses
import os
import threading
import time

from ..cli import _acl_rule_text, fmt_bytes, fmt_dur
from .common import C, fmt_rate, parse_ports, ports_text, vlan_color
from .forms import BACKSPACE, ENTER, ESC, Confirm, Field, Form, Message, heading, info, wrap
from .ports import draw_event, port_membership


class ListView:
    """A tab whose content is a list of selectable rows."""
    name = ""
    hints: list = []
    help: list = []

    def __init__(self, app):
        self.app = app
        self.sel = 0

    @property
    def m(self):
        return self.app.m

    @property
    def s(self):
        return self.app.s

    def count(self) -> int:
        return 0

    def move(self, ch) -> bool:
        n = self.count()
        if not n:
            return False
        if ch in (curses.KEY_DOWN, "j"):
            self.sel = min(n - 1, self.sel + 1)
        elif ch in (curses.KEY_UP, "k"):
            self.sel = max(0, self.sel - 1)
        elif ch in (curses.KEY_NPAGE,):
            self.sel = min(n - 1, self.sel + 10)
        elif ch in (curses.KEY_PPAGE,):
            self.sel = max(0, self.sel - 10)
        elif ch in (curses.KEY_HOME, "g"):
            self.sel = 0
        elif ch in (curses.KEY_END, "G"):
            self.sel = n - 1
        else:
            return False
        return True

    def need_cfg(self, y: int) -> bool:
        if self.m.adopted and self.m.cfg:
            if self.m.cfg_error:
                self.s.put(y, 2, "stored configuration is invalid: " + self.m.cfg_error, C.err)
            return True
        self.s.put(y + 1, 2, "No adopted device selected." if self.m.device else "No device selected.", C.dim)
        self.s.put(y + 2, 2, "Adopt or choose one in the Devices tab.", C.dim)
        return False


# ======================================================================
# VLANs
# ======================================================================
class VlansView(ListView):
    switch_only = True
    name = "VLANs"
    hints = [("↑↓", "vlan"), ("a", "add"), ("⏎", "rename"), ("x", "delete"), ("m", "mgmt vlan")]
    help = [("↑↓", "select a VLAN"), ("a", "add a VLAN"), ("Enter / e", "rename the VLAN"),
            ("x / Del", "delete the VLAN"), ("m", "make it the management VLAN")]

    def vids(self) -> list[int]:
        return sorted(int(v) for v in (self.m.cfg.get("vlans") or {}))

    def count(self) -> int:
        return len(self.vids())

    def key(self, ch) -> bool:
        if self.move(ch):
            return True
        if not (self.m.adopted and self.m.cfg):
            return False
        vids = self.vids()
        vid = vids[min(self.sel, len(vids) - 1)] if vids else None
        names = self.m.cfg["vlans"]
        if ch == "a":
            def add(v):
                try:
                    n = int(v["vid"])
                except ValueError:
                    return "VLAN id must be a number"
                if not 2 <= n <= 4094:
                    return "VLAN id must be 2-4094"
                if n in vids:
                    return f"VLAN {n} already exists"
                return self.app.change(f"vlan {n}", "set_vlan", device=self.m.mac, vlan=n,
                                       name=v["name"].strip() or None)
            self.app.overlay = Form("add VLAN", [Field("vid", "VLAN id", "", "int"), Field("name", "name", "")],
                                    add, width=56, note="Ports set to 'tag all VLANs' carry the new VLAN tagged. "
                                    "Make it untagged on access ports in the Ports tab.")
        elif ch in ENTER or ch == "e":
            if vid is None:
                return True
            self.app.overlay = Form(
                f"rename VLAN {vid}", [Field("name", "name", (names[str(vid)] or {}).get("name", ""))],
                lambda v: self.app.change(f"vlan {vid}", "set_vlan", device=self.m.mac, vlan=vid,
                                          name=v["name"].strip() or None), width=56)
        elif ch in ("x", curses.KEY_DC):
            if vid is None:
                return True
            if vid == int(self.m.cfg.get("management_vlan", 1)):
                self.app.say("the management VLAN cannot be deleted", C.warn)
                return True
            self.app.overlay = Confirm(
                "delete VLAN", [f"Delete VLAN {vid} and remove it from every port?"],
                lambda: self.app.change(f"delete vlan {vid}", "set_vlan", device=self.m.mac, vlan=vid, remove=True))
        elif ch == "m":
            if vid is None or vid == int(self.m.cfg.get("management_vlan", 1)):
                return True
            self.app.overlay = Confirm(
                "management VLAN",
                [f"Move the switch's own management address to VLAN {vid}?",
                 "The controller must be reachable on that VLAN (tagged on the uplink, with DHCP or a "
                 "static address there), or the switch will be cut off and need a factory reset."],
                lambda: self.app.change("management vlan", "set", device=self.m.mac, key="management_vlan",
                                        value=vid), word="move", danger=True)
        else:
            return False
        return True

    def draw(self, y: int, h: int, w: int) -> None:
        if not self.need_cfg(y):
            return
        cfg = self.m.cfg
        vids = self.vids()
        self.sel = min(self.sel, max(0, len(vids) - 1))
        ports = sorted(cfg["ports"], key=int)
        member = {p: port_membership(cfg, p) for p in ports}
        mgmt = int(cfg.get("management_vlan", 1))
        clients: dict[int, int] = {}
        for c in self.m.clients:
            if c.get("vlan") is not None and not c.get("uplink"):
                clients[int(c["vlan"])] = clients.get(int(c["vlan"]), 0) + 1
        hdr = f"  {'VLAN':>5}  {'NAME':<16} {'UNTAGGED':<14} {'TAGGED':<14} {'CLIENTS':>7}  "
        self.s.put(y, 0, hdr, C.dim | curses.A_UNDERLINE)
        self.s.put(y, len(hdr), "MGMT", C.dim | curses.A_UNDERLINE)
        table_h = min(len(vids), max(3, (h - 4) // 2))
        top = max(0, self.sel - table_h + 1)
        for i, v in enumerate(vids[top:top + table_h]):
            ry = y + 1 + i
            sel = top + i == self.sel
            untag = ports_text(int(p) for p in ports if member[p].get(v) == "untagged") or "-"
            tag = ports_text(int(p) for p in ports if member[p].get(v) == "tagged") or "-"
            name = (cfg["vlans"][str(v)] or {}).get("name", "")
            base = C.sel if sel else C.text
            if sel:
                self.s.put(ry, 0, " " * w, C.sel)
            self.s.put(ry, 2, f"{v:>5}", base if sel else vlan_color(v))
            self.s.put(ry, 9, f"{name[:16]:<16} {untag[:14]:<14} {tag[:14]:<14} {clients.get(v, 0):>7}", base)
            if v == mgmt:
                self.s.put(ry, len(hdr), "◆ mgmt", base if sel else C.accent)
        # membership matrix
        my = y + table_h + 2
        if my + 3 > y + h:
            return
        self.s.put(my, 0, "  membership", C.heading)
        self.s.put(my, 15, "U untagged   T tagged   · not a member", C.dim)
        col0 = 24
        cw = 3 if col0 + 3 * len(ports) <= w else 2
        for j, p in enumerate(ports):
            self.s.put(my + 1, col0 + j * cw, p.rjust(cw - 1), C.dim)
        rows = y + h - my - 2
        for i, v in enumerate(vids[top:top + max(0, rows)]):
            ry = my + 2 + i
            name = (cfg["vlans"][str(v)] or {}).get("name", "")
            self.s.put(ry, 2, f"{v:>5} {name[:14]}", C.accent if top + i == self.sel else C.text)
            for j, p in enumerate(ports):
                mode = member[p].get(v)
                cx = col0 + j * cw + cw - 2
                if mode == "untagged":
                    self.s.put(ry, cx, "U", vlan_color(v) | curses.A_REVERSE)
                elif mode == "tagged":
                    self.s.put(ry, cx, "T", vlan_color(v))
                else:
                    self.s.put(ry, cx, "·", C.down)


# ======================================================================
# Switch settings and device actions
# ======================================================================
STP_PRIORITIES = [(p, str(p)) for p in range(0, 61441, 4096)]


class SwitchView(ListView):
    name = "Device"
    hints = [("↑↓", "item"), ("⏎", "edit / run")]
    help = [("↑↓", "select a setting or action"), ("Enter / e", "edit the setting, or run the action")]

    def items(self) -> list[tuple]:
        """(label, summary, handler, kind) where kind is heading|setting|action|danger."""
        cfg, d = self.m.cfg, self.m.device
        net = cfg.get("network") or {"mode": "dhcp"}
        stp = cfg.get("stp") or {}
        snmp = cfg.get("snmp") or {}
        sl = cfg.get("syslog") or {}
        lags = cfg.get("lags") or {}
        mirror = cfg.get("mirror")
        settings = [
            ("Settings", "", None, "heading"),
            ("General", f"name {cfg.get('name')} · LEDs {'on' if cfg.get('led', True) else 'off'}",
             self.form_general, "setting"),
            ("Management address", "DHCP" if net["mode"] == "dhcp" else
             f"static {net['ip']} via {net.get('gateway')}", self.form_network, "setting"),
            ("Spanning tree", (f"{stp.get('version', 'rstp').upper()} priority {stp.get('priority', 32768)}"
                               if stp.get("enabled", True) else "off"), self.form_stp, "setting"),
            ("LLDP / jumbo frames", f"LLDP {'on' if cfg.get('lldp', True) else 'off'} · "
             f"jumbo {'on' if cfg.get('jumbo') else 'off'}", self.form_switching, "setting"),
            ("SNMP", f"on, community {snmp.get('community', 'public')}" if snmp.get("enabled") else "off",
             self.form_snmp, "setting"),
            ("Syslog / NTP", f"syslog {sl.get('host') or 'off'} · NTP {', '.join(cfg.get('ntp') or []) or 'off'}",
             self.form_logging, "setting"),
            ("Link aggregation", ", ".join(f"lag{k}: {ports_text(v['ports'])}" for k, v in sorted(lags.items()))
             or "none", self.form_lags, "setting"),
            ("Port mirroring", f"port {mirror['source']} → port {mirror['destination']}" if mirror else "off",
             self.form_mirror, "setting"),
        ]
        caps = set(d.get("capabilities") or ())
        what = {"ap": "access point", "router": "router", "camera": "camera"}.get(
            self.app.device_role() or "switch", "switch")
        if self.app.device_role() == "camera":
            onoff = lambda k: "on" if cfg.get(k) else "off"   # noqa: E731
            settings = [
                ("Settings", "", None, "heading"),
                ("Camera", f"LED {onoff('led')} · privacy {onoff('privacy')} · motion {onoff('motion')} · "
                 f"RTSP {onoff('rtsp')} · {cfg.get('timezone') or 'camera time zone'}", self.form_camera, "setting"),
                ("Recording", self._rec_text(cfg), self.form_recording, "setting"),
                ("RTSP stream URLs", "the addresses for VLC, Frigate, an NVR...", self.act_rtsp, "action"),
                ("Recordings", self._sd_text(d), self.act_clips, "action"),
                ("Format SD card", "erase every recording and prepare the card", self.act_format_sd, "action"),
                ("Motion alerts & archive", "alerts on new motion clips; save every clip to this machine",
                 self.form_camwatch, "setting"),
            ]
        actions = [
            ("Actions", "", None, "heading"),
            ("Locate", "flashing" if d.get("locating") else f"flash the LEDs to find the {what}",
             self.app.toggle_locate, "action"),
            ("Re-send configuration", "force a full provision", self.act_provision, "action"),
            ("Check for drift", "was its configuration changed on the device itself?", self.act_drift, "action"),
            ("Reboot", f"restart the {what} (a few minutes)", self.act_reboot, "action"),
            ("Upgrade firmware", f"running {d.get('version') or '?'}" + (
                f" · {self.app.firmware[d['mac']]['latest']} available"
                if self.app.firmware.get(d["mac"], {}).get("available") else ""), self.form_upgrade, "action"),
            ("SSH login", "show the login pushed to devices", self.act_ssh, "action"),
            ("Forget", f"factory-reset the {what} and remove it" if "reset" in caps
             else "remove it from UniCLI (the device is not reset)", self.act_forget, "danger"),
        ]
        need = {self.app.toggle_locate: "locate", self.act_reboot: "reboot", self.form_upgrade: "upgrade",
                self.act_ssh: "ssh_login"}
        actions = [a for a in actions if need.get(a[2]) is None or need[a[2]] in caps]
        return (settings if self.app.device_role() in (None, "switch", "camera") else []) + actions

    def count(self) -> int:
        return len(self.items()) if self.m.cfg else 0

    def key(self, ch) -> bool:
        if not (self.m.adopted and self.m.cfg):
            return False
        items = self.items()
        if ch in (curses.KEY_DOWN, "j", curses.KEY_UP, "k"):
            step = 1 if ch in (curses.KEY_DOWN, "j") else -1
            i = self.sel
            for _ in range(len(items)):
                i = (i + step) % len(items)
                if items[i][3] != "heading":
                    break
            self.sel = i
            return True
        if ch in ENTER or ch == "e":
            item = items[self.sel] if self.sel < len(items) else None
            if item and item[2]:
                item[2]()
            return True
        return False

    def draw(self, y: int, h: int, w: int) -> None:
        if not self.need_cfg(y):
            return
        items = self.items()
        if items[self.sel][3] == "heading":
            self.sel += 1
        lw = 24
        for i, (label, summary, _, kind) in enumerate(items[:h]):
            ry = y + i
            if kind == "heading":
                self.s.put(ry, 2, label, C.heading)
                continue
            sel = i == self.sel
            if sel:
                self.s.put(ry, 0, " " * w, C.sel)
            attr = C.sel if sel else (C.err if kind == "danger" else C.text)
            self.s.put(ry, 2, ("▸ " if sel else "  ") + label, attr)
            self.s.put(ry, 4 + lw, summary, C.sel if sel else C.dim, maxw=w - lw - 6)

    # -- settings forms --------------------------------------------------
    def _cfg_form(self, title: str, fields: list, apply, note: str = "", width: int = 64) -> None:
        def submit(v):
            return self.app.update_config(title.lower(), lambda cfg: apply(cfg, v))
        self.app.overlay = Form(title, fields, submit, width=width, note=note)

    def form_general(self) -> None:
        cfg = self.m.cfg

        def apply(c, v):
            c["name"], c["led"] = v["name"].strip(), v["led"]
        self._cfg_form("General", [Field("name", "device name", cfg.get("name", "")),
                                   Field("led", "status LEDs", cfg.get("led", True), "bool")], apply)

    def form_network(self) -> None:
        net = self.m.cfg.get("network") or {"mode": "dhcp"}
        dns = net.get("dns") or []
        static = lambda v: v["mode"] == "static"  # noqa: E731

        def apply(c, v):
            if v["mode"] == "dhcp":
                c["network"] = {"mode": "dhcp"}
            else:
                c["network"] = {"mode": "static", "ip": v["ip"].strip(), "gateway": v["gateway"].strip(),
                                "dns": [d.strip() for d in (v["dns1"], v["dns2"]) if d.strip()]}
        self._cfg_form("Management address", [
            Field("mode", "address", net["mode"], "choice", [("dhcp", "DHCP"), ("static", "static")]),
            Field("ip", "address/prefix", net.get("ip", ""), help="e.g. 10.77.0.20/24", visible=static),
            Field("gateway", "gateway", net.get("gateway", ""), visible=static,
                  help="required: without a reachable gateway the switch refuses configuration"),
            Field("dns1", "DNS server", dns[0] if dns else "", visible=static),
            Field("dns2", "DNS server 2", dns[1] if len(dns) > 1 else "", visible=static),
        ], apply, note="The switch moves to the new address and keeps informing this controller. "
                       "Going from static back to DHCP needs working device SSH.")

    def form_stp(self) -> None:
        stp = self.m.cfg.get("stp") or {}

        def apply(c, v):
            c["stp"] = {"enabled": v["enabled"], "version": v["version"], "priority": v["priority"]}
        self._cfg_form("Spanning tree", [
            Field("enabled", "enabled", stp.get("enabled", True), "bool"),
            Field("version", "protocol", stp.get("version", "rstp"), "choice", [("rstp", "RSTP"), ("stp", "STP")],
                  visible=lambda v: v["enabled"]),
            Field("priority", "bridge priority", int(stp.get("priority", 32768)), "choice", STP_PRIORITIES,
                  visible=lambda v: v["enabled"], help="lowest priority becomes the root bridge"),
        ], apply)

    def form_switching(self) -> None:
        cfg = self.m.cfg

        def apply(c, v):
            c["lldp"], c["jumbo"] = v["lldp"], v["jumbo"]
        self._cfg_form("LLDP / jumbo frames", [
            Field("lldp", "LLDP", cfg.get("lldp", True), "bool"),
            Field("jumbo", "jumbo frames", cfg.get("jumbo", False), "bool", help="allow frames up to ~9 KB"),
        ], apply)

    def form_snmp(self) -> None:
        snmp = self.m.cfg.get("snmp") or {}
        on = lambda v: v["enabled"]  # noqa: E731

        def apply(c, v):
            c["snmp"] = {"enabled": v["enabled"], "community": v["community"].strip() or "public",
                         "location": v["location"].strip(), "contact": v["contact"].strip()}
        self._cfg_form("SNMP", [
            Field("enabled", "SNMP v2c", snmp.get("enabled", False), "bool"),
            Field("community", "community", snmp.get("community", "public"), visible=on),
            Field("location", "location", snmp.get("location", ""), visible=on),
            Field("contact", "contact", snmp.get("contact", ""), visible=on),
        ], apply)

    def form_logging(self) -> None:
        cfg = self.m.cfg
        sl = cfg.get("syslog") or {}
        ntp = cfg.get("ntp") or []

        def apply(c, v):
            port = v["port"].strip() or "514"
            if not port.isdigit() or not 1 <= int(port) <= 65535:
                raise ValueError("syslog port must be 1-65535")
            c["syslog"] = {"host": v["host"].strip(), "port": int(port)}
            c["ntp"] = [s.strip() for s in (v["ntp1"], v["ntp2"]) if s.strip()]
        self._cfg_form("Syslog / NTP", [
            heading("Remote syslog"),
            Field("host", "server", sl.get("host", ""), help="empty: no remote logging"),
            Field("port", "port", str(sl.get("port", 514)), "int"),
            heading("Time"),
            Field("ntp1", "NTP server", ntp[0] if ntp else ""),
            Field("ntp2", "NTP server 2", ntp[1] if len(ntp) > 1 else ""),
        ], apply)

    def form_lags(self) -> None:
        lags = self.m.cfg.get("lags") or {}

        def apply(c, v):
            out = {}
            for i in range(1, 5):
                text = v[f"lag{i}"].strip()
                if text:
                    try:
                        out[str(i)] = {"ports": parse_ports(text)}
                    except ValueError:
                        raise ValueError(f"lag {i}: ports must look like 2,3 or 5-8") from None
            c["lags"] = out
        self._cfg_form("Link aggregation", [
            Field(f"lag{i}", f"lag {i} ports", ports_text(lags[str(i)]["ports"]) if str(i) in lags else "",
                  help="e.g. 2,3 or 5-8; empty removes the LAG") for i in range(1, 5)],
            apply, note="LACP (active). Member ports must have the same VLAN settings, "
                        "and the other end must be configured for LACP too.")

    def form_mirror(self) -> None:
        m = self.m.cfg.get("mirror")
        ports = [(int(p), f"port {p}") for p in sorted(self.m.cfg["ports"], key=int)]
        on = lambda v: v["enabled"]  # noqa: E731

        def apply(c, v):
            c["mirror"] = {"source": v["source"], "destination": v["destination"]} if v["enabled"] else None
        self._cfg_form("Port mirroring", [
            Field("enabled", "mirroring", bool(m), "bool"),
            Field("source", "copy traffic of", m["source"] if m else ports[1][0] if len(ports) > 1 else 1,
                  "choice", ports, visible=on, help="both directions are copied"),
            Field("destination", "to port", m["destination"] if m else ports[-1][0], "choice", ports,
                  visible=on, help="the analyser port; it stops switching normal traffic"),
        ], apply)

    # -- actions ---------------------------------------------------------
    def act_provision(self) -> None:
        self.app.command("provision", "provision")

    def form_camera(self) -> None:
        cfg = self.m.cfg

        def apply(c, v):
            c.update(led=v["led"], privacy=v["privacy"], motion=v["motion"], rtsp=v["rtsp"],
                     timezone=v["timezone"].strip() or None)
        self._cfg_form("Camera", [Field("led", "status LED", cfg.get("led", True), "bool"),
                                  Field("privacy", "privacy mode (lens covered)", cfg.get("privacy", False), "bool"),
                                  Field("motion", "motion detection", cfg.get("motion", True), "bool"),
                                  Field("rtsp", "RTSP / ONVIF", cfg.get("rtsp", True), "bool"),
                                  Field("timezone", "time zone", cfg.get("timezone") or "",
                                        help="e.g. America/Chicago; empty: leave the camera's")], apply)

    @staticmethod
    def _rec_text(cfg: dict) -> str:
        rec = cfg.get("recording")
        if rec is None:
            return "as set on the camera (not read yet)"
        if rec == "off":
            return "off"
        what = {"motion": "on motion, all day", "continuous": "continuous, all day",
                "schedule": "by schedule (unicli config set ... record_schedule=...)"}.get(rec, rec)
        return f"{what} · sensitivity {cfg.get('motion_sensitivity', 'medium')} · " \
               f"{'loop (overwrite oldest)' if cfg.get('loop_recording', True) else 'stop when full'}"

    @staticmethod
    def _sd_text(d: dict) -> str:
        sd = d.get("sd_card")
        if not sd:
            return "SD card: none reported"
        free = f", {sd['free'] / 1e9:.1f} GB free" if sd.get("free") is not None else ""
        return f"SD card {sd['status']}{free} · list the clips"

    def form_recording(self) -> None:
        cfg = self.m.cfg
        modes = [("off", "off"), ("motion", "on motion"), ("continuous", "continuous")]
        if cfg.get("recording") == "schedule":
            modes.append(("schedule", "by schedule (keep)"))

        def apply(c, v):
            c.update(recording=v["recording"], motion_sensitivity=v["motion_sensitivity"],
                     loop_recording=v["loop_recording"])
            if v["recording"] == "motion":
                c["motion"] = True
        self._cfg_form("Recording to the SD card", [
            Field("recording", "record", cfg.get("recording") or "off", "choice", modes,
                  help="per-hour schedules: unicli config set CAM recording=schedule record_schedule='{...}'"),
            Field("motion_sensitivity", "motion sensitivity", cfg.get("motion_sensitivity") or "medium", "choice",
                  [("low", "low"), ("medium", "medium"), ("high", "high")]),
            Field("loop_recording", "when full: overwrite the oldest", cfg.get("loop_recording", True), "bool")],
            apply)

    def form_camwatch(self) -> None:
        """The camera-motion alert rule and the clip archive (both for every camera)."""
        try:
            rule = self.app.call("alert_config")["rules"]["camera-motion"]
            ac = self.app.call("camera_archive")
        except Exception as e:  # noqa: BLE001
            self.app.say(str(e), C.err)
            return
        saved = sum(c["clips"] for c in ac["cameras"])
        size = sum(c["bytes"] for c in ac["cameras"]) / 1e9

        def submit(v):
            try:
                cd = int(v["cooldown"])
                keep, free = int(v["keep_days"]), float(v["min_free_gb"])
            except ValueError:
                return "cooldown, days and GB are numbers"
            try:
                self.app.call("alert_rule", kind="camera-motion", enabled=v["motion"], cooldown=cd,
                              person=v["person"], image=v["image"])
                ch = {k: v[k] for k in ("enabled", "dir") if v[k] != ac[k]}
                ch.update({k: x for k, x in (("keep_days", keep), ("min_free_gb", free)) if x != ac[k]})
                if ch:
                    self.app.call("camera_archive", **ch)
            except Exception as e:  # noqa: BLE001
                return str(e)
            self.app.say("motion alerts " + ("on" if v["motion"] else "off") + " · clip archive "
                         + ("on" if v["enabled"] else "off"), C.ok)
            return None
        self.app.overlay = Form("Motion alerts & clip archive (all cameras)", [
            heading("Motion alerts"),
            Field("motion", "alert on new motion clips", bool(rule.get("enabled")), "bool",
                  help="sent to the alert notifiers (unicli alerts notify); the camera must record on motion"),
            Field("cooldown", "minutes between alerts", str(rule.get("cooldown", 10)), "int",
                  visible=lambda v: v["motion"], help="per camera; 0: every clip"),
            Field("person", "only when a person is seen", bool(rule.get("person")), "bool",
                  visible=lambda v: v["motion"], help="the camera's person detection (on the camera)"),
            Field("image", "send a picture", bool(rule.get("image")), "bool", visible=lambda v: v["motion"],
                  help="the clip's busiest moment, as an ntfy attachment (needs ffmpeg)"),
            heading("Clip archive"),
            Field("enabled", "save every clip here", ac["enabled"], "bool",
                  help="the service downloads each finished clip (from the last day on)"),
            Field("dir", "directory", ac["dir"], visible=lambda v: v["enabled"],
                  help="clips go to DIR/CAMERA/YYYY-MM-DD/ (root only)"),
            Field("keep_days", "keep (days)", str(ac["keep_days"]), "int", visible=lambda v: v["enabled"]),
            Field("min_free_gb", "pause below (GB free)", f"{ac['min_free_gb']:g}", visible=lambda v: v["enabled"]),
            info(f"archived now: {saved} clip(s), {size:.2f} GB"
                 + (f"; {ac['free'] / 1e9:.0f} GB free" if ac.get("free") is not None else ""), C.dim)],
            submit, width=76)

    def act_clips(self) -> None:
        self.app.overlay = Recordings(self.app, self.m.mac, self.m.device.get("name") or "camera", self)

    def act_format_sd(self) -> None:
        name = self.m.device.get("name") or "the camera"

        def go():
            def work():
                try:
                    r = self.app.call("camera_sd", device=self.m.mac, format=True)
                    self.app.say(f"SD card formatted: {(r.get('sd_card') or {}).get('status')}", C.ok)
                except Exception as e:  # noqa: BLE001
                    self.app.say(str(e), C.err)
            self.app.say("formatting the SD card...", C.dim)
            threading.Thread(target=work, daemon=True).start()
        self.app.overlay = Confirm("format SD card", [f"Format the SD card in {name}?",
                                                      "Every recording on it is erased."], go, danger=True)

    def act_rtsp(self) -> None:
        try:
            r = self.app.call("camera_rtsp", device=self.m.mac)
        except Exception as e:  # noqa: BLE001
            self.app.say(str(e), C.err)
            return
        self.app.overlay = Message("RTSP / ONVIF", [
            ("high quality  " + r["urls"]["high"], C.accent), ("low quality   " + r["urls"]["low"], C.text),
            ("ONVIF         " + r["onvif"], C.text), "",
            (f"user {r['username']}, password {r['password']}", C.text),
            ("the camera's own account for RTSP/ONVIF, set by UniCLI", C.dim)], width=96)

    def act_drift(self) -> None:
        mac, name = self.m.mac, self.m.device.get("name") or self.m.mac

        def work():
            self.app.say("drift: reading the running configuration back...", C.warn, sticky=True)
            try:
                r = self.app.call("drift", device=mac)["devices"][0]
            except Exception as e:  # noqa: BLE001
                self.app.say(f"drift: {e}", C.err)
                return
            self.app.say("", 0)
            st = r["status"]
            if st == "drift":
                lines = [(f"{name}'s configuration was changed on the device:", C.warn), ""]
                lines += [f"  {i}" for i in r["items"][:14]]
                lines += ["", ("Re-send configuration puts UniCLI's back; to keep the change,", C.dim),
                          ("make it in UniCLI too.", C.dim)]
            else:
                lines = [{"ok": ("It runs UniCLI's configuration: nothing was changed on the device.", C.ok),
                          "provisioning": "UniCLI is still applying its own change: check again shortly.",
                          "offline": "The device is offline.",
                          "unsupported": "This kind of device cannot be checked.",
                          }.get(st, (f"Could not read it: {r.get('error')}", C.err))]
            self.app.overlay = Message(f"configuration drift: {name}", lines, width=76)
        threading.Thread(target=work, daemon=True).start()

    def act_reboot(self) -> None:
        self.app.overlay = Confirm("reboot", [f"Reboot {self.m.device.get('name') or 'the device'}?",
                                              "Traffic stops until it is back, usually a few minutes."],
                                   lambda: self.app.command("reboot", "reboot", follow=False), danger=True)

    def act_ssh(self) -> None:
        try:
            r = self.app.call("ssh_creds")
        except Exception as e:  # noqa: BLE001
            self.app.say(str(e), C.err)
            return
        self.app.overlay = Message("SSH login on managed devices", [
            ("username   " + r["username"], C.text), ("password   " + r["password"], C.accent), "",
            ("set by this controller at adoption; ubnt/ubnt no longer works", C.dim)])

    def act_forget(self) -> None:
        mac = self.m.mac
        name = self.m.device.get("name") or mac

        def go():
            try:
                self.app.call("forget", device=mac, reset=True)
            except Exception as e:  # noqa: BLE001
                return str(e)
            self.app.say(f"factory reset queued for {name}; it is removed once the switch receives it", C.warn)
            self.app.poller.wake.set()
            return None
        self.app.overlay = Confirm("forget device", [
            f"Factory-reset {name} and remove it from this controller?",
            "All its settings are erased. It comes back as a new, unadopted device."],
            go, word="forget", danger=True)

    def form_upgrade(self) -> None:
        d = self.m.device
        try:
            fetch = self.app.call("firmware_config")["fetch"]
        except Exception:  # noqa: BLE001 - an older service: devices download URLs themselves
            fetch = None

        def submit(v):
            src = v["source"].strip()
            if not src:
                return "give a file path or URL"
            params = {"sha256": v["sha256"].strip() or None}
            if v["kind"] == "file":
                path = os.path.expanduser(src)
                if not os.path.isfile(path):
                    return f"no such file: {path}"
                params["file"] = os.path.abspath(path)
                how = "The controller serves the file; the device"
            else:
                if not src.startswith(("http://", "https://")):
                    return "URL must start with http:// or https://"
                params["url"] = src
                if fetch:
                    params["fetch"] = v["fetch"]
                how = ("The controller downloads the image (or reuses its copy) and serves it; the device"
                       if v.get("fetch") == "controller" else "The device downloads the image,")
            self.app.overlay = Confirm("upgrade firmware", [
                f"Flash {os.path.basename(src)} to {d.get('name')} (running {d.get('version')})?",
                f"{how} verifies it, flashes it and reboots. Expect several minutes without traffic."],
                lambda: self.app.command("upgrade", "upgrade", follow=False, **params), danger=True)
            return None
        fw = self.app.firmware.get(d["mac"], {})
        new = fw if fw.get("available") and fw.get("url") else {}
        self.app.overlay = Form("Upgrade firmware", [
            *([info(f"{new['latest']} is out (from the last firmware check): its download URL and SHA-256 are "
                    "filled in.")]
              if new else []),
            Field("kind", "source", "url" if new else "file", "choice",
                  [("file", "local file (served by the controller)"), ("url", "URL")]),
            Field("source", "path / URL", new.get("url") or ""),
            *([Field("fetch", "downloaded by", fetch, "choice",
                     [("controller", "the controller, once for all devices (it needs internet)"),
                      ("device", "the device itself (it needs internet)")],
                     visible=lambda v: v["kind"] == "url")] if fetch else []),
            Field("sha256", "SHA-256 (optional)", new.get("sha256") or "",
                  help="checked by the controller (file, or a URL it downloads) and by the device"),
        ], submit, width=72, submit_label="next")


# ======================================================================
# Security: 802.1X and ACLs
# ======================================================================
class SecurityView(ListView):
    switch_only = True
    name = "Security"
    hints = [("↑↓", "item"), ("⏎", "edit"), ("a", "add rule"), ("x", "delete"), ("+/-", "move")]
    help = [("↑↓", "select 802.1X or an ACL rule"), ("Enter / e", "edit"), ("a", "add an ACL rule"),
            ("x / Del", "delete the rule"), ("+ / -", "move the rule up / down")]

    def rows(self) -> list[tuple]:
        acl = self.m.cfg.get("acl") or {"ip": [], "mac": []}
        return ([("dot1x", None)] + [("ip", i) for i in range(len(acl.get("ip", [])))]
                + [("mac", i) for i in range(len(acl.get("mac", [])))])

    def count(self) -> int:
        return len(self.rows()) if self.m.cfg else 0

    def key(self, ch) -> bool:
        if self.move(ch):
            return True
        if not (self.m.adopted and self.m.cfg):
            return False
        rows = self.rows()
        kind, idx = rows[min(self.sel, len(rows) - 1)]
        if ch in ENTER or ch == "e":
            self.form_dot1x() if kind == "dot1x" else self.form_rule(kind, idx)
        elif ch == "a":
            self.form_rule(kind if kind != "dot1x" else "ip", None, after=idx)
        elif ch in ("x", curses.KEY_DC) and kind != "dot1x":
            rule = self.m.cfg["acl"][kind][idx]

            def delete():
                return self.app.update_config("acl", lambda c: c["acl"][kind].pop(idx))
            self.app.overlay = Confirm("delete ACL rule", [f"Delete {kind} rule {idx + 1}?",
                                                           _acl_rule_text(kind, rule)], delete)
        elif ch in ("+", "-", "K", "J") and kind != "dot1x":
            step = -1 if ch in ("+", "K") else 1
            n = len(self.m.cfg["acl"][kind])
            j = idx + step
            if 0 <= j < n:
                def swap(c):
                    lst = c["acl"][kind]
                    lst[idx], lst[j] = lst[j], lst[idx]
                if not self.app.update_config("acl order", swap):
                    self.sel += step
        else:
            return False
        return True

    def form_dot1x(self) -> None:
        d = self.m.cfg.get("dot1x") or {}
        r = (d.get("radius") or []) + [{}, {}]
        vlans = [(None, "none")] + [(int(v), f"{v} {(n or {}).get('name', '')}".strip())
                                    for v, n in sorted(self.m.cfg["vlans"].items(), key=lambda kv: int(kv[0]))]
        on = lambda v: v["enabled"]  # noqa: E731
        own = lambda v: v["enabled"] and not v["profile"]  # noqa: E731
        try:
            names = sorted(self.app.call("radius_list"))
        except Exception:  # noqa: BLE001 -- older service
            names = []
        if d.get("profile") and d["profile"] not in names:
            names.append(d["profile"])
        profiles = [("", "servers below")] + [(n, n + (" (built-in server)" if n == "local" else "")) for n in names]
        fields = [Field("enabled", "802.1X", d.get("enabled", False), "bool"),
                  Field("profile", "RADIUS profile", d.get("profile") or "", "choice", profiles, visible=on,
                        help="unicli radius; 'local' is UniCLI's own server")]
        for i in (0, 1):
            fields += [
                Field(None, f"RADIUS server {i + 1}" + (" (optional)" if i else ""), kind="heading", visible=own),
                Field(f"ip{i}", "address", r[i].get("ip", ""), visible=own),
                Field(f"secret{i}", "shared secret", r[i].get("secret", ""), "secret", visible=own),
                Field(f"auth{i}", "auth port", str(r[i].get("auth_port", 1812)), "int", visible=own),
                Field(f"acct{i}", "accounting port", str(r[i].get("acct_port", 1813)), "int", visible=own),
            ]
        fields += [
            heading("Behaviour"),
            Field("guest", "guest VLAN", d.get("guest_vlan"), "choice", vlans, visible=on,
                  help="VLAN for clients without 802.1X"),
            Field("dynvlan", "RADIUS-assigned VLANs", d.get("dynamic_vlan", False), "bool", visible=on),
            info("Ports default to 'no authentication'; choose per-port modes in the Ports tab."),
        ]

        def apply(c, v):
            servers = []
            for i in (0, 1):
                if not v["profile"] and v[f"ip{i}"].strip():
                    servers.append({"ip": v[f"ip{i}"].strip(), "secret": v[f"secret{i}"],
                                    "auth_port": int(v[f"auth{i}"] or 1812), "acct_port": int(v[f"acct{i}"] or 1813)})
            c["dot1x"] = {"enabled": v["enabled"], "radius": servers, "guest_vlan": v["guest"],
                          "dynamic_vlan": v["dynvlan"], **({"profile": v["profile"]} if v["profile"] else {})}
        self.app.overlay = Form("802.1X", fields, lambda v: self.app.update_config("802.1X", lambda c: apply(c, v)),
                                width=64)

    def form_rule(self, kind: str, idx: int | None, after: int | None = None) -> None:
        acl = self.m.cfg.get("acl") or {"ip": [], "mac": []}
        r = acl[kind][idx] if idx is not None else {"action": "deny"}
        editing = idx is not None
        is_ip = lambda v: v["kind"] == "ip"  # noqa: E731
        is_mac = lambda v: v["kind"] == "mac"  # noqa: E731
        l4 = lambda v: v["kind"] == "ip" and v["proto"] != "ip"  # noqa: E731
        fields = [
            Field("kind", "rule type", kind, "choice", [("ip", "IP"), ("mac", "MAC")] if not editing
                  else [(kind, kind.upper())]),
            Field("action", "action", r.get("action", "deny"), "choice", [("deny", "deny"), ("permit", "permit")]),
            Field("proto", "protocol", r.get("proto", "ip"), "choice", [("ip", "any IP"), ("tcp", "TCP"),
                                                                       ("udp", "UDP")], visible=is_ip),
            Field("src", "source", r.get("src", "any") if kind == "ip" else "any", visible=is_ip,
                  help="any, an address, or address/prefix"),
            Field("src_port", "source port", r.get("src_port", "any"), visible=l4, help="any, N or N-M"),
            Field("dst", "destination", r.get("dst", "any") if kind == "ip" else "any", visible=is_ip,
                  help="any, an address, or address/prefix"),
            Field("dst_port", "destination port", r.get("dst_port", "any"), visible=l4, help="any, N or N-M"),
            Field("msrc", "source MAC", r.get("src", "any") if kind == "mac" else "any", visible=is_mac),
            Field("msrc_mask", "source mask", r.get("src_mask", "") if kind == "mac" else "", visible=is_mac,
                  help="empty: exact match"),
            Field("mdst", "destination MAC", r.get("dst", "any") if kind == "mac" else "any", visible=is_mac),
            Field("mdst_mask", "destination mask", r.get("dst_mask", "") if kind == "mac" else "",
                  visible=is_mac, help="empty: exact match"),
            Field("ethertype", "ethertype", r.get("ethertype", "") if kind == "mac" else "", visible=is_mac,
                  help="e.g. 0x86dd; empty: any"),
            Field("vlan", "VLAN", str(r.get("vlan", "")) if kind == "mac" else "", "int", visible=is_mac,
                  help="empty: any"),
            info("Rules apply to every port, first match wins; unmatched traffic is permitted."),
        ]

        def build(v) -> dict:
            if v["kind"] == "ip":
                rule = {"action": v["action"], "proto": v["proto"], "src": v["src"].strip() or "any",
                        "dst": v["dst"].strip() or "any"}
                if v["proto"] != "ip":
                    rule["src_port"] = v["src_port"].strip() or "any"
                    rule["dst_port"] = v["dst_port"].strip() or "any"
                return rule
            rule = {"action": v["action"], "src": v["msrc"].strip() or "any", "dst": v["mdst"].strip() or "any"}
            for k, f in (("src_mask", "msrc_mask"), ("dst_mask", "mdst_mask"), ("ethertype", "ethertype"),
                         ("vlan", "vlan")):
                if v[f].strip():
                    rule[k] = v[f].strip()
            return rule

        def apply(c, v):
            c.setdefault("acl", {"ip": [], "mac": []})
            lst = c["acl"].setdefault(v["kind"], [])
            if editing:
                lst[idx] = build(v)
            else:
                pos = (after + 1) if (after is not None and v["kind"] == kind) else len(lst)
                lst.insert(pos, build(v))
        self.app.overlay = Form(("edit" if editing else "add") + " ACL rule", fields,
                                lambda v: self.app.update_config("acl", lambda c: apply(c, v)), width=66)

    def draw(self, y: int, h: int, w: int) -> None:
        if not self.need_cfg(y):
            return
        cfg = self.m.cfg
        d = cfg.get("dot1x") or {}
        rows = self.rows()
        self.sel = min(self.sel, len(rows) - 1)
        sel = self.sel == 0
        if sel:
            self.s.put(y, 0, " " * w, C.sel)
        x = self.s.put(y, 2, "▸ 802.1X " if sel else "  802.1X ", C.sel if sel else C.heading)
        state = "enabled" if d.get("enabled") else "disabled"
        self.s.put(y, x + 1, state, C.sel if sel else (C.ok if d.get("enabled") else C.dim))
        cy = y + 1
        if d.get("enabled"):
            if d.get("profile"):
                self.s.put(cy, 6, f"RADIUS profile {d['profile']}", C.text)
                cy += 1
            for r in d.get("radius", []):
                self.s.put(cy, 6, f"RADIUS {r['ip']}  auth {r['auth_port']}  acct {r['acct_port']}", C.text)
                cy += 1
            self.s.put(cy, 6, f"guest VLAN {d.get('guest_vlan') or '-'} · RADIUS VLANs "
                              f"{'on' if d.get('dynamic_vlan') else 'off'}", C.text)
            cy += 1
            modes: dict[str, list] = {}
            for p, pc in sorted(cfg["ports"].items(), key=lambda kv: int(kv[0])):
                modes.setdefault(pc.get("dot1x", "force_authorized"), []).append(int(p))
            self.s.put(cy, 6, " · ".join(f"{m}: {ports_text(ps)}" for m, ps in modes.items()), C.dim, maxw=w - 8)
            cy += 1
        cy += 1
        self.s.put(cy, 2, "Access control lists", C.heading)
        self.s.put(cy, 24, "all ports · first match wins · unmatched traffic is permitted", C.dim, maxw=w - 25)
        cy += 1
        self.s.put(cy, 2, f"  {'#':>3}  {'TYPE':<5} RULE", C.dim | curses.A_UNDERLINE)
        cy += 1
        if len(rows) == 1:
            self.s.put(cy, 6, "no rules; press a to add one", C.dim)
        avail = y + h - cy
        top = max(0, self.sel - avail) if self.sel > 0 else 0
        for i, (kind, idx) in enumerate(rows[1:][top:top + avail]):
            ri = 1 + top + i
            r = cfg["acl"][kind][idx]
            s = ri == self.sel
            if s:
                self.s.put(cy, 0, " " * w, C.sel)
            self.s.put(cy, 2, f"{'▸' if s else ' '} {idx + 1:>3}  {kind:<5}", C.sel if s else C.text)
            self.s.put(cy, 14, _acl_rule_text(kind, r), C.sel if s else (C.err if r["action"] == "deny" else C.ok),
                       maxw=w - 16)
            cy += 1


# ======================================================================
# Devices
# ======================================================================
class DevicesView(ListView):
    name = "Devices"
    hints = [("↑↓", "device"), ("⏎", "manage / adopt"), ("n", "rename"), ("s", "scan")]
    help = [("↑↓", "select a device"), ("Enter", "manage it (adopted) or adopt it (new)"),
            ("n", "rename it (UniFi and RTLPlayground also take it as their hostname)"),
            ("s", "scan the network for devices (~12 s)"), ("x", "remove a non-adopted device from the list"),
            ("[ ]", "previous / next adopted device, from any tab")]

    def __init__(self, app):
        super().__init__(app)
        self.scanning = False

    def count(self) -> int:
        return len(self.m.all_devices)

    def key(self, ch) -> bool:
        if self.move(ch):
            return True
        devs = self.m.all_devices
        d = devs[min(self.sel, len(devs) - 1)] if devs else None
        if ch in ENTER or ch == "e":
            if not d:
                return True
            if d["state"] == "adopted":
                self.app.select_device(d["mac"])
                self.app.goto("Ports" if d.get("ports") or (d.get("kind") or d.get("role")) in (None, "switch")
                              else "Device")
            else:
                self.form_adopt(d)
        elif ch == "s":
            self.scan()
        elif ch == "n" and d:
            self.form_rename(d)
        elif ch in ("x", curses.KEY_DC) and d:
            if d["state"] == "adopted":
                self.app.say("use Device → Forget to remove an adopted device", C.warn)
            else:
                self.app.overlay = Confirm("remove device", [f"Remove {d['mac']} from the list?"],
                                           lambda: self._remove(d["mac"]))
        else:
            return False
        return True

    def form_rename(self, d: dict) -> None:
        if d["state"] != "adopted":
            self.app.say("adopt it first (Enter); then it can be renamed", C.warn)
            return

        def submit(v):
            try:
                r = self.app.call("rename", device=d["mac"], name=v["name"].strip())
            except Exception as e:  # noqa: BLE001
                return str(e)
            self.app.say(f"{r['old']} is now {r['name']}", C.ok)
            self.app.follow(f"{r['name']}: rename", r["mac"])
            return None
        hostname = d.get("driver") in ("unifi", "rtlplayground")
        self.app.overlay = Form(f"rename {d.get('name') or d['mac']}", [
            Field("name", "name", d.get("name") or "", replace=True,
                  help="type the new name (replaces this one); Backspace edits it"),
            info("The device also takes it as its hostname." if hostname else
                 "UniCLI's name for it; the device itself keeps its own."),
        ], submit, width=60, submit_label="rename")

    def _remove(self, mac: str) -> str | None:
        try:
            self.app.call("forget", device=mac, reset=False)
        except Exception as e:  # noqa: BLE001
            return str(e)
        self.app.poller.wake.set()
        return None

    def scan(self) -> None:
        if self.scanning:
            return
        self.scanning = True

        def work():
            self.app.say("scanning for devices (12 s)...", C.warn, sticky=True)
            try:
                found = self.app.call("discover", timeout=12)
                self.app.say(f"scan finished: {len(found)} device(s) answered", C.ok)
            except Exception as e:  # noqa: BLE001
                self.app.say(f"scan failed: {e}", C.err)
            finally:
                self.scanning = False
                self.app.poller.wake.set()
        threading.Thread(target=work, daemon=True).start()

    def form_adopt(self, d: dict) -> None:
        try:
            tpls = sorted(self.app.call("templates"))
        except Exception:  # noqa: BLE001
            tpls = []
        def submit(v):
            mac = d["mac"]

            def work():
                self.app.say(f"adopting {mac}...", C.warn, sticky=True)
                try:
                    r = self.app.call("adopt", device=mac, username=v["user"], password=v["password"],
                                      **({"template": v["template"]} if v.get("template") else {}))
                    self.app.say(f"adopting {mac}: waiting for the device...", C.warn, sticky=True)
                    w = self.app.call("wait", device=mac, timeout=300, kick=True)
                    if w.get("ok"):
                        self.app.say(f"{mac} adopted and configured", C.ok)
                        self.app.select_device(mac)
                    else:
                        self.app.say(f"{mac}: {w.get('status')} ({r.get('note', '')})", C.warn)
                except Exception as e:  # noqa: BLE001
                    self.app.say(f"adopt {mac}: {e}", C.err)
                finally:
                    self.app.poller.wake.set()
            threading.Thread(target=work, daemon=True).start()
            return None
        self.app.overlay = Form(f"adopt {d.get('model_display') or d.get('model') or ''} {d['mac']}", [
            info(f"at {d.get('ip') or '?'}, firmware {d.get('version') or '?'}"),
            Field("user", "SSH username", "ubnt", help="factory default ubnt/ubnt"),
            Field("password", "SSH password", "ubnt", "secret"),
        ] + ([Field("template", "template", "", "choice", [("", "none")] + [(n, n) for n in tpls],
                    help="switch template applied once the switch has reported its ports")] if tpls else []) + [
            info("A device already informing this controller is adopted without SSH."),
        ], submit, width=64, submit_label="adopt")

    def draw(self, y: int, h: int, w: int) -> None:
        devs = self.m.all_devices
        hdr = f"    {'MAC':<17}  {'NAME':<18} {'MODEL':<15} {'IP':<15} {'FIRMWARE':<13} {'STATE':<9} STATUS"
        self.s.put(y, 0, hdr.ljust(w), C.dim | curses.A_UNDERLINE)
        if not devs:
            self.s.put(y + 2, 4, "No devices known. Press s to scan the network.", C.dim)
            return
        self.sel = min(self.sel, len(devs) - 1)
        for i, d in enumerate(devs[:h - 3]):
            ry = y + 1 + i
            sel = i == self.sel
            if sel:
                self.s.put(ry, 0, " " * w, C.sel)
            base = C.sel if sel else C.text
            cur = d["mac"] == self.m.mac
            self.s.put(ry, 1, "▶" if cur else " ", base if sel else C.accent)
            state = d["state"] + ("" if d.get("in_sync") in (None, True) else "*")
            self.s.put(ry, 4, f"{d['mac']:<17}  {(d.get('name') or '')[:18]:<18} "
                              f"{(d.get('model_display') or d.get('model') or '')[:15]:<15} "
                              f"{(d.get('ip') or '-'):<15} {(d.get('version') or '-')[:12]:<13} ", base)
            fw = self.app.firmware.get(d["mac"], {})
            if fw.get("available"):   # newer firmware is out (unicli firmware)
                self.s.put(ry, 4 + 17 + 2 + 19 + 16 + 16 + 12, "↑", base if sel else C.warn | curses.A_BOLD)
            sa = base if sel else (C.ok if d["state"] == "adopted" else C.warn)
            x = self.s.put(ry, 4 + 17 + 2 + 19 + 16 + 16 + 14, f"{state:<9} ", sa)
            if d.get("online"):
                status, attr = "online " + fmt_dur(d.get("uptime")), C.ok
            elif d.get("last_discovered") and not d.get("last_seen"):
                status, attr = "seen " + _ago(d["last_discovered"]), C.warn
            else:
                status, attr = "offline", C.err
            self.s.put(ry, x, status, base if sel else attr)
        ny = y + min(len(devs), h - 3) + 2
        if ny < y + h:
            msg = ("scanning..." if self.scanning else
                   "▶ = the device the other tabs show.  Enter manages an adopted device or adopts a new one."
                   + ("  ↑ = newer firmware is out (Device tab: Upgrade firmware)"
                      if any(f.get("available") for f in self.app.firmware.values()) else ""))
            self.s.put(ny, 4, msg, C.dim, maxw=w - 6)


def _ago(t: float) -> str:
    return fmt_dur(time.time() - t) + " ago"


# ======================================================================
# Stats
# ======================================================================
WINDOWS = [("1h", 3600), ("6h", 21600), ("24h", 86400), ("7d", 604800)]


def summarize_port_stats(rows: list[dict]) -> dict[int, dict]:
    """Per-port averages/peaks from stored samples (rates in bits/s)."""
    by_port: dict[int, list] = {}
    for r in rows:
        by_port.setdefault(r["port"], []).append(r)
    out = {}
    for port, rs in sorted(by_port.items()):
        rx, tx, err = [], [], 0
        for a, b in zip(rs, rs[1:]):
            dt = b["ts"] - a["ts"]
            if dt <= 0 or a["rx_bytes"] is None or b["rx_bytes"] is None:
                continue
            drx, dtx = b["rx_bytes"] - a["rx_bytes"], b["tx_bytes"] - a["tx_bytes"]
            if drx < 0 or dtx < 0:
                continue
            rx.append(drx * 8 / dt)
            tx.append(dtx * 8 / dt)
            err += max(0, (b["rx_errors"] or 0) + (b["tx_errors"] or 0) - (a["rx_errors"] or 0) - (a["tx_errors"] or 0))
        out[port] = {"up": 100 * sum(r["up"] for r in rs) / len(rs),
                     "rx_avg": sum(rx) / len(rx) if rx else None, "rx_max": max(rx) if rx else None,
                     "tx_avg": sum(tx) / len(tx) if tx else None, "tx_max": max(tx) if tx else None,
                     "errors": err, "rx_total": rs[-1]["rx_bytes"], "tx_total": rs[-1]["tx_bytes"],
                     "samples": len(rs)}
    return out


class StatsView(ListView):
    name = "Stats"
    hints = [("←→", "window"), ("r", "reload")]
    help = [("← →", "change the time window (1h, 6h, 24h, 7d)"), ("r", "reload")]

    def __init__(self, app):
        super().__init__(app)
        self.win = 0
        self.data: dict | None = None
        self.loaded_at = 0.0
        self.loading = False
        self.key_for = None

    def key(self, ch) -> bool:
        if ch in (curses.KEY_RIGHT, "l"):
            self.win = min(len(WINDOWS) - 1, self.win + 1)
        elif ch in (curses.KEY_LEFT, "h"):
            self.win = max(0, self.win - 1)
        elif ch == "r":
            pass
        else:
            return False
        self.loaded_at = 0
        return True

    def maybe_load(self) -> None:
        want = (self.m.mac, self.win)
        if self.loading or not self.m.mac or (want == self.key_for and time.time() - self.loaded_at < 30):
            return
        self.loading = True

        def work():
            try:
                d = self.app.call("stats", device=want[0], since=WINDOWS[want[1]][1])
                self.data, self.key_for = d, want
            except Exception as e:  # noqa: BLE001
                self.app.say(f"stats: {e}", C.err)
            finally:
                self.loaded_at = time.time()
                self.loading = False
        threading.Thread(target=work, daemon=True).start()

    def draw(self, y: int, h: int, w: int) -> None:
        self.maybe_load()
        x = self.s.put(y, 2, "window ", C.dim)
        for i, (label, _) in enumerate(WINDOWS):
            x = self.s.put(y, x, f" {label} ", C.tab_active if i == self.win else C.tab) + 1
        if self.app.be.mode == "on-demand":
            self.s.put(y, x + 2, "on-demand: samples exist only while a controller was running", C.dim)
        d = self.data if self.key_for == (self.m.mac, self.win) else None
        if d is None:
            self.s.put(y + 2, 4, "loading..." if self.loading else "no data", C.dim)
            return
        dev = d.get("device") or []
        cy = y + 2
        if dev:
            span = dev[-1]["ts"] - dev[0]["ts"]
            self.s.put(cy, 2, f"{len(dev)} samples over {fmt_dur(span)}", C.dim)
            cy += 1
            for label, key, unit, scale in (("cpu", "cpu", "%", 100), ("mem", "mem", "%", 100),
                                            ("PoE", "poe_budget_used", "W", self.m.device.get("total_max_power") or 0)):
                vals = [r[key] for r in dev if r.get(key) is not None]
                if not vals:
                    continue
                avg, mx = sum(vals) / len(vals), max(vals)
                self.s.put(cy, 4, f"{label:<4}", C.text)
                if scale:
                    self.s.hbar(cy, 9, 20, avg / scale, C.ok)
                self.s.put(cy, 31, f"avg {avg:6.1f}{unit}   max {mx:6.1f}{unit}", C.text)
                cy += 1
            cy += 1
        ps = summarize_port_stats(d.get("ports") or [])
        if not ps:
            self.s.put(cy, 4, "no port samples in this window", C.dim)
            return
        top = max((v["rx_avg"] or 0) + (v["tx_avg"] or 0) for v in ps.values()) or 1
        bar_w = max(0, w - 86)
        hdr = f"  {'PORT':>4} {'UP':>5}  {'RX AVG':>8} {'RX PEAK':>8} {'TX AVG':>8} {'TX PEAK':>8} {'ERR':>5}" \
              f"  {'RX TOTAL':>9} {'TX TOTAL':>9}"
        self.s.put(cy, 0, hdr + ("  AVERAGE LOAD" if bar_w > 8 else ""), C.dim | curses.A_UNDERLINE)
        cy += 1
        names = {p["port"]: p.get("name") for p in self.m.ports}
        for port, v in ps.items():
            if cy >= y + h:
                break
            line = (f"  {port:>4} {v['up']:>4.0f}%  {fmt_rate(v['rx_avg']):>8} {fmt_rate(v['rx_max']):>8} "
                    f"{fmt_rate(v['tx_avg']):>8} {fmt_rate(v['tx_max']):>8} {v['errors']:>5}  "
                    f"{fmt_bytes(v['rx_total']):>9} {fmt_bytes(v['tx_total']):>9}")
            self.s.put(cy, 0, line, C.text)
            if bar_w > 8:
                load = ((v["rx_avg"] or 0) + (v["tx_avg"] or 0)) / top
                self.s.hbar(cy, len(line) + 2, min(bar_w, 30), load, C.g1000)
                if names.get(port):
                    self.s.put(cy, len(line) + 4 + min(bar_w, 30), names[port], C.dim, maxw=w - len(line) - 36)
            cy += 1


# ======================================================================
# Events
# ======================================================================
class EventsView(ListView):
    name = "Events"
    hints = [("↑↓", "scroll"), ("a", "all devices"), ("!", "open alerts"), ("x", "acknowledge"),
             ("n", "notifiers")]
    help = [("↑↓ PgUp PgDn", "scroll"), ("a", "toggle: this device / all devices and the controller"),
            ("!", "toggle: the event log / the open alerts (counted in the top bar)"),
            ("x", "alerts: acknowledge the selected alert"), ("X", "alerts: acknowledge all of them"),
            ("n", "where alerts are sent: the notifiers, with the ntfy topic to subscribe to"),
            ("", "alert rules: unicli alerts rules")]

    def __init__(self, app):
        super().__init__(app)
        self.all = False
        self.alerts_mode = False
        self.events: list[dict] = []
        self.alerts: list[dict] = []
        self.loaded_at = 0.0
        self.loading = False

    def count(self) -> int:
        return len(self.alerts) if self.alerts_mode else len(self.events)

    def show_notifiers(self) -> None:
        try:
            r = self.app.call("alert_config", show=True)
        except Exception as e:  # noqa: BLE001
            self.app.say(f"notifiers: {e}", C.err)
            return
        lines: list = []
        if not r["notify"]:
            lines += ["No notifiers: alerts stay in UniCLI (this tab, unicli alerts).", "",
                      ("add one: unicli alerts notify add webhook https://ntfy.sh/TOPIC --text", C.dim)]
        for n in r["notify"]:
            lines.append((f"{n['index']}. {n['type']}  {n.get('target') or '-'}", C.accent))
            sub = n.get("subscribe")
            if sub:
                lines += [f"   ntfy app: + (subscribe), topic {sub['topic']}",
                          f"   server {sub['server']}" + ("  (the app's default)" if sub["server"] ==
                                                          "https://ntfy.sh" else "  (Use another server)"),
                          (f"   or open {sub['server']}/{sub['topic']} in a browser", C.dim)]
            lines.append("")
        on = [k for k, v in r["rules"].items() if v.get("enabled")]
        lines += [(ln, C.dim) for ln in wrap(f"sent for: {', '.join(on) or 'nothing (no rule is on)'}", 78)]
        lines.append(("the topic is like a password: whoever has it reads these alerts", C.warn))
        self.app.overlay = Message("where alerts are sent", lines, width=84)

    def ack(self, everything: bool) -> None:
        if not self.alerts:
            self.app.say("no open alerts", C.dim)
            return
        try:
            r = self.app.call("alert_ack", all=True) if everything else \
                self.app.call("alert_ack", ids=[self.alerts[self.sel]["id"]])
        except Exception as e:  # noqa: BLE001
            self.app.say(f"acknowledge: {e}", C.err)
            return
        self.app.say(f"{r['acked']} alert(s) acknowledged; {r['open']} open", C.ok)
        self.loaded_at = 0
        self.app.refresh_alerts()

    def key(self, ch) -> bool:
        if self.move(ch):
            return True
        if type(self) is EventsView:
            if ch == "!":
                self.alerts_mode, self.sel, self.loaded_at = not self.alerts_mode, 0, 0
                return True
            if self.alerts_mode and ch in ("x", "X"):
                self.ack(ch == "X")
                return True
            if ch == "n":
                self.show_notifiers()
                return True
        if ch == "a":
            self.all = not self.all
            self.loaded_at = 0
            self.sel = 0
            return True
        return False

    def maybe_load(self) -> None:
        if self.loading or time.time() - self.loaded_at < 4:
            return
        self.loading = True
        mac, everything = self.m.mac, self.all

        def work():
            try:
                if self.alerts_mode:
                    self.alerts = self.app.call("alerts")
                    return
                ev = self.app.call("events", limit=500, device=None if everything or not mac else mac)
                self.events = sorted(ev, key=lambda e: e["id"], reverse=True)
            except Exception as e:  # noqa: BLE001
                self.app.say(f"events: {e}", C.err)
            finally:
                self.loaded_at = time.time()
                self.loading = False
        threading.Thread(target=work, daemon=True).start()

    def draw(self, y: int, h: int, w: int) -> None:
        self.maybe_load()
        if self.alerts_mode:
            return self.draw_alerts(y, h, w)
        scope = "all devices and the controller" if self.all else (self.m.device.get("name") or "this device")
        self.s.put(y, 2, f"{len(self.events)} events · {scope}", C.dim)
        names = {d["mac"]: d.get("name") or d["mac"] for d in self.m.all_devices}
        rows = h - 2
        self.sel = min(self.sel, max(0, len(self.events) - 1))
        top = max(0, min(self.sel - rows // 2, len(self.events) - rows))
        for i, e in enumerate(self.events[top:top + rows]):
            ry = y + 2 + i
            if top + i == self.sel:
                self.s.put(ry, 0, "▸", C.accent)
            draw_event(self.s, ry, 2, w - 3, e, show_device=self.all, names=names)


    def draw_alerts(self, y: int, h: int, w: int) -> None:
        n = len(self.alerts)
        self.s.put(y, 2, f"{n} open alert{'s' if n != 1 else ''} · x acknowledge the selected one · X all · "
                         "! back to the event log",
                   C.warn if n else C.dim)
        if not n:
            self.s.put(y + 2, 4, "nothing open (rules and notifiers: unicli alerts rules)", C.dim)
            return
        rows = h - 2
        self.sel = min(self.sel, n - 1)
        top = max(0, min(self.sel - rows // 2, n - rows))
        for i, a in enumerate(self.alerts[top:top + rows]):
            ry = y + 2 + i
            sel = top + i == self.sel
            if sel:
                self.s.put(ry, 0, "▸", C.accent)
            x = self.s.put(ry, 2, time.strftime("%m-%d %H:%M", time.localtime(a["ts"])), C.dim)
            x = self.s.put(ry, x + 2, f"{a['kind']:<15}", C.warn)
            self.s.put(ry, x + 1, a["message"] + (f" [{a['label']}]" if a.get("label") else ""),
                       C.sel if sel else C.text, maxw=max(0, w - x - 2))


class SiteView(EventsView):
    """Site networks: each VLAN and every device's part of it (read-only;
    change them with `unicli site`)."""
    name = "Networks"
    hints = [("↑↓", "scroll")]
    help = [("↑↓ PgUp PgDn", "scroll"),
            ("", "site VLANs are changed with: unicli site add|set|remove VLAN ...")]
    COLORS = {"ok": "ok", "n/a": "dim", "pending": "warn", "unknown": "warn", "missing": "err", "error": "err"}

    def __init__(self, app):
        super().__init__(app)
        self.status: dict = {}
        self.topo: dict = {}
        self.lines: list = []

    def count(self) -> int:
        return len(self.lines)

    def key(self, ch) -> bool:
        return self.move(ch)

    def maybe_load(self) -> None:
        if self.loading or time.time() - self.loaded_at < 4:
            return
        self.loading = True

        def work():
            try:
                self.status = self.app.call("network_status")
                self.topo = self.app.call("topology")
            except Exception as e:  # noqa: BLE001
                self.app.say(f"site: {e}", C.err)
            finally:
                self.loaded_at = time.time()
                self.loading = False
        threading.Thread(target=work, daemon=True).start()

    VIA = {"manual": "declared", "lldp": "LLDP", "fdb": "MAC table", "counters": "traffic match",
           "speed": "guess"}

    def draw(self, y: int, h: int, w: int) -> None:
        self.maybe_load()
        st = self.status
        lines = []
        if not st:
            lines.append(("note", None, "no site networks" if self.loaded_at else "loading…"))
            lines.append(("note", None, "add one with: unicli site add VLAN NAME --subnet ADDRESS/PREFIX "
                                        "[--ssid NAME --passphrase -]"))
            lines.append(("gap", None, None))
        for vid, n in st.items():
            lines.append(("head", vid, n))
            for d in n["devices"]:
                lines.append(("dev", vid, d))
            for p in n.get("paths") or []:
                lines.append(("path", vid, p))
            lines.append(("gap", vid, None))
        if self.topo:
            lines.append(("title", None, "Physical links"))
            for lk in self.topo.get("links", []):
                lines.append(("link", None, lk))
            for sg in self.topo.get("segments", []):
                lines.append(("note", None, f"unmanaged switch on {sg['at']['label']}: {', '.join(sg['devices'])}"))
            for n in self.topo.get("unplaced", []):
                lines.append(("note", None, f"{n['name']}: not placed yet (unicli link add, or wait for traffic "
                                            f"matching)"))
        self.lines = lines
        rows = h - 1
        self.sel = min(self.sel, max(0, len(lines) - 1))
        top = max(0, min(self.sel - rows // 2, len(lines) - rows))
        for i, (kind, vid, item) in enumerate(lines[top:top + rows]):
            ry = y + 1 + i
            if kind == "head":
                ok = item["converged"]
                x = self.s.put(ry, 2, f"VLAN {vid}", C.title)
                x = self.s.put(ry, x + 1, item["name"], C.text)
                self.s.put(ry, x + 2, "✓ converged" if ok else "✗ not converged", C.ok if ok else C.err)
            elif kind == "dev":
                attr = getattr(C, self.COLORS.get(item["state"], "text"))
                self.s.put(ry, 4, f"{item['role']:<7}", C.dim)
                self.s.put(ry, 12, (item["name"] or item["mac"])[:24], C.text)
                self.s.put(ry, 38, f"{item['state']:<8}", attr)
                self.s.put(ry, 48, item["detail"] or "", C.dim, maxw=w - 50)
            elif kind == "path":
                attr = getattr(C, self.COLORS.get(item["state"], "warn"))
                self.s.put(ry, 4, "path", C.dim)
                self.s.put(ry, 12, item["path"] or item["ap"], C.text, maxw=max(10, w - 40))
                x = min(w - 26, max(38, 12 + len(item["path"] or item["ap"]) + 2))
                self.s.put(ry, x, item["state"], attr)
                self.s.put(ry, x + len(item["state"]) + 2, item["detail"] or "", C.dim, maxw=max(0, w - x - 14))
            elif kind == "title":
                self.s.put(ry, 2, item, C.title)
            elif kind == "note":
                self.s.put(ry, 4, item, C.dim, maxw=w - 6)
            elif kind == "link":
                x = self.s.put(ry, 4, item["a"]["label"], C.text)
                x = self.s.put(ry, x + 1, "──", C.accent)
                x = self.s.put(ry, x + 1, item["b"]["label"], C.text)
                sp = item.get("speed") or 0
                spd = (f"{sp / 1000:g}G" if sp >= 1000 else f"{sp}M") if sp else ""
                self.s.put(ry, x + 2, f"{spd}  {self.VIA.get(item['via'], item['via'])}",
                           C.dim if item["trusted"] else C.warn)


__all__ = ["VlansView", "SwitchView", "SecurityView", "DevicesView", "StatsView", "EventsView", "SiteView",
           "summarize_port_stats", "BACKSPACE"]


PERIODS = [(86400, "last 24 hours"), (3 * 86400, "last 3 days"), (7 * 86400, "last 7 days")]


class Recordings:
    """The recordings on a camera's SD card: ↑↓ pick, ⏎/d download, a all, p period, esc close.
    Downloads run one after another (the camera serves one download at a time)."""

    def __init__(self, app, mac: str, name: str, view):
        self.app, self.mac, self.name, self.view = app, mac, name, view
        self.period, self.clips, self.sd, self.days = 0, [], None, []
        self.sel, self.closed, self.loading, self.error = 0, False, True, ""
        self.marks: dict = {}          # clip start -> (text, attr)
        self.queue: list = []
        self.lock = threading.Lock()
        self.worker = None
        self.load()

    # -- data -------------------------------------------------------------
    def load(self) -> None:
        self.loading, self.error = True, ""

        def work():
            try:
                r = self.app.call("camera_clips", device=self.mac, start=time.time() - PERIODS[self.period][0])
                self.clips = list(reversed(r["clips"]))     # newest first
                for c in self.clips:                        # downloaded before (and still there)
                    if c.get("downloaded") and self.marks.get(c["start"], ("",))[0] in ("", "failed"):
                        self.marks[c["start"]] = ("saved " + os.path.basename(c["downloaded"]), C.ok)
                self.sd, self.days = r.get("sd_card"), r.get("days") or []
                self.sel = min(self.sel, max(0, len(self.clips) - 1))
            except Exception as e:  # noqa: BLE001
                self.error = str(e)
            self.loading = False
        threading.Thread(target=work, daemon=True).start()

    def download(self, clips: list) -> None:
        last = getattr(self.view, "clip_dir", None) or os.getcwd()

        def submit(v):
            d = os.path.abspath(os.path.expanduser(v["dir"].strip() or "."))
            if not os.path.isdir(d):
                return f"{d}: not a directory"
            self.view.clip_dir = d
            with self.lock:
                for c in clips:
                    if c["start"] not in [q[0]["start"] for q in self.queue]:
                        self.queue.append((c, d))
                        self.marks[c["start"]] = ("queued", C.dim)
                if self.worker is None or not self.worker.is_alive():
                    self.worker = threading.Thread(target=self.run, daemon=True)
                    self.worker.start()
            self.app.overlay = self          # back to the list
            return None
        what = "1 recording" if len(clips) == 1 else f"{len(clips)} recordings"
        self.app.overlay = Form(f"download {what}", [
            Field("dir", "save to", last, help="a directory; files NAME-YYYYMMDD-HHMMSS.ts and .wav"),
            info("The .ts holds the video; its sound is in the .wav beside it "
                 "(mpv FILE.ts --audio-file=FILE.wav).", C.dim)], submit, width=76, submit_label="download",
            on_cancel=lambda: setattr(self.app, "overlay", self))

    def delete(self, c: dict) -> None:
        mark = self.marks.get(c["start"], ("",))[0]
        if mark.startswith(("queued", "downloading")):
            self.app.say("that recording is being downloaded", C.dim)
            return
        if not mark.startswith("saved"):
            self.app.say("that recording has no downloaded copy to delete (the camera's own "
                         "recordings go only all at once: Format SD card)", C.dim)
            return
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(c["start"]))

        def go():
            self.app.overlay = self          # back to the list
            try:
                r = self.app.call("camera_delete_download", device=self.mac, start=c["start"])
            except Exception as e:  # noqa: BLE001
                self.app.say(f"delete: {e}", C.err)
                return None
            self.marks.pop(c["start"], None)
            c["downloaded"] = None
            self.app.say(f"deleted {', '.join(os.path.basename(p) for p in r['removed'])}", C.ok)
            return None
        self.app.overlay = Confirm("delete downloaded recording", [
            f"Delete the downloaded copy of the recording of {when}?",
            mark[6:].split(" ")[0] + " and its .wav are deleted. The recording on the camera stays."],
            go, danger=True, on_cancel=lambda: setattr(self.app, "overlay", self))

    def run(self) -> None:
        while True:
            with self.lock:
                if not self.queue:
                    return
                c, d = self.queue.pop(0)
            self.marks[c["start"]] = ("downloading...", C.warn)
            try:
                r = self.app.call("camera_download", device=self.mac, start=c["start"], end=c["end"], dir=d)
                self.marks[c["start"]] = (f"saved {os.path.basename(r['file'])} {r['bytes'] / 1e6:.1f} MB"
                                          + ("" if r["complete"] else " (cut short)"), C.ok)
                self.app.say(f"saved {r['file']}", C.ok)
            except Exception as e:  # noqa: BLE001
                self.marks[c["start"]] = ("failed", C.err)
                self.app.say(f"download: {e}", C.err)

    # -- keys and drawing -----------------------------------------------------
    def key(self, ch) -> None:
        if ch == ESC:
            self.closed = True
        elif ch in (curses.KEY_DOWN, "j"):
            self.sel = min(len(self.clips) - 1, self.sel + 1)
        elif ch in (curses.KEY_UP, "k"):
            self.sel = max(0, self.sel - 1)
        elif ch in ("p", "P"):
            self.period = (self.period + 1) % len(PERIODS)
            self.load()
        elif ch in ("r", "R"):
            self.load()
        elif self.clips and not self.loading and (ch in ENTER or ch in ("d", "D")):
            self.download([self.clips[self.sel]])
        elif self.clips and not self.loading and ch in ("x", "X", curses.KEY_DC):
            self.delete(self.clips[self.sel])
        elif self.clips and not self.loading and ch in ("a", "A"):
            todo = [c for c in reversed(self.clips)      # oldest first; not those saved already
                    if not self.marks.get(c["start"], ("",))[0].startswith(("saved", "queued", "downloading"))]
            if todo:
                self.download(todo)
            else:
                self.app.say("every recording listed is saved already", C.dim)

    def draw(self, s) -> None:
        h, _ = s.size
        rows = max(3, min(max(len(self.clips), 1), h - 12))
        y, x, bh, bw = s.popup(rows + 7, 96, f"recordings: {self.name}")
        sd = "" if self.loading else SwitchView._sd_text({"sd_card": self.sd}).split(" · ")[0]
        head = f"{PERIODS[self.period][1]}: " + ("asking the camera..." if self.loading else
                                                f"{len(self.clips)} recording(s)")
        s.put(y + 1, x + 2, head, C.accent, maxw=bw - 4)
        if sd:
            s.put(y + 1, x + bw - len(sd) - 3, sd, C.dim)
        fmt = lambda t: time.strftime("%m-%d %H:%M:%S", time.localtime(t))  # noqa: E731
        if self.error:
            s.put(y + 3, x + 2, "✕ " + self.error, C.err, maxw=bw - 4)
        elif not self.clips and not self.loading:
            s.put(y + 3, x + 2, "none (p: a longer period)", C.dim)
        top = max(0, min(self.sel - rows // 2, len(self.clips) - rows))
        for i, c in enumerate(self.clips[top:top + rows]):
            sel = top + i == self.sel
            line = f"{' ▸ ' if sel else '   '}{fmt(c['start'])}  {c['seconds']:>5d} s  {'person' if c.get('person') else c['kind']:<10}"
            s.put(y + 3 + i, x + 1, line.ljust(42), C.sel if sel else C.text, maxw=bw - 2)
            mark = self.marks.get(c["start"])
            if mark:
                s.put(y + 3 + i, x + 44, mark[0], mark[1], maxw=bw - 46)
        if self.days:
            d0 = self.days[0]
            s.put(y + bh - 3, x + 2, f"{len(self.days)} day(s) with recordings, from {d0[:4]}-{d0[4:6]}-{d0[6:]}",
                  C.dim, maxw=bw - 4)
        if os.geteuid() != 0:
            s.put(y + bh - 2, x + 2, "you can save and delete only in folders you own", C.dim, maxw=bw - 4)
        keys = " ⏎/d download  a all not saved  x delete download  p period  esc close "
        s.put(y + bh - 1, x + bw - len(keys) - 2, keys, C.accent)
