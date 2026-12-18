"""TP-Link Easy Smart switches (TL-SG1024DE, TL-SG108E, ...) through their
web interface: 802.1Q VLANs and PVIDs, port status and packet counters.

These switches have no MAC table and no LLDP that the driver can read:
UniCLI places them in the topology from the other devices' tables, by
matching traffic counters, or from `unicli link add`.

Adoption imports the switch's current VLANs and PVIDs as its desired
configuration, so adopting changes nothing.  Site VLANs are added to the
switch only on ports that need them (the path between the router and the
access points, see controller._enforce_paths) or that the configuration
lists.  A VLAN without member ports is not created (the switch ignores
those).

Lock-out guard: the port that leads to the controller keeps VLAN 1
untagged.  If UniCLI does not know which port that is, it refuses to
change VLAN 1 membership on any port that is up.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time

from ...errors import APIError
from ..base import PushDriver, port_status
from . import discovery
from .client import SPEEDS, EasySmart, EasySmartError, mask_ports


def _mac(s: str) -> str:
    return s.strip().lower().replace("-", ":")


def _vname(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "", name.replace(" ", "_"))[:10] or "vlan"


class EasySmartDriver(PushDriver):
    name = "easysmart"
    title = "TP-Link Easy Smart switch"
    site_role = "switch"
    capabilities = frozenset({"vlans", "reboot", "static_ip"})
    template_keys = ("vlans", "management_vlan")  # STP, LLDP, SNMP, ... are left as they are
    template_port_keys = ("native_vlan", "tagged")
    poe_modes: tuple = ()
    max_lags = 0
    default_login = ("admin", "admin")
    poll_interval = 30

    def __init__(self, ctl):
        super().__init__(ctl)
        self._clients: dict = {}

    def connect(self, host: str, username: str, password: str):
        return EasySmart(host, username, password)

    def client(self, dev: dict):
        key = (dev["ip"], dev["adopt_user"], dev["adopt_pass"])
        c = self._clients.get(dev["mac"])
        if c is None or c[0] != key:
            c = (key, self.connect(*key))
            self._clients[dev["mac"]] = c
        return c[1]

    def firmware_check(self, dev: dict, fresh: bool = False) -> dict | None:
        return {"latest": None, "available": None, "url": None, "note": "TP-Link publishes no machine-readable firmware list: see its support page for the model"}

    def backup(self, dev: dict) -> list[tuple[str, bytes]]:
        # a login of its own: the poller's session is left alone
        c = self.connect(dev["ip"], dev["adopt_user"], dev["adopt_pass"])
        try:
            return [("config.cfg", c.backup())]
        except EasySmartError as e:
            raise APIError(str(e)) from None
        finally:
            c.logout()

    def stop(self) -> None:
        for _, c in self._clients.values():
            c.logout()

    def discover(self, timeout: float) -> None:
        """Easy Smart switches answer a UDP broadcast whatever their address."""
        self.discovering = True
        try:
            for r in discovery.discover(min(timeout, 5)):
                self.ctl.on_discovery({"mac": r["mac"], "ip": r["ip"], "seen": time.time(),
                                       "model": r["model"], "model_display": r["model"],
                                       "version": r["firmware"], "hostname": r["hostname"],
                                       "default": None}, self.name)
        except OSError as e:
            self.ctl.store.event(None, "discovery", f"Easy Smart discovery failed: {e}")
        finally:
            self.discovering = False

    # ------------------------------------------------------------------
    # reading
    # ------------------------------------------------------------------
    @staticmethod
    def read(c) -> dict:
        """Everything the driver uses, in one session."""
        return {"system": c.sysinfo(), "ports": c.port_settings(), "stats": c.port_stats(),
                "qvlan": c.vlans(), "pvid": c.pvids(), "ip": c.ip_settings()}

    @staticmethod
    def nports(raw: dict) -> int:
        return int(raw.get("qvlan", {}).get("portNum") or raw.get("ports", {}).get("max_port_num") or 0)

    @classmethod
    def switch_vlans(cls, raw: dict) -> dict[int, dict]:
        """vid -> {"name", "untagged": set(ports), "tagged": set(ports)}."""
        q, n = raw.get("qvlan", {}), cls.nports(raw)
        count = int(q.get("count", len(q.get("vids", []))))
        out = {}
        for i in range(count):
            vid = int(q["vids"][i])
            out[vid] = {"name": (q.get("names") or [""] * count)[i] or "",
                        "untagged": set(mask_ports(q["untagMbrs"][i], n)),
                        "tagged": set(mask_ports(q["tagMbrs"][i], n))}
        return out

    @classmethod
    def switch_pvids(cls, raw: dict) -> dict[int, int]:
        pv = raw.get("pvid", {}).get("pvids") or []
        return {i: int(v) for i, v in enumerate(pv[:cls.nports(raw)], 1)}

    def adopt(self, dev, host, username, password) -> dict:
        if not host:
            raise APIError("give the switch's address")
        username = username or self.default_login[0]
        password = password or self.default_login[1]
        c = self.connect(host, username, password)
        try:
            raw = self.read(c)  # also proves this is a web interface the driver knows
        except EasySmartError as e:
            raise APIError(f"{host}: {e}") from None
        finally:
            c.logout()
        si = raw["system"]
        mac = _mac(si.get("macStr", ""))
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise APIError(f"{host} did not report its MAC address")
        model = (si.get("hardwareStr") or "").split(" ")[0] or "Easy Smart"
        with self.ctl.lock:
            cur = self.store.get_device(mac)
            if cur and cur["state"] == "adopted":
                raise APIError(f"{mac} is already adopted")
            self.store.upsert_device(mac, driver=self.name, state="adopted", ip=host, adopted_at=time.time(),
                                     model=model, model_display=model, version=si.get("firmwareStr"),
                                     name=si.get("descriStr") or model, adopt_user=username,
                                     adopt_pass=password, last_inform=json.dumps(raw), last_seen=time.time(),
                                     cfgversion=None, provision_error=None, desired_cfg=None)
            dev = self.store.get_device(mac)
            self.store.upsert_device(mac, desired_cfg=json.dumps(self.import_config(dev)))
            self.store.event(mac, "adopted", f"{model} at {host} (hardware {si.get('hardwareStr')}, "
                                             f"firmware {si.get('firmwareStr')}); its VLANs were imported")
            self.ctl.cond.notify_all()
        self.changed(mac)
        return {"mac": mac, "note": "the switch's current VLANs and PVIDs were imported; nothing was changed"}

    def poll(self, dev: dict) -> tuple[dict, dict]:
        c = self.client(dev)
        try:
            raw = self.read(c)
        finally:
            c.logout()  # free the switch's few admin sessions
        si = raw["system"]
        return raw, {"version": si.get("firmwareStr"), "hostname": si.get("descriStr")}

    def info(self, dev: dict) -> dict:
        si = self.raw(dev).get("system", {})
        return {"hostname": si.get("descriStr"), "netmask": si.get("netmaskStr"),
                "hardware": si.get("hardwareStr"), "gateway": si.get("gatewayStr")}

    def ports(self, dev: dict) -> list[dict]:
        raw = self.raw(dev)
        ps, st = raw.get("ports", {}), raw.get("stats", {})
        pkts = st.get("pkts") or []
        names = {}
        if dev.get("desired_cfg"):
            names = {k: v.get("name") for k, v in json.loads(dev["desired_cfg"]).get("ports", {}).items()}
        def at(key, i, default):
            v = ps.get(key) or []
            return v[i - 1] if len(v) >= i else default
        out = []
        for i in range(1, self.nports(raw) + 1):
            speed, full = SPEEDS.get(int(at("spd_act", i, 0) or 0), (0, False))
            c = pkts[4 * (i - 1):4 * i] if len(pkts) >= 4 * i else [None] * 4
            out.append(port_status(port=i, name=names.get(str(i)) or f"Port {i}", enabled=bool(at("state", i, 1)),
                                   up=bool(speed), speed=speed, full_duplex=full,
                                   tx_packets=c[0], tx_errors=c[1], rx_packets=c[2], rx_errors=c[3]))
        return out

    # ------------------------------------------------------------------
    # configuration (the neutral model of unicli/devcfg.py)
    # ------------------------------------------------------------------
    def import_config(self, dev: dict) -> dict:
        """The switch's current state as a configuration."""
        raw = self.raw(dev)
        vl, pv = self.switch_vlans(raw), self.switch_pvids(raw)
        if not int(raw.get("qvlan", {}).get("state") or 0):
            vl = {1: {"name": "default", "untagged": set(range(1, self.nports(raw) + 1)), "tagged": set()}}
            pv = {p: 1 for p in range(1, self.nports(raw) + 1)}
        ports = {}
        for p in range(1, self.nports(raw) + 1):
            native = pv.get(p, 1)
            ports[str(p)] = {"name": f"Port {p}", "enabled": True, "poe": None, "native_vlan": native,
                             "tagged": sorted(v for v, x in vl.items() if p in x["tagged"] and v != native)
                             or "none", "isolation": False, "speed": "auto"}
        vlans = {str(v): {"name": x["name"] or ("default" if v == 1 else f"vlan{v}")} for v, x in vl.items()}
        for vid, n in self.ctl.networks().items():  # site VLANs are known, but on no port yet
            if vid != "0":  # untagged: not a VLAN
                vlans.setdefault(vid, {"name": n["name"]})
        return {"name": dev.get("name") or "switch", "led": True, "management_vlan": 1, "ntp": [],
                "network": self._network(raw),
                "syslog": {"host": "", "port": 514}, "stp": {"enabled": False, "version": "rstp", "priority": 32768},
                "lldp": False, "jumbo": False,
                "snmp": {"enabled": False, "community": "public", "location": "", "contact": ""},
                "vlans": vlans, "ports": ports}

    def default_config(self, dev: dict) -> dict:
        return self.import_config(dev)

    @staticmethod
    def _network(raw: dict) -> dict:
        """The switch's management address as a configuration section."""
        ip = raw.get("ip") or {}
        if not ip or int(ip.get("state") or 0) == 1:
            return {"mode": "dhcp"}
        prefix = ipaddress.IPv4Network(f"0.0.0.0/{ip['netmaskStr']}").prefixlen
        return {"mode": "static", "ip": f"{ip['ipStr']}/{prefix}", "gateway": ip.get("gatewayStr") or "",
                "dns": []}

    @staticmethod
    def _same_network(a: dict, b: dict) -> bool:
        a, b = a or {"mode": "dhcp"}, b or {"mode": "dhcp"}
        if a["mode"] != b["mode"]:
            return False
        return a["mode"] == "dhcp" or (a.get("ip"), a.get("gateway")) == (b.get("ip"), b.get("gateway"))

    def plan(self, cfg: dict) -> tuple[dict[int, dict], dict[int, int]]:
        """Configuration -> ({vid: {"name", "untagged", "tagged"}}, {port: pvid}).
        VLANs without members are left out (except VLAN 1)."""
        vl: dict[int, dict] = {int(v): {"name": _vname(x.get("name") or f"vlan{v}"), "untagged": set(),
                                        "tagged": set()} for v, x in cfg["vlans"].items()}
        pvid = {}
        for pidx, p in cfg["ports"].items():
            port, native = int(pidx), p.get("native_vlan")
            pvid[port] = int(native)
            vl[int(native)]["untagged"].add(port)
            t = p.get("tagged", "all")
            tagged = [int(v) for v in cfg["vlans"]] if t == "all" else [] if t == "none" else t
            for v in tagged:
                if int(v) != int(native):
                    vl[int(v)]["tagged"].add(port)
        return {v: x for v, x in vl.items() if v == 1 or x["untagged"] or x["tagged"]}, pvid

    def validate(self, cfg: dict, dev: dict) -> dict:
        cfg = super().validate(cfg, dev)
        raw = self.raw(dev)
        if int(cfg.get("management_vlan", 1)) != 1:
            raise APIError("Easy Smart switches are managed on VLAN 1")
        for pidx, p in cfg["ports"].items():
            if p.get("native_vlan") is None:
                raise APIError(f"port {pidx}: Easy Smart ports need an untagged (native) VLAN")
            if p.get("enabled") is False or p.get("isolation") or p.get("speed", "auto") != "auto" or \
                    p.get("dot1x", "force_authorized") != "force_authorized":
                raise APIError(f"port {pidx}: UniCLI sets only VLANs on Easy Smart switches "
                               "(enabled, speed, isolation and 802.1X stay as they are)")
        vl, pvid = self.plan(cfg)
        limit = int(raw.get("qvlan", {}).get("maxVids") or 32)
        if len(vl) > limit:
            raise APIError(f"the switch holds at most {limit} VLANs ({len(vl)} have member ports)")
        # lock-out guard
        up = {p["port"] for p in self.ports(dev) if p["up"]}
        home = self.ctl.port_toward_controller(dev["mac"])
        if home is not None:
            if pvid.get(home) != 1:
                raise APIError(f"port {home} leads to the controller and must keep VLAN 1 untagged")
        else:
            cur_vl, cur_pv = self.switch_vlans(raw), self.switch_pvids(raw)
            for port in sorted(up):
                was = cur_pv.get(port) == 1 and port in cur_vl.get(1, {}).get("untagged", set())
                if was and pvid.get(port) != 1:
                    raise APIError(f"port {port} is up and UniCLI does not know which port leads to the "
                                   f"controller, so VLAN 1 stays untagged on it (declare the uplink with "
                                   f"unicli link add)")
        return cfg

    def desired_version(self, dev: dict) -> str | None:
        vl, pvid = self.plan(self.ctl.cfg(dev))
        net = self.ctl.cfg(dev).get("network")
        doc = {"vlans": {v: [x["name"], sorted(x["untagged"]), sorted(x["tagged"])] for v, x in vl.items()},
               "pvid": pvid}
        if net:  # absent: the address is left as it is
            doc["network"] = [net["mode"], net.get("ip"), net.get("gateway")]
        return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()[:16]

    def drift(self, dev: dict) -> list[str] | None:
        raw = self.raw(dev)          # polled every 30 s
        if not raw:
            return None
        vl, pvid = self.plan(self.ctl.cfg(dev))
        return self._differences(raw, vl, pvid)

    def _differences(self, raw: dict, vl: dict, pvid: dict) -> list[str]:
        cur_vl, cur_pv = self.switch_vlans(raw), self.switch_pvids(raw)
        diff = []
        if not int(raw.get("qvlan", {}).get("state") or 0) and (set(vl) != {1} or set(pvid.values()) != {1}):
            diff.append("802.1Q VLANs are off")
        for v, x in vl.items():
            c = cur_vl.get(v)
            if not c or c["untagged"] != x["untagged"] or c["tagged"] != x["tagged"]:
                diff.append(f"VLAN {v} members")
        for v in set(cur_vl) - set(vl) - {1}:
            diff.append(f"VLAN {v} should not exist")
        for p, v in pvid.items():
            if cur_pv.get(p) != v:
                diff.append(f"port {p} PVID {cur_pv.get(p)} instead of {v}")
        return diff

    def apply(self, dev: dict) -> None:
        cfg = self.ctl.cfg(dev)
        self.validate(cfg, dev)
        vl, pvid = self.plan(cfg)
        c = self.client(dev)
        try:
            raw = self.read(c)
            if not self._differences(raw, vl, pvid):
                c.logout()
                want = cfg.get("network")
                if want and raw.get("ip") and not self._same_network(self._network(raw), want):
                    self._move(dev, c, want)
                return
            n = self.nports(raw)
            if not int(raw["qvlan"].get("state") or 0):
                c.vlan_enable()
                time.sleep(1)
                raw = self.read(c)
            cur = self.switch_vlans(raw)

            def types(x):
                return {**{p: 1 for p in x["tagged"]}, **{p: 0 for p in x["untagged"]}}
            # members first (a PVID must point at a VLAN the port is in), VLAN 1 last
            for v, x in sorted(vl.items()):
                c_ = cur.get(v)
                if v != 1 and (not c_ or c_["untagged"] != x["untagged"] or c_["tagged"] != x["tagged"]
                               or _vname(c_["name"]) != x["name"]):
                    c.vlan_set(v, x["name"], types(x), n)
            cur_pv = self.switch_pvids(raw)
            by_vid: dict[int, list] = {}
            for p, v in pvid.items():
                if cur_pv.get(p) != v:
                    by_vid.setdefault(v, []).append(p)
            for v, ports in sorted(by_vid.items()):
                c.pvid_set(ports, v)
            if 1 in vl and (cur.get(1, {}).get("untagged") != vl[1]["untagged"]
                            or cur.get(1, {}).get("tagged") != vl[1]["tagged"]):
                c.vlan_set(1, _vname(cur.get(1, {}).get("name") or "default"), types(vl[1]), n)
            for v in sorted(set(cur) - set(vl) - {1}):
                c.vlan_delete(v)
            raw = self.read(c)
        except EasySmartError as e:
            raise APIError(str(e)) from None
        finally:
            c.logout()
        left = self._differences(raw, vl, pvid)
        if left:
            raise APIError("the switch did not take the change: " + "; ".join(left[:4]))
        want = cfg.get("network")
        if want and raw.get("ip") and not self._same_network(self._network(raw), want):
            self._move(dev, c, want)

    def _move(self, dev: dict, c, want: dict) -> None:
        """Change the management address, then find the switch again (UDP
        discovery works whatever its address) and record where it went."""
        if want["mode"] == "dhcp":
            c.ip_set(True)
        else:
            iface = ipaddress.IPv4Interface(want["ip"])
            c.ip_set(False, str(iface.ip), str(iface.netmask), want.get("gateway") or "")
        self.store.event(dev["mac"], "network", "management address set to " +
                         ("DHCP" if want["mode"] == "dhcp" else want["ip"]))
        deadline = time.time() + 90
        while time.time() < deadline:
            time.sleep(5)
            try:
                found = [r for r in discovery.discover(3) if r["mac"] == dev["mac"]]
            except OSError:
                found = []
            r = found[0] if found else None
            if r and r["ip"] and (want["mode"] == "dhcp" and r.get("dhcp") is not False and
                                  r["ip"] != dev["ip"] or want["mode"] == "static"
                                  and r["ip"] == str(ipaddress.IPv4Interface(want["ip"]).ip)):
                with self.ctl.lock:
                    self.store.upsert_device(dev["mac"], ip=r["ip"])
                    self.store.event(dev["mac"], "network", f"now at {r['ip']}")
                    self.ctl.cond.notify_all()
                return
        raise APIError("the switch did not reappear with its new address within 90 s "
                       "(unicli discover shows where it is)")

    def expand(self, dev: dict, cmd: dict) -> list[dict]:
        if cmd["action"] == "reboot":
            try:
                self.client(dev).reboot()
            except EasySmartError as e:
                raise APIError(str(e)) from None
            self.store.event(dev["mac"], "command", "reboot")
        return []
