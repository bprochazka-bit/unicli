"""Switches running the RTLPlayground firmware (Realtek RTL8372/RTL8373
switches; https://github.com/RTLPlayground/firmware), through its JSON API.

What the driver manages: hostname, login password, management address
(DHCP or static) and management VLAN, VLANs with names, untagged/tagged
members and PVIDs, port names, enable and speed, port isolation, LACP link
aggregation, one port mirror, STP (on/off, version, bridge priority),
LLDP, jumbo frames, NTP and syslog.  It reads status, 64-bit port counters, the MAC table
and LLDP neighbours.

How a configuration is applied: the driver renders it as the firmware's
own startup configuration (console commands, one per line), reads the
switch's running state, sends only the commands for what differs (so a
port is never re-negotiated for nothing), stores the rendered startup
configuration and reads both back.  If the switch's running state later
drifts from the configuration, it is applied again.

Adoption imports the switch's current state as its desired configuration,
so adopting changes nothing but the login. With firmware that has signed
requests (GET /auth answers), UniCLI gives the switch an API key of its own
(stored in the device's authkey), signs every request with it from then
on, and switches password login off: no password or session cookie
crosses the network again, and the startup configuration carries no
password. The key itself crosses the network once, when it is set, over
the password login. With older firmware the switch's password becomes the
site's device password (as UniFi devices get the site's SSH login).

Lock-out guard: the port that leads to the controller keeps the management
VLAN as it carries it now.  If UniCLI does not know which port that is, no
port that is up may change how it carries the management VLAN.

Known limits of the firmware: no PoE, no 802.1X, no ACLs, no SNMP; SFP
ports cannot be switched off or set to a fixed speed; one NTP server.
LAGs are always LACP (UniCLI's model). Jumbo frames are the firmware's
default; with them off UniCLI limits every port to 1536-byte frames.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import time

from ... import devcfg
from ...errors import APIError
from ..base import PushDriver, port_status
from .client import AuthError, RTLPError, RTLPlayground

FACTORY_IP = "192.168.10.247"   # config.txt of the firmware
FACTORY_PASSWORD = "1234"
IMAGE_SIZE = 524288
# frame size limits: the firmware's default (and maximum), and UniCLI's
# limit with jumbo frames off (a VLAN-tagged 1500-byte frame fits)
MTU_JUMBO = 16383
MTU_STANDARD = 1536

# speed in Mb/s -> the firmware's speed word
SPEED_WORD = {10: "10m", 100: "100m", 1000: "1g", 2500: "2g5", 5000: "5g", 10000: "10g"}
# advertised modes in /ports.json -> (Mb/s, duplex)
ADV = {"10M-HD": (10, "half"), "10M-FD": (10, "full"), "100M-HD": (100, "half"), "100M-FD": (100, "full"),
       "1G": (1000, "full"), "2.5G": (2500, "full"), "5G": (5000, "full"), "10G": (10000, "full")}
STP_STATE = {0: "disabled", 1: "blocking", 2: "learning", 3: "forwarding", 4: "discarding"}
_PW_RE = re.compile(r"^[A-Za-z0-9._~-]{1,20}$")


def _hex(v) -> int | None:
    try:
        return int(str(v), 16) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        return None


def _link_speed(s: str) -> int:
    """'1000M', '2.5G', '10G', 'DOWN' -> Mb/s (0: down)."""
    m = re.fullmatch(r"([\d.]+)\s*([MG])", (s or "").strip().upper())
    if not m:
        return 0
    return int(float(m.group(1)) * (1000 if m.group(2) == "G" else 1))


def _vname(name: str) -> str:
    """A VLAN name the firmware takes: a letter, then letters, digits, _ or -."""
    n = re.sub(r"[^A-Za-z0-9_-]", "", (name or "").replace(" ", "_"))
    n = re.sub(r"^[^A-Za-z]+", "", n)
    return n[:16]


def _hostname(name: str) -> str:
    n = re.sub(r"[^A-Za-z0-9._-]", "", (name or "").replace(" ", "-"))
    return n[:23] or "switch"


def _pname(name: str) -> str:
    return re.sub(r"[^\x20-\x7e]|[\"\\]", "", name or "")[:31].strip()


class RTLPlaygroundDriver(PushDriver):
    name = "rtlplayground"
    title = "RTLPlayground switch"
    site_role = "switch"
    capabilities = frozenset({"vlans", "lags", "mirror", "reboot", "reset", "upgrade", "static_ip"})
    template_keys = ("management_vlan", "ntp", "syslog", "stp", "lldp", "jumbo", "vlans", "lags", "mirror")
    template_port_keys = ("name", "enabled", "native_vlan", "tagged", "isolation", "speed")
    poe_modes: tuple = ()
    max_lags = 4
    default_login = ("", FACTORY_PASSWORD)
    poll_interval = 30

    def __init__(self, ctl):
        super().__init__(ctl)
        self._clients: dict = {}
        self._quiet_until: dict[str, float] = {}

    # ------------------------------------------------------------------
    # connection
    # ------------------------------------------------------------------
    def connect(self, host: str, password: str, key: str | None = None) -> RTLPlayground:
        return RTLPlayground(host, password, key=key)

    def client(self, dev: dict) -> RTLPlayground:
        ident = (dev["ip"], dev["adopt_pass"], dev.get("authkey"))
        c = self._clients.get(dev["mac"])
        if c is None or c[0] != ident:
            c = (ident, self.connect(*ident))
            self._clients[dev["mac"]] = c
        return c[1]

    def firmware_check(self, dev: dict, fresh: bool = False) -> dict | None:
        return {"latest": None, "available": None, "url": None, "note": "a local build: RTLPlayground publishes no releases"}

    def backup(self, dev: dict) -> list[tuple[str, bytes]]:
        """The startup configuration (what `config put` restores)."""
        c = self.connect(dev["ip"], dev["adopt_pass"], dev.get("authkey"))   # not the poller's session
        try:
            return [("startup.cfg", c.config().encode())]
        except RTLPError as e:
            raise APIError(f"startup configuration: {e}") from None

    def _passwords(self, dev: dict) -> list[str]:
        """Passwords the switch may have: the stored one, the site's (a
        password change may have been cut off half-way) and the factory one."""
        site = self.ctl.device_creds().get("password") or ""
        return list(dict.fromkeys(p for p in (dev.get("adopt_pass"), site, FACTORY_PASSWORD) if p))

    def _login(self, dev: dict, fresh: bool = False) -> RTLPlayground:
        """A logged-in client, recovering a password that changed or a key
        the switch lost."""
        c = self.client(dev)
        if fresh:
            c.cookie = c.epoch = None
        try:
            with c.lock:
                if not c.logged_in:
                    c.login()
            return c
        except AuthError:
            pass
        if c.key:
            info = c.auth_info()
            if info and info.get("key"):
                raise APIError(f"{dev['ip']}: the switch refuses UniCLI's API key (was it replaced?)")
            # reset by its button, or "apikey off" by hand: in with a password,
            # the next poll gives it a key again, and the configuration is
            # applied again (a factory reset loses it; applying is a no-op if not)
            with self.ctl.lock:
                self.store.upsert_device(dev["mac"], authkey=None, cfgversion=None)
                self.store.event(dev["mac"], "login", "the switch has lost its API key (factory reset?); logging "
                                                      "in with a password; its configuration will be applied again")
            dev = {**dev, "authkey": None}
        for pw in self._passwords(dev):
            if pw == c.password and not c.key:
                continue  # just refused
            alt = self.connect(dev["ip"], pw)
            try:
                alt.login()
            except AuthError:
                continue
            with self.ctl.lock:
                self.store.upsert_device(dev["mac"], adopt_pass=pw)
            self._clients[dev["mac"]] = ((dev["ip"], pw, None), alt)
            return alt
        raise APIError(f"{dev['ip']}: the switch refuses every password UniCLI knows for it")

    def stop(self) -> None:
        self._clients.clear()

    def quiet(self, dev: dict) -> bool:
        return time.time() < self._quiet_until.get(dev["mac"], 0)

    # ------------------------------------------------------------------
    # reading
    # ------------------------------------------------------------------
    @staticmethod
    def read(c: RTLPlayground) -> dict:
        """Everything the driver uses."""
        raw = {"info": c.get("/information.json"), "ports": c.get("/ports.json"),
               "traffic": c.get("/traffic.json"), "vlanlist": c.get("/vlanlist.json"),
               "isolation": c.get("/isolation.json"), "lag": c.get("/lag.json"),
               "mirror": c.get("/mirror.json"), "stp": c.get("/stp.json"), "lldp": c.get("/lldp.json"),
               "l2": c.get("/l2.json")}
        raw["vlans"] = {str(v["id"]): c.get(f"/vlan.json?vid={int(v['id'])}") for v in raw["vlanlist"]["vlan"]}
        raw["counters"] = {str(p["port"]): c.get(f"/counters.json?port={int(p['port'])}") for p in raw["ports"]}
        # the startup configuration, without the password
        raw["startup"] = [ln for ln in c.config().split("\n") if ln.strip() and not ln.startswith("passwd")]
        return raw

    def identity(self, raw: dict) -> set[str] | None:
        m = str((raw.get("info") or {}).get("mac_address") or "").lower()
        return {m} if m else None

    @staticmethod
    def port_numbers(raw: dict) -> list[int]:
        return sorted(int(p["port"]) for p in raw.get("ports", []))

    def _find_ips(self, mac: str) -> list[str]:
        """Where a switch may have gone (DHCP gave it a new address, or a
        factory reset put it back at 192.168.10.247): addresses this host's
        ARP table has the MAC at (answered recently) first, then the
        controller's DHCP leases, newest first."""
        arp = []
        try:
            with open("/proc/net/arp") as f:
                for ln in f.readlines()[1:]:
                    w = ln.split()
                    if len(w) >= 4 and w[3].lower() == mac and w[2] != "0x0":
                        arp.append(w[0])
        except OSError:
            pass
        leases = []
        try:
            with open(os.path.join(self.s.state_dir, "dnsmasq.leases")) as f:
                for ln in f:
                    w = ln.split()
                    if len(w) >= 3 and w[1].lower() == mac:
                        leases.append((int(w[0]) if w[0].isdigit() else 0, w[2]))
        except OSError:
            pass
        try:
            known = self.ctl.addresses_of(mac)       # the routers' ARP tables and leases, sightings
        except Exception:  # noqa: BLE001
            known = []
        return list(dict.fromkeys(arp + known + [ip for _, ip in sorted(leases, reverse=True)]))

    def _read(self, dev: dict) -> tuple[RTLPlayground, dict]:
        c = self._login(dev)
        try:
            return c, self.read(c)
        except AuthError:  # the password or key changed under the client
            c = self._login(dev, fresh=True)
            try:
                return c, self.read(c)
            except AuthError:
                if c.key:
                    raise APIError(f"{dev['ip']}: the switch refuses UniCLI's API key (was it replaced?)") from None
                raise

    def _secure(self, dev: dict, c: RTLPlayground) -> RTLPlayground:
        """Give the switch an API key of UniCLI's own and switch password
        login off, if the firmware has signed requests; c is logged in with
        the password. Returns the client to use from now on."""
        if c.key:
            return c
        info = c.auth_info()
        if not info:
            return c  # firmware without signed requests
        key = secrets.token_hex(32)
        c.cmd("apikey " + key)
        k = self.connect(dev["ip"], c.password, key)
        try:
            k.get("/information.json")
            k.cmd("apikey password off")
        except RTLPError as e:
            try:
                c.cmd("apikey off")
            except RTLPError:
                pass
            raise APIError(f"the switch did not take signed requests: {e}") from None
        with self.ctl.lock:
            self.store.upsert_device(dev["mac"], authkey=key)
            self.store.event(dev["mac"], "login", "UniCLI signs its requests with a key of the switch's own now; "
                                                  "password login is off")
        cur = self.store.get_device(dev["mac"]) or dev
        self._clients[dev["mac"]] = ((cur["ip"], cur["adopt_pass"], key), k)
        return k

    def poll(self, dev: dict) -> tuple[dict, dict]:
        try:
            c, raw = self._read(dev)
        except RTLPError as e:
            if isinstance(e, AuthError):
                raise
            found = None
            for ip in self._find_ips(dev["mac"]):
                if ip == dev["ip"]:
                    continue
                try:
                    c, raw = self._read({**dev, "ip": ip})
                except RTLPError:
                    continue
                if str(raw["info"].get("mac_address", "")).lower() == dev["mac"]:
                    found = ip
                    break
            if not found:
                raise
            dev = {**dev, "ip": found}
            with self.ctl.lock:
                self.store.event(dev["mac"], "network", f"found at {found}" + (
                    " (its factory address: reset?)" if found == FACTORY_IP else ""))
        inf = raw["info"]
        if inf.get("mac_address", "").lower() != dev["mac"]:
            raise APIError(f"{dev['ip']} is now another device ({inf.get('mac_address')})")
        if not c.key:
            try:
                if self._secure(dev, c).key:
                    dev = {**self.store.get_device(dev["mac"]), "ip": dev["ip"]}
            except (RTLPError, APIError) as e:
                with self.ctl.lock:
                    self.store.event(dev["mac"], "login", f"could not give the switch an API key: {e}")
        fields = {"ip": dev["ip"], "version": inf.get("sw_ver"), "hostname": inf.get("hostname")}
        want = self.desired_version(dev)
        if want and dev.get("cfgversion") == want and not self.quiet(dev):
            diff = self._differences(raw, self.plan(self.ctl.cfg(dev), raw))
            if diff:  # changed by hand on the switch: apply the configuration again
                with self.ctl.lock:
                    self.store.event(dev["mac"], "drift", "the switch differs from its configuration: "
                                     + "; ".join(diff[:3]) + "; applying it again")
                fields["cfgversion"] = None
        return raw, fields

    def info(self, dev: dict) -> dict:
        inf = self.raw(dev).get("info", {})
        temp = re.match(r"([\d.]+)", inf.get("chip_temp") or "")
        return {"hostname": inf.get("hostname"), "netmask": inf.get("ip_netmask"),
                "gateway": inf.get("ip_gateway"), "uptime": _hex(inf.get("uptime")),
                "temperature": float(temp.group(1)) if temp else None,
                "hardware": inf.get("hw_ver"), "pcb": inf.get("pcb_ver"), "firmware_built": inf.get("build_date"),
                "sfp": inf.get("sfp_slot_0") or None, "address": inf.get("ip_source"),
                "login": "API key (signed requests)" if dev.get("authkey") else "password",
                "lldp_enabled": bool(self.raw(dev).get("lldp", {}).get("on")),
                # neighbours, in the shape of the UniFi LLDP table
                "lldp": [{"local_port_idx": n["port"], "chassis_id": n["chassis"], "port_id": n["port_id"],
                          "system_name": n["name"]} for n in self.lldp(dev)]}

    def ports(self, dev: dict) -> list[dict]:
        raw = self.raw(dev)
        traffic = {int(t["port"]): t for t in raw.get("traffic", [])}
        stp = raw.get("stp", {})
        st = {int(p["p"]): p for p in stp.get("ports", []) if int(p["p"]) < 100}
        lacp = {int(p): True for lg in raw.get("lag", {}).get("lags", []) if lg.get("type") == "lacp"
                for p in lg.get("active_members", [])}
        macs: dict[int, list] = {}
        for e in raw.get("l2", []):
            if e.get("type") == "l" and int(e.get("port") or 0):
                macs.setdefault(int(e["port"]), []).append({"mac": e["mac"].lower(), "vlan": int(e["vlan"])})
        names = {}
        if dev.get("desired_cfg"):
            names = {k: v.get("name") for k, v in json.loads(dev["desired_cfg"]).get("ports", {}).items()}
        out = []
        # front-panel order: the firmware reports ports in the chip's order,
        # which on some boards is not (Binardat 2G06-04210GSM: 5 4 3 2 1 6)
        for p in sorted(raw.get("ports", []), key=lambda x: int(x["port"])):
            i = int(p["port"])
            t = traffic.get(i, {})
            speed = _link_speed(t.get("link", ""))
            c = [_hex(x) for x in raw.get("counters", {}).get(str(i), [])]
            cnt = (lambda k: c[k] if len(c) > k else None)
            def total(*ks):
                vs = [cnt(k) for k in ks]
                return None if None in vs else sum(vs)
            out.append(port_status(
                port=i, name=names.get(str(i)) or p.get("name") or f"Port {i}",
                enabled=True if p.get("isSFP") else bool(p.get("enabled")),
                up=bool(speed), speed=speed or None, full_duplex=True if speed else None,
                media="SFP+" if p.get("isSFP") else "RJ45",
                stp_state=STP_STATE.get(int(st[i]["st"])) if stp.get("on") and i in st else None,
                rx_bytes=cnt(0), tx_bytes=cnt(1), rx_packets=total(2, 3, 4), tx_packets=total(5, 6, 7),
                rx_errors=_hex(t.get("rxB")), tx_errors=_hex(t.get("txB")),
                macs=macs.get(i, []), lacp_active=lacp.get(i)))
        return out

    def fdb(self, dev: dict) -> dict[int, set[str]] | None:
        raw = self.raw(dev)
        if "l2" not in raw:
            return None
        out: dict[int, set[str]] = {p: set() for p in self.port_numbers(raw)}
        for e in raw["l2"]:
            if e.get("type") == "l" and int(e.get("port") or 0) in out:
                out[int(e["port"])].add(e["mac"].lower())
        return out

    def lldp(self, dev: dict) -> list[dict]:
        return [{"port": int(n["port"]), "chassis": n.get("chassis"), "port_id": n.get("portId"),
                 "name": n.get("sysName")}
                for n in self.raw(dev).get("lldp", {}).get("neighbors", []) or []]

    # ------------------------------------------------------------------
    # the switch's state in the neutral model
    # ------------------------------------------------------------------
    @classmethod
    def state(cls, raw: dict) -> dict:
        """What the switch runs: {"vlans": {vid: (name, untagged, tagged)},
        "pvid": {port: vid}, "ports": {port: (name, enabled, speed)},
        "isolation": {port: allowed ports}, "lags": {n: (type, ports)}, "mirror": (dst, rx, tx) | None,
        "stp": (on, type, priority), "lldp": on, "mgmt": vid, "hostname": str}"""
        vlans, pvid = {}, {}
        for vid, v in raw.get("vlans", {}).items():
            vlans[int(vid)] = (v.get("name") or "", frozenset(v.get("untagged_members", [])),
                               frozenset(v.get("tagged_members", [])))
            for p in v.get("pvid", []):
                pvid[int(p)] = int(vid)
        ports = {}
        for p in raw.get("ports", []):
            if p.get("isSFP"):  # "enabled" there means a module is in the cage
                ports[int(p["port"])] = (p.get("name") or "", True, "auto")
                continue
            adv = p.get("adv") or []
            speed = "auto"
            if len(adv) == 1 and adv[0] in ADV:
                mb, dup = ADV[adv[0]]
                speed = f"{mb}-{dup}"
            ports[int(p["port"])] = (p.get("name") or "", bool(p.get("enabled")), speed)
        isolation = {int(x["port"]): frozenset(x.get("allow", [])) for x in raw.get("isolation", [])}
        lags = {int(lg["lagNum"]) + 1: (lg.get("type"), frozenset(lg.get("members", [])))
                for lg in raw.get("lag", {}).get("lags", []) if lg.get("members")}
        m = raw.get("mirror", {})
        mirror = (int(m["mirrorPort"]), frozenset(m.get("mirror_rx", [])), frozenset(m.get("mirror_tx", []))) \
            if m.get("enabled") else None
        s = raw.get("stp", {})
        return {"vlans": vlans, "pvid": pvid, "ports": ports, "isolation": isolation, "lags": lags,
                "mirror": mirror, "stp": (bool(s.get("on")), s.get("type") or "rstp", int(s.get("prio", 8)) * 4096),
                "lldp": bool(raw.get("lldp", {}).get("on")), "mgmt": int(raw.get("vlanlist", {}).get("mgmt", 1)),
                "hostname": raw.get("info", {}).get("hostname") or "",
                # firmware newer than 4fcf95a reports what the ingress command set
                "ingress": {int(p["port"]): p["ingress"] for p in raw.get("ports", []) if p.get("ingress")},
                "mtu": {int(p["port"]): _hex(p["mtu"]) for p in raw.get("ports", []) if p.get("mtu")}}

    def import_config(self, dev: dict) -> dict:
        """The switch's current state as a configuration."""
        raw = self.raw(dev)
        st = self.state(raw)
        nums = self.port_numbers(raw)
        all_vids = set(st["vlans"])
        ports = {}
        for p in nums:
            untagged = {v for v, x in st["vlans"].items() if p in x[1]}
            tagged = {v for v, x in st["vlans"].items() if p in x[2]}
            pv = st["pvid"].get(p, 1)
            native = pv if pv in untagged else (min(untagged) if untagged else None)
            others = all_vids - ({native} if native else set())
            t = "all" if tagged and tagged == others else sorted(tagged) if tagged else "none"
            name, enabled, speed = st["ports"].get(p, ("", True, "auto"))
            iso = st["isolation"].get(p)
            ports[str(p)] = {"name": name or f"Port {p}", "enabled": enabled, "poe": None, "native_vlan": native,
                             "tagged": t, "isolation": bool(iso is not None and set(nums) - {p} - iso),
                             "speed": speed}
        vlans = {str(v): {"name": x[0] or ("default" if v == 1 else f"vlan{v}")} for v, x in st["vlans"].items()}
        for vid, n in self.ctl.networks().items():  # site VLANs are known, but on no port yet
            if vid != "0":  # untagged: not a VLAN
                vlans.setdefault(str(vid), {"name": n["name"]})
        inf = raw.get("info", {})
        if inf.get("ip_source") == "static":
            prefix = ipaddress.IPv4Network(f"0.0.0.0/{inf.get('ip_netmask', '255.255.255.0')}").prefixlen
            network = {"mode": "static", "ip": f"{inf['ip_address']}/{prefix}",
                       "gateway": inf.get("ip_gateway") or "", "dns": []}
        else:
            network = {"mode": "dhcp"}
        sl_host, _, sl_port = (inf.get("syslog_server") or "0.0.0.0:514").partition(":")
        ntp = [ln.split()[2] for ln in raw.get("startup", []) if re.match(r"ntp server \S+$", ln)]
        on, typ, prio = st["stp"]
        cfg = {"name": dev.get("name") or st["hostname"] or "switch", "led": True,
               "management_vlan": st["mgmt"] if st["mgmt"] in st["vlans"] else 1,
               "ntp": ntp[-1:], "network": network,
               "syslog": {"host": "" if sl_host in ("", "0.0.0.0") else sl_host, "port": int(sl_port or 514)},
               "stp": {"enabled": on, "version": typ if typ in ("rstp", "stp") else "rstp", "priority": prio},
               "lldp": st["lldp"], "jumbo": any(m > 9000 for m in st["mtu"].values()) if st["mtu"] else True,
               "snmp": {"enabled": False, "community": "public", "location": "", "contact": ""},
               "vlans": vlans, "ports": ports,
               "lags": {str(n): {"ports": sorted(x[1])} for n, x in st["lags"].items()}}
        if st["mirror"]:
            dst, rx, tx = st["mirror"]
            src = sorted(rx | tx)
            if src:
                cfg["mirror"] = {"source": src[0], "destination": dst}
        return cfg

    def local_login(self, dev: dict) -> dict:
        if dev.get("authkey"):
            return {"username": "", "password": None,
                    "note": "password login is off; UniCLI signs its requests with the switch's API key"}
        return {"username": "", "password": self.password(dev), "note": "its web login"}

    def default_config(self, dev: dict) -> dict:
        return self.import_config(dev)

    # ------------------------------------------------------------------
    # the plan: what the switch should run
    # ------------------------------------------------------------------
    def password(self, dev: dict) -> str | None:
        """The login the switch should have: the site's device password if
        the firmware can take it, else the one it has; None with an API key,
        where password login is off and no password is sent at all."""
        if dev.get("authkey"):
            return None
        site = self.ctl.device_creds().get("password") or ""
        return site if _PW_RE.match(site) else dev.get("adopt_pass") or FACTORY_PASSWORD

    def plan(self, cfg: dict, raw: dict) -> dict:
        """The configuration in the shape of state()."""
        nums = self.port_numbers(raw) or sorted(int(p) for p in cfg["ports"])
        # LAG members take the VLAN settings of their lowest-numbered member
        lead = {}
        for lg in (cfg.get("lags") or {}).values():
            members = sorted(int(p) for p in lg["ports"])
            for p in members:
                lead[p] = members[0]
        member = {p: devcfg.port_vlan_membership(cfg, str(lead.get(p, p))) for p in nums if str(p) in cfg["ports"]}
        vlans = {}
        for v, x in cfg["vlans"].items():
            vid = int(v)
            vlans[vid] = (_vname(x.get("name") or "") if vid != 1 else "",
                          frozenset(p for p, m in member.items() if m.get(vid) == "untagged"),
                          frozenset(p for p, m in member.items() if m.get(vid) == "tagged"))
        pvid, ports, isolation = {}, {}, {}
        isolated = {int(p) for p, x in cfg["ports"].items() if x.get("isolation")}
        for p in nums:
            pc = cfg["ports"].get(str(p), {})
            native = cfg["ports"].get(str(lead.get(p, p)), {}).get("native_vlan")
            pvid[p] = int(native) if native is not None else 1
            name = pc.get("name") or ""
            ports[p] = ("" if name == f"Port {p}" else _pname(name), pc.get("enabled", True) is not False,
                        pc.get("speed") or "auto")
            isolation[p] = frozenset((set(nums) - isolated - {p}) | {0}) if p in isolated \
                else frozenset(set(nums) | {0})
        lags = {int(n): ("lacp", frozenset(int(p) for p in lg["ports"])) for n, lg in (cfg.get("lags") or {}).items()}
        mirror = None
        if cfg.get("mirror"):
            src = frozenset({int(cfg["mirror"]["source"])})
            mirror = (int(cfg["mirror"]["destination"]), src, src)
        stp = cfg.get("stp") or {}
        sl = cfg.get("syslog") or {}
        return {"vlans": vlans, "pvid": pvid, "ports": ports, "isolation": isolation, "lags": lags,
                "mirror": mirror,
                "stp": (bool(stp.get("enabled")), stp.get("version") or "rstp", int(stp.get("priority", 32768))),
                "lldp": bool(cfg.get("lldp", True)), "mgmt": int(cfg.get("management_vlan", 1)),
                "hostname": _hostname(cfg.get("name")),
                "mtu": {p: MTU_JUMBO if cfg.get("jumbo") else MTU_STANDARD for p in nums},
                "tagged_only": frozenset(p for p in nums
                                         if cfg["ports"].get(str(lead.get(p, p)), {}).get("native_vlan") is None),
                "ntp": list(cfg.get("ntp") or [])[:1], "syslog": (sl.get("host") or "", int(sl.get("port") or 514)),
                "network": cfg.get("network") or {"mode": "dhcp"}}

    @staticmethod
    def _vlan_cmd(vid: int, x: tuple) -> str:
        name, untagged, tagged = x
        words = [f"vlan {vid}"] + ([name] if name else [])
        words += [str(p) for p in sorted(untagged)] + [f"{p}t" for p in sorted(tagged)]
        return " ".join(words)

    @staticmethod
    def _ingress(plan: dict) -> dict:
        return {p: "t" if p in plan["tagged_only"] else "a" for p in sorted(plan["pvid"])}

    @classmethod
    def _ingress_cmd(cls, plan: dict) -> str:
        return "ingress " + " ".join(f"{p}{m}" for p, m in cls._ingress(plan).items())

    @staticmethod
    def _speed_cmds(p: int, enabled: bool, speed: str) -> list[str]:
        if speed == "auto":
            out = [f"port {p} auto"]
        else:
            mb, dup = speed.split("-")
            out = [f"port {p} {SPEED_WORD[int(mb)]} {dup}"]
        return out + ([] if enabled else [f"port {p} off"])

    def render(self, plan: dict, password: str | None) -> list[str]:
        """The startup configuration, in the order the switch runs it."""
        ln = [f"hostname {plan['hostname']}"] + ([f"passwd {password}"] if password else [])
        net = plan["network"]
        if net["mode"] == "dhcp":
            ln.append("ip dhcp")
        else:
            iface = ipaddress.IPv4Interface(net["ip"])
            ln += [f"ip {iface.ip}", f"netmask {iface.netmask}", f"gw {net['gateway']}"]
            if net.get("dns"):
                ln.append("dns server " + " ".join(net["dns"][:2]))
        ln += [self._vlan_cmd(v, x) for v, x in sorted(plan["vlans"].items())]
        ln += [f"pvid {p} {v}" for p, v in sorted(plan["pvid"].items())]
        ln.append(self._ingress_cmd(plan))
        ln += [f"mtu {p} {m}" for p, m in sorted(plan["mtu"].items()) if m != MTU_JUMBO]
        for p, (name, enabled, speed) in sorted(plan["ports"].items()):
            if name:
                ln.append(f"port {p} name {name}")
            if speed != "auto" or not enabled:
                ln += [c for c in self._speed_cmds(p, enabled, speed) if c != f"port {p} auto"]
        for p, allow in sorted(plan["isolation"].items()):
            if allow != frozenset(set(plan["pvid"]) | {0}):
                ln.append(f"isolate {p} " + " ".join(str(x) for x in sorted(allow - {0}) + [0]))
        for n, (_, members) in sorted(plan["lags"].items()):
            ln.append(f"lag {n} lacp " + " ".join(str(p) for p in sorted(members)))
        if plan["mirror"]:
            dst, rx, _ = plan["mirror"]
            ln.append(f"mirror {dst} " + " ".join(str(p) for p in sorted(rx)))
        on, typ, prio = plan["stp"]
        ln += [f"stp version {typ}", f"stp prio {prio // 4096}", f"stp {'on' if on else 'off'}"]
        ln.append(f"lldp {'on' if plan['lldp'] else 'off'}")
        if plan["ntp"]:
            ln += [f"ntp server {plan['ntp'][0]}", "ntp on"]
        host, port = plan["syslog"]
        if host:
            ln += [f"syslog ip {host}", f"syslog port {port}", "syslog on"]
        if plan["mgmt"] != 1:
            ln.append(f"vlan {plan['mgmt']} mgmt")
        return ln

    # ------------------------------------------------------------------
    # validation and lock-out guard
    # ------------------------------------------------------------------
    def validate(self, cfg: dict, dev: dict) -> dict:
        cfg = super().validate(cfg, dev)
        raw = self.raw(dev)
        nums = set(self.port_numbers(raw))
        sfp = {int(p["port"]) for p in raw.get("ports", []) if p.get("isSFP")}
        for pidx, p in cfg["ports"].items():
            if int(pidx) in sfp and (p.get("enabled") is False or (p.get("speed") or "auto") != "auto"):
                raise APIError(f"port {pidx}: the firmware does not report whether an SFP port is switched off "
                               f"or its speed, so UniCLI leaves SFP ports enabled at auto speed")
            if nums and int(pidx) not in nums:
                raise APIError(f"the switch has no port {pidx}")
            if p.get("poe") not in (None,):
                raise APIError(f"port {pidx}: the switch has no PoE")
            if p.get("dot1x", "force_authorized") != "force_authorized":
                raise APIError(f"port {pidx}: RTLPlayground has no 802.1X")
            sp = p.get("speed") or "auto"
            if sp != "auto" and int(sp.split("-")[0]) not in SPEED_WORD:
                raise APIError(f"port {pidx}: speed {sp} is not supported")
        if cfg.get("snmp", {}).get("enabled"):
            raise APIError("RTLPlayground has no SNMP")
        if cfg.get("led") is False:
            raise APIError("RTLPlayground's LEDs cannot be switched off")
        prio = int((cfg.get("stp") or {}).get("priority", 32768))
        if prio % 4096 or not 0 <= prio <= 61440:
            raise APIError("STP priority must be a multiple of 4096 from 0 to 61440")
        if len(cfg.get("ntp") or []) > 1:
            raise APIError("RTLPlayground takes one NTP server")
        for v, x in cfg["vlans"].items():
            if v != "1" and x.get("name") and not _vname(x["name"]):
                raise APIError(f"VLAN {v}: the name needs a letter")
        if not raw:
            return cfg
        plan, cur = self.plan(cfg, raw), self.state(raw)
        if len("\n".join(self.render(plan, self.password(dev)))) >= 0x1000:
            raise APIError("the configuration does not fit the switch's 4 KB startup configuration")

        def carries(st: dict, p: int, vid: int) -> str | None:
            x = st["vlans"].get(vid)
            if not x:
                return None
            return "untagged" if p in x[1] else "tagged" if p in x[2] else None
        mg_old, mg_new = cur["mgmt"], plan["mgmt"]
        home = self.ctl.port_toward_controller(dev["mac"])
        if home is not None:
            was, will = carries(cur, home, mg_old), carries(plan, home, mg_new)
            if will is None:
                raise APIError(f"port {home} leads to the controller and must carry the management VLAN {mg_new}")
            if mg_old == mg_new and was and will != was:
                raise APIError(f"port {home} leads to the controller and must keep the management VLAN "
                               f"{mg_new} {was}")
            if plan["ports"].get(home, ("", True, ""))[1] is False:
                raise APIError(f"port {home} leads to the controller and cannot be disabled")
        else:
            if mg_old != mg_new:
                raise APIError("UniCLI does not know which port leads to the controller, so the management VLAN "
                               "stays as it is (declare the uplink with unicli link add)")
            for p in self.ports(dev):
                if p["up"] and carries(cur, p["port"], mg_old) != carries(plan, p["port"], mg_new):
                    raise APIError(f"port {p['port']} is up and UniCLI does not know which port leads to the "
                                   f"controller, so it keeps the management VLAN as it is (declare the uplink "
                                   f"with unicli link add)")
                if p["up"] and plan["ports"].get(p["port"], ("", True, ""))[1] is False:
                    raise APIError(f"port {p['port']} is up and UniCLI does not know which port leads to the "
                                   f"controller, so it stays enabled")
        return cfg

    def desired_version(self, dev: dict) -> str | None:
        raw = self.raw(dev)
        if not raw:
            return None
        lines = self.render(self.plan(self.ctl.cfg(dev), raw), self.password(dev))
        return hashlib.sha256("\n".join(lines).encode()).hexdigest()[:16]

    # ------------------------------------------------------------------
    # applying
    # ------------------------------------------------------------------
    def drift(self, dev: dict) -> list[str] | None:
        raw = self.raw(dev)          # polled every 30 s
        if not raw:
            return None
        return self._differences(raw, self.plan(self.ctl.cfg(dev), raw))

    def _differences(self, raw: dict, plan: dict) -> list[str]:
        return [d for d, _ in self._changes(raw, plan)]

    def _changes(self, raw: dict, plan: dict) -> list[tuple[str, list[str]]]:
        """(what differs, the commands that fix it), in the order to send them."""
        cur = self.state(raw)
        out: list[tuple[str, list[str]]] = []
        if cur["hostname"] != plan["hostname"]:
            out.append((f"hostname {cur['hostname']}", [f"hostname {plan['hostname']}"]))
        for v, x in sorted(plan["vlans"].items()):
            c = cur["vlans"].get(v)
            if c is None or c[1:] != x[1:] or (v != 1 and x[0] and c[0] != x[0]):
                out.append((f"VLAN {v} " + ("missing" if c is None else "members"), [self._vlan_cmd(v, x)]))
        for p, v in sorted(plan["pvid"].items()):
            if cur["pvid"].get(p) != v:
                out.append((f"port {p} PVID {cur['pvid'].get(p)} instead of {v}", [f"pvid {p} {v}"]))
        if cur["ingress"]:
            wrong = [p for p, m in self._ingress(plan).items() if cur["ingress"].get(p) != m]
            if wrong:
                out.append(("ingress filter on port " + ",".join(map(str, wrong)), [self._ingress_cmd(plan)]))
        for p, m in sorted(plan["mtu"].items()):
            if cur["mtu"] and cur["mtu"].get(p) != m:
                out.append((f"port {p} frame size {cur['mtu'].get(p)}", [f"mtu {p} {m}"]))
        for p, (name, enabled, speed) in sorted(plan["ports"].items()):
            cn, ce, cs = cur["ports"].get(p, ("", True, "auto"))
            if cn != name:
                out.append((f"port {p} name", [f"port {p} name {name}".rstrip()]))
            if (ce, cs if ce else "") != (enabled, speed if enabled else ""):
                out.append((f"port {p} " + ("enabled" if ce else "disabled") + (f" at {cs}" if ce else ""),
                            self._speed_cmds(p, enabled, speed)))
        full = frozenset(set(plan["pvid"]) | {0})
        for p, allow in sorted(plan["isolation"].items()):
            if cur["isolation"].get(p, full) != allow:
                out.append((f"port {p} isolation", [f"isolate {p} off"] if allow == full else
                            [f"isolate {p} " + " ".join(str(x) for x in sorted(allow - {0}) + [0])]))
        for n in range(1, self.max_lags + 1):
            want, have = plan["lags"].get(n), cur["lags"].get(n)
            if want != have:
                out.append((f"LAG {n}", [f"lag {n} d"] if not want else
                            [f"lag {n} lacp " + " ".join(str(p) for p in sorted(want[1]))]))
        if plan["mirror"] != cur["mirror"]:
            if plan["mirror"]:
                dst, rx, _ = plan["mirror"]
                out.append(("port mirror", [f"mirror {dst} " + " ".join(str(p) for p in sorted(rx))]))
            else:
                out.append(("port mirror", ["mirror off"]))
        if plan["stp"] != cur["stp"]:
            on, typ, prio = plan["stp"]
            out.append(("STP", [f"stp version {typ}", f"stp prio {prio // 4096}", f"stp {'on' if on else 'off'}"]))
        if plan["lldp"] != cur["lldp"]:
            out.append(("LLDP", [f"lldp {'on' if plan['lldp'] else 'off'}"]))
        for v in sorted(set(cur["vlans"]) - set(plan["vlans"]) - {1}):
            out.append((f"VLAN {v} should not exist", [f"vlan {v} d"]))
        if plan["mgmt"] != cur["mgmt"]:
            out.append((f"management VLAN {cur['mgmt']}", [f"vlan {plan['mgmt']} mgmt"]))
        return out

    def _service_changes(self, raw: dict, plan: dict) -> list[str]:
        """NTP and syslog: compared with the startup configuration (the
        running values are not all readable)."""
        startup = set(raw.get("startup", []))
        cmds = []
        if plan["ntp"] and f"ntp server {plan['ntp'][0]}" not in startup:
            cmds += [f"ntp server {plan['ntp'][0]}", "ntp on"]
        if not plan["ntp"] and "ntp on" in startup:
            cmds.append("ntp off")
        host, port = plan["syslog"]
        if host and f"syslog ip {host}" not in startup:
            cmds += [f"syslog ip {host}", f"syslog port {port}", "syslog on"]
        if not host and "syslog on" in startup:
            cmds.append("syslog off")
        return cmds

    @staticmethod
    def _same_network(raw: dict, net: dict) -> bool:
        inf = raw.get("info", {})
        if net["mode"] == "dhcp":
            return inf.get("ip_source") == "dhcp"
        iface = ipaddress.IPv4Interface(net["ip"])
        return (inf.get("ip_source") == "static" and inf.get("ip_address") == str(iface.ip)
                and inf.get("ip_netmask") == str(iface.netmask) and inf.get("ip_gateway") == net.get("gateway"))

    def apply(self, dev: dict) -> None:
        cfg = self.ctl.cfg(dev)
        self.validate(cfg, dev)
        try:
            c, raw = self._read(dev)
            dev = self.store.get_device(dev["mac"])
            plan = self.plan(cfg, raw)
            pw = self.password(dev)
            sent = []
            for _, cmds in self._changes(raw, plan):
                for line in cmds:
                    c.cmd(line)
                    sent.append(line)
            for line in self._service_changes(raw, plan):
                c.cmd(line)
                sent.append(line)
            lines = self.render(plan, pw)
            if not self.state(raw)["ingress"]:
                # older firmware does not report the ingress filters: always sent
                c.cmd(self._ingress_cmd(plan))
            if pw and pw != c.password:
                c.cmd(f"passwd {pw}")
                # logins made with the old password end here
                c.password = pw
                c.login()
                with self.ctl.lock:
                    self.store.upsert_device(dev["mac"], adopt_pass=pw)
                    self.store.event(dev["mac"], "login", "the switch's password is now the site's device password")
                self._clients[dev["mac"]] = ((dev["ip"], pw, None), c)
            text = "\n".join(lines) + "\n"
            if c.config().strip() != text.strip():
                c.put_config(text)
                if c.config().strip() != text.strip():
                    raise APIError("the switch did not store the startup configuration")
            raw = self.read(c)
        except RTLPError as e:
            raise APIError(str(e)) from None
        left = self._differences(raw, plan)
        if left:
            raise APIError("the switch did not take the change: " + "; ".join(left[:4]))
        if sent:
            with self.ctl.lock:
                self.store.event(dev["mac"], "config", f"{len(sent)} change(s) sent: " + "; ".join(sent[:6])
                                 + (" ..." if len(sent) > 6 else ""))
        if not self._same_network(raw, plan["network"]):
            self._move(dev, c, plan["network"])

    def _move(self, dev: dict, c: RTLPlayground, net: dict) -> None:
        """Change the management address last, then find the switch again."""
        mac = dev["mac"]
        self._quiet_until[mac] = time.time() + 90
        try:
            if net["mode"] == "dhcp":
                c.cmd("ip dhcp")
                target = None
            else:
                iface = ipaddress.IPv4Interface(net["ip"])
                c.cmd(f"netmask {iface.netmask}")
                c.cmd(f"gw {net['gateway']}")
                target = str(iface.ip)
                try:
                    c.cmd(f"ip {target}")
                except RTLPError:
                    pass  # the answer may not come back from the old address
        except RTLPError as e:
            raise APIError(f"changing the management address: {e}") from None
        self.store.event(mac, "network", "management address set to "
                         + ("DHCP" if net["mode"] == "dhcp" else net["ip"]))
        deadline = time.time() + 90
        while time.time() < deadline:
            time.sleep(5)
            for ip in [target] if target else self._find_ips(mac):
                probe = self.connect(ip, c.password, c.key.hex() if c.key else None)
                try:
                    inf = probe.get("/information.json")
                except RTLPError:
                    continue
                if inf.get("mac_address", "").lower() == mac and \
                        (net["mode"] == "static" or inf.get("ip_source") == "dhcp"):
                    break
            else:
                continue
            with self.ctl.lock:
                self.store.upsert_device(mac, ip=ip)
                self.store.event(mac, "network", f"now at {ip}")
                self.ctl.cond.notify_all()
            self._quiet_until.pop(mac, None)
            return
        raise APIError("the switch did not answer at its new address within 90 s")

    # ------------------------------------------------------------------
    # adoption
    # ------------------------------------------------------------------
    def adopt(self, dev, host, username, password) -> dict:
        if not host:
            raise APIError("give the switch's address")
        tried = [password] if password else list(dict.fromkeys(
            [self.ctl.device_creds().get("password") or "", FACTORY_PASSWORD]))
        c = None
        for pw in [p for p in tried if p]:
            c = self.connect(host, pw)
            try:
                c.login()
                break
            except AuthError:
                c = None
            except RTLPError as e:
                raise APIError(str(e)) from None
        if c is None:
            raise APIError(f"{host}: the switch refused the password" + ("" if password else
                           "s UniCLI tried (give it with --password)"))
        try:
            raw = self.read(c)
        except RTLPError as e:
            raise APIError(f"{host}: {e}") from None
        inf = raw["info"]
        mac = (inf.get("mac_address") or "").lower()
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise APIError(f"{host} did not report its MAC address")
        model = inf.get("hw_ver") or "RTLPlayground"
        with self.ctl.lock:
            cur = self.store.get_device(mac)
            if cur and cur["state"] == "adopted":
                if (cur.get("driver") or "") != self.name:
                    raise APIError(f"{mac} is already adopted")
                # the same switch at another address (a factory reset, or moved by
                # hand): keep UniCLI's configuration and apply it again
                self.store.upsert_device(mac, ip=host, adopt_pass=c.password, authkey=None, cfgversion=None,
                                         provision_error=None, last_inform=json.dumps(raw), last_seen=time.time(),
                                         version=inf.get("sw_ver"))
                self.store.event(mac, "adopted", f"found again at {host}; UniCLI's configuration will be applied")
                readopt = True
            else:
                readopt = False
        if readopt:
            self._clients[mac] = ((host, c.password, None), c)
            dev = self.store.get_device(mac)
            try:
                c = self._secure(dev, c)
            except (RTLPError, APIError) as e:
                with self.ctl.lock:
                    self.store.event(mac, "login", f"could not give the switch an API key: {e}")
            self.changed(mac)
            return {"mac": mac, "note": "already adopted: found again at this address; UniCLI's configuration "
                                        "is applied again (nothing imported)"}
        with self.ctl.lock:
            cur = self.store.get_device(mac)
            self.store.upsert_device(mac, driver=self.name, state="adopted", ip=host, adopted_at=time.time(),
                                     model=model, model_display=model, version=inf.get("sw_ver"),
                                     name=inf.get("hostname") or model, adopt_user="", adopt_pass=c.password,
                                     last_inform=json.dumps(raw), last_seen=time.time(),
                                     cfgversion=None, provision_error=None, desired_cfg=None)
            dev = self.store.get_device(mac)
            self.store.upsert_device(mac, desired_cfg=json.dumps(self.import_config(dev)))
            self.store.event(mac, "adopted", f"{model} at {host} (firmware {inf.get('sw_ver')}); its configuration "
                                             f"was imported")
            self.ctl.cond.notify_all()
        self._clients[mac] = ((host, c.password, None), c)
        try:
            c = self._secure(dev, c)
        except (RTLPError, APIError) as e:
            with self.ctl.lock:
                self.store.event(mac, "login", f"could not give the switch an API key: {e}")
        self.changed(mac)
        return {"mac": mac, "note": "the switch's configuration was imported; " + (
            "UniCLI signs its requests with a key of the switch's own and password login is off" if c.key
            else "only its password changes (to the site's device password)")}

    # ------------------------------------------------------------------
    # commands
    # ------------------------------------------------------------------
    def _image(self, dev: dict, cmd: dict) -> bytes:
        import urllib.parse
        import urllib.request
        url = cmd.get("url") or ""
        name = os.path.basename(urllib.parse.urlparse(url).path)
        local = os.path.join(self.s.firmware_dir, name)
        if name and "/firmware/" in url and os.path.isfile(local):
            with open(local, "rb") as f:
                data = f.read(IMAGE_SIZE + 1)
        else:
            if not url.startswith(("https://", "http://")):
                raise APIError("give a firmware file or an http(s) URL")
            try:
                with urllib.request.urlopen(url, timeout=60) as r:
                    data = r.read(IMAGE_SIZE + 1)
            except OSError as e:
                raise APIError(f"firmware download: {e}") from None
        if len(data) != IMAGE_SIZE or data[:3] != b"\x00\x40\x02":
            raise APIError(f"{name or 'the image'} is not an RTLPlayground image (the plain "
                           f"rtlplayground-*.bin, 512 KiB, not the OEM installer)")
        want = cmd.get("sha256sum")
        if want and hashlib.sha256(data).hexdigest() != want.lower():
            raise APIError("SHA-256 mismatch")
        hw = (self.raw(dev).get("info", {}).get("hw_ver") or "").encode()
        if hw and hw + b"\0" not in data:
            raise APIError(f"the image was not built for this switch ({hw.decode()})")
        return data

    def expand(self, dev: dict, cmd: dict) -> list[dict]:
        a = cmd["action"]
        try:
            c = self._login(dev)
            if a == "reboot":
                self._quiet_until[dev["mac"]] = time.time() + 60
                c.reboot()
                what = "reboot"
            elif a == "upgrade":
                data = self._image(dev, cmd)
                # signed, the switch hashes the image as it writes it: about three minutes
                self._quiet_until[dev["mac"]] = time.time() + (300 if c.key else 120)
                c.upload(data)
                self._quiet_until[dev["mac"]] = time.time() + 120
                what = "firmware image sent; the switch wrote it and restarts"
            elif a == "reset":
                try:
                    c.cmd("factory-reset")
                except RTLPError:
                    pass  # it restarts before answering
                with self.ctl.lock:
                    self.store.delete_device(dev["mac"])
                    self.store.event(dev["mac"], "forgotten", "factory reset (back to 192.168.10.247) and removed")
                self._clients.pop(dev["mac"], None)
                return []
            else:
                raise APIError(f"{self.title} devices do not support {a}")
        except RTLPError as e:
            raise APIError(str(e)) from None
        self.store.event(dev["mac"], "command", what)
        return []
