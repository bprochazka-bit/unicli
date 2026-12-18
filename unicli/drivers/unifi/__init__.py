"""UniFi switches and access points: the inform protocol, adoption over
SSH, layer-2 discovery, and system.cfg provisioning.

Devices inform the controller over HTTP every few seconds (inform.py); the
answer carries configuration (setparam with mgmt_cfg and system_cfg, see
syscfg.py) or one queued command.  Adoption hands the device a per-device
key (random, or derived from the shared site key) and the inform URL.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import threading
import time

from ...errors import APIError
from ...sshutil import DeviceSSH, SSHError
from ..base import Driver, describe, port_status, run_in_thread
from ...devcfg import ConfigError
from . import apcfg, discovery, inform, ssh, syscfg

log = logging.getLogger("unicli")

PROVISION_RETRY = 90  # seconds before re-sending an unacknowledged setparam
GUARD_LIFETIME = 600  # the on-device DHCP guard gives up after 15 min; re-arm before that
GUARD_RETRY = 60
PROVISION_QUIET = 180  # a provisioning device may not inform for this long

# Access point models, for devices not yet informing (discovery only).
_AP_MODEL = re.compile(r"^(UAP|U6|U7|UAL|UAE|UACC|UK|UWB|E7)", re.I)
AP_CAPS = frozenset({"locate", "reboot", "reset", "upgrade", "static_ip", "ssh_login"})


def _full(payload: dict) -> bool:
    """A complete status inform (not a partial notification)."""
    return "port_table" in payload or "radio_table" in payload


# Written by ubntconf on a full provision: read by wevent.
PEER_INFO = "/var/run/ubnt_protocol.info"
_SECRET = re.compile(r"passw|psk|secret|key|hash|crypt|pin", re.I)


def cfg_diff(want: str, have: str, limit: int = 30) -> list[str]:
    """Key by key differences between two system.cfg texts (secrets masked)."""
    def parse(t):
        out = {}
        for line in t.splitlines():
            k, sep, v = line.partition("=")
            if sep and k.strip():
                out[k.strip()] = v
        return out
    w, h = parse(want), parse(have)
    out = []
    for k in sorted(set(w) | set(h)):
        if w.get(k) == h.get(k):
            continue
        hide = bool(_SECRET.search(k))
        def show(v):
            return "(absent)" if v is None else ("(hidden)" if hide else repr(v))
        if k not in h:
            out.append(f"{k} missing (UniCLI sets {show(w[k])})")
        elif k not in w:
            out.append(f"{k} added on the device: {show(h[k])}")
        else:
            out.append(f"{k} = {show(h[k])} (UniCLI sets {show(w[k])})" if not hide else f"{k} changed")
    if len(out) > limit:
        out = out[:limit] + [f"... and {len(out) - limit} more"]
    return out

class UniFiDriver(Driver):
    name = "unifi"
    title = "UniFi"
    site_role = "switch"
    capabilities = frozenset({
        "locate", "reboot", "reset", "upgrade", "power_cycle", "clear_counters", "poe", "vlans",
        "lags", "mirror", "dot1x", "acl", "static_ip", "ssh_login",
    })
    default_login = ("ubnt", "ubnt")

    def __init__(self, ctl):
        super().__init__(ctl)
        self._provision_sent: dict[str, tuple[str, float]] = {}
        self._kicks: dict[str, float] = {}
        self._force: set[str] = set()
        self._verifying: dict[str, str] = {}
        self._rejected: dict[str, str] = {}
        self._guard: dict[str, tuple[str, float]] = {}  # mac -> (arming|armed|failed, since)
        self._rekey_sent: dict[str, float] = {}
        self._baseline_fetch: set[str] = set()
        self.listener: discovery.Listener | None = None

    # ------------------------------------------------------------------
    # switches and access points
    # ------------------------------------------------------------------
    def is_ap(self, dev: dict) -> bool:
        raw = self.raw(dev)
        if "radio_table" in raw:
            return True
        if "port_table" in raw:
            return False
        return bool(_AP_MODEL.match(dev.get("model") or ""))

    def role(self, dev: dict) -> str | None:
        return "ap" if self.is_ap(dev) else "switch"

    def caps(self, dev: dict) -> frozenset[str]:
        return AP_CAPS if self.is_ap(dev) else self.capabilities

    # ------------------------------------------------------------------
    # lifecycle and discovery
    # ------------------------------------------------------------------
    def start(self) -> list[str]:
        self.listener = discovery.Listener(self._discovered, self.s.interface or None)
        if not self.listener.start():
            self.listener = None
            return [f"discovery port {discovery.PORT} busy; passive UniFi discovery disabled"]
        self.discovering = True
        return []

    def stop(self) -> None:
        if self.listener:
            self.listener.stop()

    def probe(self) -> None:
        if self.listener:
            self.listener.probe()

    def _discovered(self, info: dict) -> None:
        self.ctl.on_discovery({
            "mac": info["mac"], "ip": info.get("ip"), "seen": info["seen"],
            "model": info.get("model_short") or info.get("platform"),
            "model_display": info.get("model") or info.get("platform"),
            "version": info.get("version"), "hostname": info.get("hostname"),
            "default": info.get("is_default"),
        }, self.name)

    def discover(self, timeout: float) -> None:
        if self.listener:
            end = time.time() + timeout
            while time.time() < end:
                self.listener.probe()
                time.sleep(min(1.0, max(0, end - time.time())))
        else:
            for info in discovery.scan(timeout, self.s.interface or None):
                self._discovered(info)

    def quiet(self, dev: dict) -> bool:
        sent = self._provision_sent.get(dev["mac"])
        return bool(sent) and time.time() - sent[1] < PROVISION_QUIET  # 7.6+ is silent while writing flash

    # ------------------------------------------------------------------
    # status
    # ------------------------------------------------------------------
    def info(self, dev: dict) -> dict:
        inf = self.raw(dev)
        ss = inf.get("system-stats", {})

        def f(v):
            try:
                return float(v)
            except (TypeError, ValueError):
                return None
        temp = None
        for t in inf.get("temperatures", []) or []:
            temp = f(t.get("value"))
            break
        if temp is None:
            temp = f(inf.get("general_temperature"))
        return {
            "hostname": inf.get("hostname"), "uptime": inf.get("uptime"), "default": inf.get("default"),
            "cpu": ss.get("cpu"), "mem": ss.get("mem"), "temperature": temp,
            "netmask": inf.get("netmask"), "inform_url": inf.get("inform_url"),
            "locating": inf.get("locating"), "total_max_power": inf.get("total_max_power"),
            "uplink": inf.get("uplink"), "has_temperature": inf.get("has_temperature"),
            "has_fan": inf.get("has_fan"), "lldp": inf.get("lldp_table", []),
            "kernel_version": inf.get("kernel_version"),
            **(self._ap_info(inf) if "radio_table" in inf else {}),
        }

    @staticmethod
    def _ap_info(inf: dict) -> dict:
        vaps = [v for v in inf.get("vap_table") or [] if v.get("usage", "user") == "user"]
        radios = []
        for r in inf.get("radio_table") or []:
            mine = [v for v in vaps if v.get("radio_name") == r.get("name")]
            radios.append({"radio": r.get("name"), "band": apcfg.RADIO_BAND.get(r.get("radio"), r.get("radio")),
                           "channel": next((v.get("channel") for v in mine), None),
                           "max_txpower": r.get("max_txpower"), "clients": sum(v.get("num_sta") or 0 for v in mine)})
        ssids = [{"ssid": v.get("essid"), "band": apcfg.RADIO_BAND.get(v.get("radio"), v.get("radio")),
                  "bssid": v.get("bssid"), "channel": v.get("channel"), "clients": v.get("num_sta"),
                  "up": v.get("up")} for v in vaps]
        return {"radios": radios, "ssids": ssids}

    def ports(self, dev: dict) -> list[dict]:
        table = self.raw(dev).get("port_table", [])
        lacp: dict = {}
        for p in table:
            for st in p.get("lacp_state") or []:
                lacp[st.get("member_port")] = bool(st.get("active"))
        out = []
        for p in table:
            idx = p.get("port_idx")
            if idx is None:
                continue
            macs = [{"mac": c.get("mac"), "vlan": c.get("vlan"), "ip": c.get("ip")} for c in p.get("mac_table", [])]
            out.append(port_status(
                port=idx, name=p.get("name"), enabled=p.get("enable"), up=p.get("up"), speed=p.get("speed"),
                full_duplex=p.get("full_duplex"), media=p.get("media"), uplink=p.get("is_uplink"),
                stp_state=p.get("stp_state"), poe_capable=p.get("port_poe"), poe_mode=p.get("poe_mode"),
                poe_enable=p.get("poe_enable"), poe_power=p.get("poe_power"), poe_class=p.get("poe_class"),
                rx_bytes=p.get("rx_bytes"), tx_bytes=p.get("tx_bytes"), rx_packets=p.get("rx_packets"),
                tx_packets=p.get("tx_packets"), rx_errors=p.get("rx_errors"), tx_errors=p.get("tx_errors"),
                rx_dropped=p.get("rx_dropped"), tx_dropped=p.get("tx_dropped"),
                mac_count=p.get("mac_table_count", len(macs)), macs=macs,
                lacp_active=lacp.get(idx), dot1x_status=p.get("dot1x_status"),
            ))
        return out

    def clients(self, dev: dict, ports: list[dict]) -> list[dict]:
        if not self.is_ap(dev):
            return super().clients(dev, ports)
        # UniFi's 1 is untagged (site networks are 0 or 2-4094): reported as 0; None = not known
        vlan = {s["name"]: 0 if s["vlan"] == 1 else s["vlan"] for s in self._ssids(dev)}
        # vlan_id: a VLAN the RADIUS server assigned (dynamic VLAN)
        return [{"mac": str(c.get("mac") or "").lower(), "ip": c.get("ip") if c.get("ip") != "0.0.0.0" else None,
                 "port": None, "vlan": int(c.get("vlan_id") or 0) or vlan.get(v.get("essid")),
                 "ssid": v.get("essid"), "band": apcfg.RADIO_BAND.get(v.get("radio"), v.get("radio")),
                 "signal": c.get("signal") if isinstance(c.get("signal"), int) else None,
                 "hostname": c.get("hostname") or None}
                for v in self.raw(dev).get("vap_table") or [] for c in v.get("sta_table") or [] if c.get("mac")]

    def fdb(self, dev: dict) -> dict[int, set[str]] | None:
        if self.is_ap(dev):
            return None
        return {p["port"]: {str(m["mac"]).lower() for m in p["macs"] if m.get("mac")} for p in self.ports(dev)}

    def lldp(self, dev: dict) -> list[dict]:
        return [{"port": n.get("local_port_idx"), "chassis": str(n.get("chassis_id") or "").lower(),
                 "port_id": str(n.get("port_id") or ""), "name": n.get("chassis_descr") or n.get("system_name")}
                for n in self.raw(dev).get("lldp_table") or [] if n.get("local_port_idx") is not None]

    # ------------------------------------------------------------------
    # configuration
    # ------------------------------------------------------------------
    def new_authkey(self, mac: str) -> str:
        """Inform key for a device being adopted: derived from the site key, if any."""
        site = self.ctl.site
        return site.authkey(mac) if site else secrets.token_hex(16)

    def local_login(self, dev: dict) -> dict:
        c = self.ctl.device_creds()
        return {"username": c["username"], "password": c["password"], "note": "SSH (every adopted UniFi device)"}

    def default_config(self, dev: dict) -> dict:
        if self.is_ap(dev):
            return apcfg.default_config(self.info(dev).get("hostname") or dev.get("model_display") or "ap")
        return super().default_config(dev)

    def validate(self, cfg: dict, dev: dict) -> dict:
        if not self.is_ap(dev):
            cfg = super().validate(cfg, dev)
            prof = cfg["dot1x"].get("profile")
            if prof and prof not in self.ctl.radius_profiles():
                raise ConfigError(f"802.1X: no RADIUS profile {prof!r} (see unicli radius)")
            return cfg
        cfg = apcfg.validate(cfg)
        radios = {apcfg.RADIO_BAND.get(r.get("radio")): r for r in self.raw(dev).get("radio_table") or []}
        if cfg["radios"]["5g"]["width"] == 160 and "5g" in radios and not radios["5g"].get("has_ht160"):
            raise ConfigError("this access point's 5 GHz radio does not support 160 MHz")
        if cfg["network"].get("mode") == "static" and "static_ip" not in self.caps(dev):
            raise ConfigError("this device does not support a static address")
        site = {s["name"]: vid for vid, n in self.ctl.networks().items() for s in n["ssids"]}
        profiles = self.ctl.radius_profiles()
        for s in cfg["ssids"]:
            if s.get("radius") and s["radius"] not in profiles:
                raise ConfigError(f"SSID {s['name']}: no RADIUS profile {s['radius']!r} (see unicli radius)")
            if s["name"] in site:
                raise ConfigError(f"SSID {s['name']!r} already comes from site network VLAN {site[s['name']]}")
        return cfg

    def _ssids(self, dev: dict, cfg: dict | None = None) -> list[dict]:
        """Every SSID the AP serves: the site networks' (those with a
        passphrase or a RADIUS profile; the AP's configuration is generated
        whole) and its own.  Enterprise SSIDs carry their profile's servers."""
        cfg = cfg if cfg is not None else self.ctl.cfg(dev)
        out = [{"name": s["name"], "passphrase": s.get("passphrase"), "vlan": int(vid) or 1,  # apcfg: 1 = untagged
                "bands": s["bands"],
                "hidden": s.get("hidden", False), "security": s.get("security", "wpa2"),
                "isolation": s.get("isolation", False) or n.get("guest", False),
                **({"radius": s["radius"], "radius_vlan": s.get("radius_vlan", "off")} if s.get("radius") else {}),
                **({"mac_auth": True} if s.get("mac_auth") else {})}
               for vid, n in self.ctl.networks().items() if apcfg.serves(cfg, vid)
               for s in n["ssids"] if s.get("passphrase") or s.get("radius")]
        out += [dict(s) for s in cfg.get("ssids") or []]
        for s in out:
            if s.get("radius"):
                s["servers"] = self.ctl.radius_profile(s["radius"], dev)
        return out

    def _dot1x_servers(self, dev: dict, cfg: dict) -> dict:
        """cfg with a switch's 802.1X RADIUS profile resolved into servers
        (the first two authentication servers, each with the accounting
        server in the same position, or itself on port 1813)."""
        dx = cfg.get("dot1x") or {}
        if not dx.get("profile"):
            return cfg
        p = self.ctl.radius_profile(dx["profile"], dev)
        if not p:
            raise ConfigError(f"802.1X: no RADIUS profile {dx['profile']!r} (see unicli radius)")
        servers = []
        for i, a in enumerate(p["auth"][:2]):
            c = p["acct"][i] if i < len(p["acct"]) else {"ip": a["ip"], "port": 1813, "secret": a["secret"]}
            servers.append({"ip": a["ip"], "secret": a["secret"], "auth_port": a["port"],
                            "acct_ip": c["ip"], "acct_port": c["port"], "acct_secret": c["secret"]})
        return {**cfg, "dot1x": {**{k: v for k, v in dx.items() if k != "profile"}, "radius": servers}}

    def peer_key(self) -> str:
        """The site's key for UniFi's AP-to-AP protocol (made once)."""
        key = self.ctl.store.get_setting("unifi_peer_key")
        if not key:
            key = secrets.token_hex(16)
            self.ctl.store.set_setting("unifi_peer_key", key)
        return key

    def render(self, dev: dict) -> tuple[str, str, dict]:
        cfg = self.ctl.cfg(dev)
        creds = self.ctl.device_creds()
        if self.is_ap(dev):
            base = dev.get("baseline_cfg")
            if not base:
                raise APIError("the access point's factory configuration is not known yet")
            cfg = apcfg.validate(cfg)
            sys_cfg = apcfg.render(cfg, base, apcfg.radios_of(self.raw(dev), base), self._ssids(dev, cfg),
                                   creds["username"], creds["hash"], self.ctl.mesh() if cfg["mesh"] else None,
                                   self.peer_key())
            return sys_cfg, apcfg.cfg_version(sys_cfg, cfg), cfg
        sys_cfg = syscfg.render_system_cfg(self._dot1x_servers(dev, cfg), dev.get("baseline_cfg"),
                                           creds["username"], creds["hash"])
        return sys_cfg, syscfg.cfg_version(sys_cfg, cfg), cfg

    def desired_version(self, dev: dict) -> str | None:
        try:
            return self.render(dev)[1]
        except (APIError, ConfigError):
            return None

    def mesh_vlans(self, dev: dict) -> set[int]:
        """The tagged VLANs this access point's SSIDs use, if it takes part in
        the mesh: the mesh carries them all."""
        try:
            cfg = apcfg.validate(self.ctl.cfg(dev))
        except ConfigError:
            return set()
        if not cfg["mesh"]:
            return set()
        return {s["vlan"] for s in self._ssids(dev, cfg) if s.get("vlan") not in (None, 0, 1)}

    def mesh_state(self, dev: dict) -> dict:
        """How an access point stands in the wireless mesh: taking part, and
        its uplink (wired, or wireless through which access point)."""
        raw = self.raw(dev)
        try:
            part = apcfg.validate(self.ctl.cfg(dev)).get("mesh", True)
        except ConfigError:
            part = None
        up = raw.get("uplink")
        out = {"takes_part": part, "uplink": "wired" if up in (None, "", "eth0") else "wireless", "uplink_dev": up}
        try:
            pin = apcfg.validate(self.ctl.cfg(dev)).get("mesh_parent")
        except ConfigError:
            pin = None
        if pin:
            pd = self.store.get_device(pin)
            out["pinned"] = (pd and pd["name"]) or pin
        if out["uplink"] == "wireless":
            out["parent_bssid"] = (raw.get("uplink_bssid") or "").lower() or None
            pm = self.wireless_uplink(dev)
            if pm:
                pd = self.store.get_device(pm)
                out["parent"] = pd["name"] or pm
        return out

    def mesh_candidates(self) -> list[dict]:
        """Factory-default UniFi access points without a wired uplink that
        meshing access points hear (their radio scans flag them default,
        isolated, meshv3): these can be adopted over the air."""
        known = {d["mac"] for d in self.store.devices() if d["state"] == "adopted"}
        out: dict[str, dict] = {}
        for d in self.store.devices():
            if d["state"] != "adopted" or d.get("driver", "unifi") not in (None, "", "unifi") or not self.is_ap(d):
                continue
            for r in self.raw(d).get("radio_table") or []:
                for e in r.get("scan_table") or []:
                    if not (e.get("is_default") and e.get("is_vport") and e.get("is_meshv3")):
                        continue
                    ser = str(e.get("serialno") or "").lower()
                    if not re.fullmatch(r"[0-9a-f]{12}", ser):
                        continue
                    mac = ":".join(ser[i:i + 2] for i in range(0, 12, 2))
                    if mac in known:
                        continue
                    c = out.setdefault(mac, {"mac": mac, "model": e.get("model_display") or e.get("model"),
                                             "heard_by": {}})
                    sig = e.get("signal")
                    prev = c["heard_by"].get(d["mac"])
                    if prev is None or (sig is not None and (prev["signal"] is None or sig > prev["signal"])):
                        c["heard_by"][d["mac"]] = {"mac": d["mac"], "name": d["name"], "signal": sig}
        return [{**c, "heard_by": sorted(c["heard_by"].values(), key=lambda h: -(h["signal"] or -999))}
                for c in out.values()]

    def wireless_uplink(self, dev: dict) -> str | None:
        if not self.is_ap(dev):
            return None
        raw = self.raw(dev)
        if raw.get("uplink") in (None, "", "eth0"):
            return None
        bssid = (raw.get("uplink_bssid") or "").lower()
        if not bssid:
            return None
        # a backhaul BSSID is the parent's base MAC with the first and last
        # bytes changed (locally administered bit, VAP index): match the rest,
        # or one of the parent's reported BSSIDs
        near = []
        for d in self.store.devices():
            if d["mac"] == dev["mac"] or d["state"] != "adopted":
                continue
            try:
                vaps = json.loads(d.get("last_inform") or "{}").get("vap_table") or []
            except ValueError:
                vaps = []
            if any((v.get("bssid") or "").lower() == bssid for v in vaps):
                return d["mac"]
            if d["mac"][3:15] == bssid[3:15]:
                near.append(d["mac"])
        return near[0] if len(near) == 1 else None

    def site_networks(self, dev: dict) -> bool | list[int]:
        if not self.is_ap(dev):
            return True
        try:
            return apcfg.validate(self.ctl.cfg(dev))["site_networks"]
        except ConfigError:
            return False

    def set_site_networks(self, dev: dict, value: bool | list[int]) -> None:
        if not self.is_ap(dev):
            raise APIError("only UniFi access points broadcast site SSIDs")
        self.ctl.api_set_config(dev["mac"], {**self.ctl.cfg(dev), "site_networks": value})

    def network_state(self, dev: dict, nets: dict) -> dict[str, tuple[str, str]]:
        """Access points: each site SSID on its bands (switches are handled by
        the core)."""
        vaps = {(v.get("essid"), apcfg.RADIO_BAND.get(v.get("radio"))) for v in self.raw(dev).get("vap_table") or []}
        bands = {apcfg.RADIO_BAND.get(r.get("radio")) for r in self.raw(dev).get("radio_table") or []}
        out = {}
        for vid, n in nets.items():
            if not n["ssids"]:
                out[vid] = ("n/a", "no SSIDs on this network")
                continue
            if not self.serves(dev, vid):
                out[vid] = ("n/a", "this access point does not serve this network (unicli serve)")
                continue
            bad, good = [], []
            for s in n["ssids"]:
                if not s.get("passphrase") and not s.get("radius"):
                    bad.append(f"{s['name']} has no passphrase (UniFi APs need one)")
                    continue
                for b in s["bands"]:
                    if b not in bands:
                        continue
                    (good if (s["name"], b) in vaps else bad).append(
                        f"{s['name']} ({b})" + ("" if (s["name"], b) in vaps else " not broadcasting"))
            out[vid] = ("pending", "; ".join(bad)) if bad else ("ok", ", ".join(good))
        return out

    def config_changed(self, dev: dict, old: dict | None, new: dict) -> None:
        if self.is_ap(dev):
            return  # the static->DHCP workaround is for switch firmware
        old_mode = ((old or {}).get("network") or {}).get("mode", "dhcp")
        mode = (new.get("network") or {}).get("mode", "dhcp")
        if old_mode == "static" and mode == "dhcp":
            self.store.set_setting(f"dhcp_guard:{dev['mac']}", True)
            self._guard.pop(dev["mac"], None)
        elif mode == "static":
            self.store.set_setting(f"dhcp_guard:{dev['mac']}", None)

    def sync_status(self, dev: dict) -> tuple[bool, str]:
        mac = dev["mac"]
        want = self.desired_version(dev)
        if self._rejected.get(mac) == want:
            return False, "rejected: " + (dev.get("provision_error") or "configuration refused by device")
        if dev["cfgversion"] != want or mac in self._force or mac in self._verifying:
            return False, "provisioning"
        return True, "in sync"

    def provision(self, dev: dict) -> None:
        self._provision_sent.pop(dev["mac"], None)
        self._force.add(dev["mac"])

    # ------------------------------------------------------------------
    # commands
    # ------------------------------------------------------------------
    def expand(self, dev: dict, cmd: dict) -> list[dict]:
        if cmd["action"] == "clear_counters" and cmd.get("port") is None:
            # "clear-all-counters" fails in firmware (api fail:
            # ubnt_clear_counters_all), so clear each port instead.
            ports = [p["port"] for p in self.ports(dev)]
            if not ports:
                raise APIError("port list unknown; wait for the device to inform")
            return [{"action": "clear_counters", "port": int(i)} for i in ports]
        return [cmd]

    @staticmethod
    def message(cmd: dict) -> dict:
        """Neutral command -> inform response (without the common fields)."""
        a = cmd.get("action")
        if a is None:
            return dict(cmd)  # queued by an older version: already a UniFi message
        if a == "locate":
            return {"_type": "cmd", "cmd": "set-locate" if cmd.get("on", True) else "unset-locate"}
        if a == "reboot":
            return {"_type": "reboot", "reboot_type": "soft"}
        if a in ("power_cycle", "clear_counters"):
            # mcad reads "port" for power-cycle, clear-counters and port-recovery
            return {"_type": "cmd", "cmd": a.replace("_", "-"), "port": int(cmd["port"])}
        if a == "upgrade":
            return {"_type": "upgrade", **{k: cmd[k] for k in ("url", "md5sum", "sha256sum") if cmd.get(k)}}
        if a == "reset":
            return {"_type": "setdefault"}
        if a == "mesh_offer":
            # mcad writes "mac" as is to /var/run/meshv3_peer, and
            # mesh-monitor reads it as 12 hex digits (no separators)
            return {"_type": "cmd", "cmd": "set-meshv3-payload", "mac": cmd["mac"].replace(":", "").lower()}
        raise ValueError(f"unknown command {a}")

    def kick(self, dev: dict) -> bool:
        """Ask the device over SSH to inform immediately (best effort)."""
        if not dev.get("ip"):
            return False
        if time.time() - self._kicks.get(dev["mac"], 0) < 5:
            return True
        self._kicks[dev["mac"]] = time.time()
        for u, p in self.ssh_candidates(dev):
            try:
                ssh.request_inform(dev["ip"], u, p)
                return True
            except SSHError:
                continue
            except Exception as e:  # noqa: BLE001
                log.debug("kick %s failed: %s", dev["mac"], e)
                break
        return False

    def firmware_check(self, dev: dict, fresh: bool = False) -> dict | None:
        from ... import firmware
        try:
            f = firmware.unifi_latest(dev.get("model") or "", fresh)
        except firmware.FirmwareError as e:
            raise APIError(str(e)) from None
        if not f:
            return {"latest": None, "available": None, "url": None,
                    "note": f"model {dev.get('model')} is not in Ubiquiti's release list"}
        return {"latest": f["version"], "available": firmware.newer(f["version"], dev.get("version") or ""),
                "url": f["url"], "sha256": f["sha256"], "note": f"released {f['date']}"}

    def backup(self, dev: dict) -> list[tuple[str, bytes]]:
        """The configuration the device runs (/tmp/system.cfg), over SSH."""
        err: Exception | None = None
        for u, p in self.ssh_candidates(dev):
            try:
                with DeviceSSH(dev["ip"], u, p, timeout=8) as s:
                    rc, out = s.run("cat /tmp/system.cfg", timeout=20)
                if rc == 0 and out.strip():
                    return [("system.cfg", out.encode())]
                err = SSHError(f"cat exited {rc}")
            except SSHError as e:
                err = e
        raise APIError(f"system.cfg: {err or 'no SSH login'}")

    def end_session(self, dev: dict, station: str, port: str | None) -> str | None:
        """Switch: clear the authentication session (the port closes to the
        station until it logs in again).  AP: deauthenticate the station on
        every hostapd interface; it reconnects and logs in again."""
        mac = station.upper()
        if not re.fullmatch(r"[0-9A-F]{2}(:[0-9A-F]{2}){5}", mac):
            raise APIError(f"bad station MAC {station!r}")
        if self.is_ap(dev):
            # Drop the station's cached PMK first (hostapd can only flush the whole cache of an
            # interface; only where it has an entry): else it reconnects with PMKSA caching,
            # without a new RADIUS login.  Other stations just log in fully next time.
            m = mac.lower()
            cmd = ("for s in /var/run/hostapd/*; do [ -S \"$s\" ] || continue; "
                   "c=\"hostapd_cli -p /var/run/hostapd -i ${s##*/}\"; "
                   f"$c pmksa | grep -qi ' {m} ' && $c pmksa_flush; $c deauthenticate {m}; done; true")
        else:
            cmd = f'cli -c "clear authentication sessions mac {mac}"'
        err: Exception | None = None
        for u, p in self.ssh_candidates(dev):
            try:
                with DeviceSSH(dev["ip"], u, p, timeout=8) as s:
                    rc, out = s.run(cmd, timeout=20)
            except SSHError as e:
                err = e
                continue
            if rc != 0:
                raise APIError(f"{dev.get('name') or dev['mac']}: {out.strip() or f'exit {rc}'}")
            return "none" if "No Auth Manager sessions" in out else None
        raise APIError(f"{dev.get('name') or dev['mac']}: SSH failed ({err})")

    # ------------------------------------------------------------------
    # adoption
    # ------------------------------------------------------------------
    def adopt(self, dev: dict | None, host: str | None, username: str | None,
              password: str | None) -> dict:
        """Adopt over SSH (set-inform), or over inform if the device already
        informs this controller."""
        username = username or self.default_login[0]
        password = password or self.default_login[1]
        store, ctl = self.store, self.ctl
        informing = dev and ctl.is_online(dev)
        mac = dev["mac"] if dev else None
        ssh_msg = None
        if host:
            try:
                with DeviceSSH(host, username, password) as s:
                    rc, info = s.run("mca-cli-op info")
                    m = re.search(r"MAC Address:\s*([0-9a-fA-F:]{17})", info)
                    if not m:
                        raise APIError(f"{host} does not look like a UniFi device")
                    mac = m.group(1).lower()
                    rc, out = s.run("cat /tmp/default.cfg 2>/dev/null || cat /usr/etc/default.cfg")
                    baseline = out if rc == 0 and "netconf" in out else None
                    rc, dump = s.run("mca-dump", timeout=40)
                    try:
                        full = json.loads(dump) if rc == 0 else {}
                    except ValueError:
                        full = {}
                    with ctl.lock:
                        store.upsert_device(mac, ip=host, driver=self.name)
                        if _full(full):
                            store.upsert_device(mac, last_inform=json.dumps(full),
                                                model=full.get("model"), model_display=full.get("model_display"),
                                                version=full.get("version"), serial=full.get("serial"))
                        store.upsert_device(mac, state="adopting", authkey=self.new_authkey(mac),
                                            baseline_cfg=baseline, adopt_user=username, adopt_pass=password,
                                            desired_cfg=None, provisioned_at=None)
                    rc, out = s.run("mca-cli-op set-inform " + ctl.inform_url())
                    ssh_msg = out.strip()
                    if rc != 0:
                        raise APIError(f"set-inform failed: {out.strip()}")
            except SSHError as e:
                if not informing:
                    raise APIError(f"{e} (device is not informing this controller either)") from None
                ssh_msg = f"ssh unavailable ({e}); adopting over inform"
        if not mac:
            raise APIError("could not determine device MAC")
        with ctl.lock:
            cur = store.get_device(mac)
            if cur["state"] != "adopting":
                store.upsert_device(mac, state="adopting", authkey=self.new_authkey(mac),
                                    desired_cfg=None, provisioned_at=None)
            store.event(mac, "adopting", f"adoption started ({ctl.inform_url()})")
            ctl.cond.notify_all()
        return {"mac": mac, "inform_url": ctl.inform_url(), "ssh": ssh_msg}

    # ------------------------------------------------------------------
    # inform handling
    # ------------------------------------------------------------------
    def handle_inform(self, raw: bytes, peer: str) -> bytes | None:
        hdr = inform.parse_header(raw)
        mac = hdr.mac
        ctl, store = self.ctl, self.store
        with ctl.lock:
            dev = store.get_device(mac)
            keys: list[tuple[str, bytes]] = []
            if dev and dev.get("authkey"):
                keys.append(("auth", bytes.fromhex(dev["authkey"])))
            site_key = ctl.site.authkey(mac) if ctl.site else None
            if site_key and (not dev or dev.get("authkey") != site_key):
                keys.append(("site", bytes.fromhex(site_key)))
            keys.append(("default", inform.DEFAULT_KEY))
            pkt = used = None
            for name, k in keys:
                try:
                    pkt = inform.decode(raw, k)
                    used = (name, k)
                    break
                except inform.InformError:
                    continue
            if pkt is None:
                log.warning("inform from %s (%s): cannot decrypt (unknown key)", mac, peer)
                return None
            payload = json.loads(pkt.payload)
            if used[0] == "site":
                dev = self._site_key_inform(mac, dev, payload, peer)
                used = ("auth", used[1])
            if dev is None:
                store.upsert_device(mac, state="pending", driver=self.name)
                store.event(mac, "discovered", f"{payload.get('model_display', payload.get('model'))} "
                                               f"at {payload.get('ip', peer)} is informing")
                dev = store.get_device(mac)

            # Notification informs ("inform_as_notif") are partial: no port
            # table or stats.  Merge them over the last full payload.
            full = _full(payload)
            merged = payload if full else {**self.raw(dev), **payload}
            dev = ctl.observe(mac, merged, full=full, hostname=payload.get("hostname"),
                              model=payload.get("model"), model_display=payload.get("model_display"),
                              ip=payload.get("ip") or peer, version=payload.get("version"),
                              serial=payload.get("serial"), cfgversion=payload.get("cfgversion"))

            resp = self._decide(dev, payload, used[0])
            ctl.cond.notify_all()
            if resp is None:
                return None
            body = json.dumps(resp, separators=(",", ":")).encode()
            log.debug("-> %s %s", mac, resp.get("_type"))
            # Devices do not decompress responses: send them encrypted only.
            return inform.encode(mac, body, used[1], gcm=hdr.gcm, compression=0)

    def _site_key_inform(self, mac: str, dev: dict | None, payload: dict, peer: str) -> dict:
        """A device informed with the site key: re-keyed, or adopted elsewhere."""
        store = self.store
        key = self.ctl.site.authkey(mac)
        model = payload.get("model_display") or payload.get("model")
        if dev and dev["state"] in ("adopted", "adopting"):
            store.upsert_device(mac, authkey=key)
            if dev["state"] == "adopted":
                self._rekey_sent.pop(mac, None)
                store.event(mac, "rekeyed", "device now uses the site key")
            return store.get_device(mac)
        if self.s.site_adopt:
            known = dev is not None and bool(dev.get("desired_cfg"))
            store.upsert_device(mac, state="adopted", authkey=key, adopted_at=time.time(),
                                provisioned_at=None, driver=self.name)
            store.event(mac, "adopted", f"{model} at {payload.get('ip', peer)} uses the site key: taken over"
                        + (" with its stored configuration" if known else ""))
            log.info("%s: informing with the site key; taken over", mac)
        else:
            store.upsert_device(mac, state="pending", authkey=key, driver=self.name)
            store.event(mac, "discovered", f"{model} at {payload.get('ip', peer)} uses the site key; "
                        f"adopt it to manage it (site_adopt is off)")
        return store.get_device(mac)

    def _base(self, t: str, **kw) -> dict:
        return {"_type": t, "server_time_in_utc": str(int(time.time() * 1000)), **kw}

    def _noop(self) -> dict:
        return self._base("noop", interval=self.s.inform_interval)

    def _decide(self, dev: dict, payload: dict, keyname: str) -> dict | None:
        store, ctl = self.store, self.ctl
        mac, state = dev["mac"], dev["state"]
        is_default = bool(payload.get("default"))

        if state == "adopted" and keyname == "default":
            if is_default and dev.get("provisioned_at"):
                store.upsert_device(mac, state="pending", authkey=None, provisioned_at=None)
                store.event(mac, "reset", "device was factory reset; it is pending adoption again")
                self._provision_sent.pop(mac, None)
                return self._noop()
            state = "adopting"  # device lost its key; hand it over again

        if state == "adopting":
            if keyname == "default":
                authkey = dev.get("authkey") or self.new_authkey(mac)
                store.upsert_device(mac, authkey=authkey)
                mgmt = syscfg.render_mgmt_cfg(None, authkey, "0000000000000000", ctl.inform_url())
                log.info("adopting %s: sending authkey", mac)
                return self._base("setparam", mgmt_cfg=mgmt)
            store.upsert_device(mac, state="adopted", adopted_at=time.time())
            store.event(mac, "adopted", "device accepted the controller key")
            dev = store.get_device(mac)
            state = "adopted"

        if state == "adopted" and self.is_ap(dev) and not dev.get("baseline_cfg"):
            self._fetch_baseline(dev)  # adopted over inform: read the factory config over SSH
            return self._noop()

        if state == "adopted" and not dev.get("desired_cfg"):
            if not _full(self.raw(dev)):
                return self._noop()  # wait for a full inform before provisioning
            store.upsert_device(mac, desired_cfg=json.dumps(ctl.initial_config(dev, self.default_config(dev))))
            dev = store.get_device(mac)

        if state != "adopted":
            return self._noop()

        site = ctl.site
        if site and keyname == "auth" and dev["authkey"] != site.authkey(mac):
            # move the device to the site key; it informs with it next time
            if time.time() - self._rekey_sent.get(mac, 0) < PROVISION_RETRY:
                return self._noop()
            self._rekey_sent[mac] = time.time()
            cfg = json.loads(dev["desired_cfg"]) if dev.get("desired_cfg") else None
            log.info("%s: switching to the site key", mac)
            mgmt = syscfg.render_mgmt_cfg(cfg, site.authkey(mac), payload.get("cfgversion") or "0" * 16,
                                          ctl.inform_url())
            return self._base("setparam", mgmt_cfg=mgmt)

        # commands go first
        cmd = store.next_command(mac)
        if cmd:
            store.mark_sent(cmd["id"])
            neutral = json.loads(cmd["payload"])
            try:
                msg = self.message(neutral)
            except (KeyError, ValueError) as e:
                store.event(mac, "command_failed", f"cannot send {neutral}: {e}")
                return self._noop()
            what = describe(neutral)
            log.info("-> %s command %s", mac, what)
            store.event(mac, "command", what)
            if msg["_type"] == "setdefault":
                store.delete_device(mac)
                store.event(mac, "forgotten", "factory reset sent; device removed")
            return self._base(msg.pop("_type"), **msg)

        try:
            sys_cfg, version, cfg = self.render(dev)
        except (APIError, ConfigError) as e:
            if dev.get("provision_error") != str(e):
                store.upsert_device(mac, provision_error=str(e))
                store.event(mac, "provision_failed", str(e))
            return self._noop()
        if payload.get("cfgversion") == version and mac not in self._force:
            if mac in self._provision_sent:
                # The device adopts cfgversion from mgmt_cfg even when it
                # rejects system_cfg, so check what it actually stored.
                self._provision_sent.pop(mac)
                self._verifying[mac] = version
                run_in_thread(self._verify, mac, version, sys_cfg)
            elif not dev.get("provisioned_at") and mac not in self._verifying:
                store.upsert_device(mac, provisioned_at=time.time())
            return self._noop()
        if self._rejected.get(mac) == version:
            return self._noop()  # do not resend a config the device refused

        sent = self._provision_sent.get(mac)
        if sent and sent[0] == version and time.time() - sent[1] < PROVISION_RETRY:
            return self._noop()  # still applying
        if store.get_setting(f"dhcp_guard:{mac}"):
            # static -> DHCP: arm the on-device workaround first (see ssh.py)
            gstate, since = self._guard.get(mac, ("", 0.0))
            age = time.time() - since
            if not (gstate == "armed" and age < GUARD_LIFETIME):
                if gstate != "arming" and not (gstate == "failed" and age < GUARD_RETRY):
                    self._guard[mac] = ("arming", time.time())
                    run_in_thread(self._arm_guard, mac, gstate == "failed")
                return self._noop()
        self._force.discard(mac)
        self._provision_sent[mac] = (version, time.time())
        log.info("provisioning %s: %s -> %s", mac, payload.get("cfgversion"), version)
        mgmt = syscfg.render_mgmt_cfg(cfg, dev["authkey"], version, ctl.inform_url())
        return self._base("setparam", mgmt_cfg=mgmt, system_cfg=sys_cfg)

    def _fetch_baseline(self, dev: dict) -> None:
        mac = dev["mac"]
        if mac in self._baseline_fetch:
            return
        self._baseline_fetch.add(mac)

        def run():
            try:
                for u, p in self.ssh_candidates(dev):
                    try:
                        base = ssh.read_default_cfg(dev["ip"], u, p)
                    except SSHError:
                        continue
                    if base:
                        with self.ctl.lock:
                            self.store.upsert_device(mac, baseline_cfg=base)
                            self.ctl.cond.notify_all()
                    return
                log.warning("%s: cannot read the factory configuration over SSH", mac)
            finally:
                time.sleep(30)  # do not retry on every inform
                self._baseline_fetch.discard(mac)
        threading.Thread(target=run, daemon=True).start()

    def _arm_guard(self, mac: str, retry: bool = False) -> None:
        dev = self.store.get_device(mac) or {}
        err = "no SSH credentials worked"
        for u, p in self.ssh_candidates(dev):
            try:
                ssh.arm_dhcp_guard(dev["ip"], u, p)
                with self.ctl.lock:
                    self._guard[mac] = ("armed", time.time())
                    self.store.upsert_device(mac, provision_error=None)
                    self.ctl.cond.notify_all()
                log.info("%s: DHCP guard armed", mac)
                return
            except SSHError as e:
                err = str(e)
            except Exception as e:  # noqa: BLE001
                err = str(e)
                break
        with self.ctl.lock:
            if self._guard.get(mac, ("",))[0] == "arming":
                self._guard[mac] = ("failed", time.time())
                msg = ("change to DHCP held: the firmware needs an SSH-started workaround to switch "
                       f"from a static address to DHCP, and SSH failed ({err}); retrying every "
                       f"{GUARD_RETRY}s")
                self.store.upsert_device(mac, provision_error=msg)
                if not retry:
                    self.store.event(mac, "provision_held", msg)
                log.warning("%s: %s", mac, msg)

    def drift(self, dev: dict) -> list[str] | None:
        """The running /tmp/system.cfg (over SSH) against the one UniCLI
        renders: _verify found them identical when it was applied."""
        try:
            want = self.render(dev)[0]
        except (APIError, ConfigError):
            return None
        for u, p in self.ssh_candidates(dev):
            try:
                with DeviceSSH(dev["ip"], u, p, timeout=8) as s:
                    _, have = s.run("cat /tmp/system.cfg")
                return cfg_diff(want, have)
            except SSHError:
                continue
        raise APIError("device SSH unavailable")

    def _verify(self, mac: str, version: str, sys_cfg: str) -> None:
        want = hashlib.md5(sys_cfg.encode()).hexdigest()
        result, detail = "unverified", "device SSH unavailable"
        dev = self.store.get_device(mac)
        for u, p in self.ssh_candidates(dev or {}):
            try:
                with DeviceSSH(dev["ip"], u, p, timeout=8) as s:
                    _, out = s.run("md5sum /tmp/system.cfg")
                    got = out.split()[0] if out.strip() else ""
                    if got == want:
                        result, detail = "ok", ""
                        # A fast apply leaves wevent's AP-to-AP protocol
                        # file as the last full provision wrote it (empty
                        # before UniCLI sent unifi.key): fill it in as
                        # ubntconf does; wevent respawns and reads it.
                        s.run(f"f={PEER_INFO}; grep -q '^unifi.key=' /tmp/system.cfg && "
                              "! grep -q '^unifi.key=' $f 2>/dev/null && "
                              "grep -E '^unifi[.](mcip|key)=' /tmp/system.cfg | sort -r > $f")
                    else:
                        result = "rejected"
                        _, bad = s.run("tail -n 30 /var/log/messages | grep -i 'apply-config' | tail -n 1")
                        detail = bad.strip() or "device kept its previous system.cfg"
                break
            except SSHError:
                continue
            except Exception as e:  # noqa: BLE001
                detail = str(e)
                break
        store = self.store
        with self.ctl.lock:
            if self._verifying.get(mac) != version:
                return
            self._verifying.pop(mac, None)
            if result == "rejected":
                self._rejected[mac] = version
                store.upsert_device(mac, provision_error=detail)
                store.event(mac, "provision_failed", f"configuration {version} rejected: {detail}")
                log.error("%s rejected configuration %s: %s", mac, version, detail)
            else:
                self._rejected.pop(mac, None)
                if self._guard.pop(mac, ("",))[0] == "armed":
                    store.set_setting(f"dhcp_guard:{mac}", None)
                store.upsert_device(mac, provisioned_at=time.time(), provision_error=None)
                store.event(mac, "provisioned", f"configuration {version} applied"
                            + ("" if result == "ok" else f" ({detail}; not verified)"))
            self.ctl.cond.notify_all()

