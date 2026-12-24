"""Controller core: the device list, desired configuration, command queue,
events, statistics and the management API used by both the service daemon
and the on-demand client.

Everything vendor-specific lives in a driver (unicli/drivers); each device
row names its driver.  See unicli/drivers/base.py for the split.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import threading
import time

from . import alerts, backup, camwatch, devcfg, firmware, dhcpprobe, metrics, drivers, networks, radius, radiusd, safedir, sitekey, snapshot, sshutil, templates, topology
from .drivers.base import ACTIONS, Driver, PushDriver
from .errors import APIError
from .settings import Settings
from .store import Store

log = logging.getLogger("unicli")

__all__ = ["APIError", "Controller", "norm_mac"]


def norm_mac(s: str) -> str | None:
    h = re.sub(r"[^0-9a-fA-F]", "", s or "")
    if len(h) != 12 or not re.fullmatch(r"[0-9a-fA-F:.\-]+", s):
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).lower()


def fmt_secs(t: float) -> str:
    t = int(t)
    d, r = divmod(t, 86400)
    h, r = divmod(r, 3600)
    m, sec = divmod(r, 60)
    return f"{d}d{h}h" if d else f"{h}h{m:02d}m" if h else f"{m}m{sec:02d}s"


_OUI: dict | None = None
OUI_FILES = ("/usr/share/ieee-data/oui.csv", "/usr/share/hwdata/oui.txt", "/usr/share/misc/oui.txt")
# the smaller IEEE blocks inside OUIs registered to "IEEE Registration Authority"
OUI_BLOCK_FILES = ("/usr/share/ieee-data/mam.csv", "/usr/share/ieee-data/oui36.csv")


def _oui_table() -> dict[str, str]:
    """Hex prefix (6 digits; 7 and 9 for the MA-M / MA-S blocks) ->
    manufacturer, from the system's IEEE lists (Debian: ieee-data or
    hwdata) if installed; else empty."""
    global _OUI
    if _OUI is not None:
        return _OUI
    _OUI = {}
    import csv
    for f in OUI_FILES:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                if f.endswith(".csv"):
                    for row in csv.reader(fh):
                        if len(row) >= 3 and len(row[1]) == 6:
                            _OUI[row[1].upper()] = row[2].strip()
                else:
                    for line in fh:
                        mm = re.match(r"^\s*([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.*)$", line)
                        if mm:
                            _OUI[mm.group(1).upper()] = mm.group(2).strip()
        except OSError:
            continue
        if _OUI:
            break
    for f in OUI_BLOCK_FILES:
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for row in csv.reader(fh):
                    if len(row) >= 3 and len(row[1]) in (7, 9) and row[2].strip() != "Private":
                        _OUI[row[1].upper()] = row[2].strip()
        except OSError:
            continue
    return _OUI


def _ipv4(v) -> str | None:
    """An IPv4 address as text, or None (devices report "--", "0.0.0.0", "" for none)."""
    try:
        a = ipaddress.IPv4Address(str(v).strip())
    except ValueError:
        return None
    return None if a.is_unspecified else str(a)


def oui_vendor(mac: str) -> str | None:
    """The manufacturer of a MAC address from the IEEE lists: the longest
    registered prefix; None when unknown or only "IEEE Registration
    Authority" (a block registry, not a maker)."""
    t, h = _oui_table(), mac.replace(":", "").replace("-", "").upper()
    for n in (9, 7, 6):
        v = t.get(h[:n])
        if v and v != "IEEE Registration Authority":
            return v
    return None


def sibling_mac(mac: str, base: str) -> bool:
    """mac is one a device derives from its own base MAC: an AP's radio and
    BSSIDs (the next few addresses, sometimes with the first byte turned into
    a locally administered one, as UniFi does for extra and mesh SSIDs)."""
    try:
        a, b = bytes.fromhex(mac.replace(":", "")), bytes.fromhex(base.replace(":", ""))
    except ValueError:
        return False
    if len(a) != 6 or len(b) != 6 or a == b:
        return False
    if a[0] != b[0] and not (a[0] & 2 and not b[0] & 2):
        return False
    return 0 < int.from_bytes(a[1:], "big") - int.from_bytes(b[1:], "big") <= 16


def _local_macs() -> set[str]:
    """The MACs of this host's own network interfaces."""
    out = set()
    try:
        for n in os.listdir("/sys/class/net"):
            try:
                with open(f"/sys/class/net/{n}/address") as f:
                    m = f.read().strip().lower()
            except OSError:
                continue
            if m and m != "00:00:00:00:00:00":
                out.add(m)
    except OSError:
        pass
    return out


def _dur(s: float) -> str:
    """A rough length of time: 45 s, 12 min, 3 h 5 min, 2 d 4 h."""
    s = int(max(0, s))
    if s < 90:
        return f"{s} s"
    m = round(s / 60)
    if m < 90:
        return f"{m} min"
    h, m = divmod(m, 60)
    if h < 48:
        return f"{h} h {m} min" if m else f"{h} h"
    d, h = divmod(h, 24)
    return f"{d} d {h} h" if h else f"{d} d"


class Controller:
    def __init__(self, settings: Settings, store: Store, service: bool = False):
        self.s = settings
        self.store = store
        self.service = service
        self.lock = threading.RLock()
        self.caller = threading.local()   # .uid: the control socket's peer (server.py); unset: this process
        self.cond = threading.Condition(self.lock)
        self.started = time.time()
        self._online: dict[str, bool] = {}
        self._came_back: set[str] = set()
        self._addr_tried: dict[tuple, float] = {}   # (mac, ip) -> when a missing device was tried there
        self._addr_busy: set[str] = set()   # reported again after being seen offline: maintenance tells
        self._expect_down: dict[str, float] = {}   # mac -> until: restarts UniCLI started
        self._fw_locks: dict[str, threading.Lock] = {}   # one download per image at a time
        self._clip_lock = threading.Lock()                  # the record of downloaded recordings
        self._cam_locks: dict[str, threading.Lock] = {}     # one download per camera at a time
        self._camwatch_at, self._camwatch_busy, self._archive_busy = 0.0, False, False
        self._archive_fails: dict[tuple, int] = {}
        self._drift_at = time.time() - 3000    # first drift check ~10 minutes after start (devices report in)
        self.site: sitekey.SiteKey | None = (sitekey.SiteKey.load(settings.site_key_file)
                                             if settings.site_key_file else None)
        self.drivers: dict[str, Driver] = {}
        for name in settings.drivers:
            if name not in drivers.REGISTRY:
                raise ValueError(f"unknown driver {name!r}; known: {', '.join(drivers.REGISTRY)}")
            self.drivers[name] = drivers.REGISTRY[name](self)
        self._host_samples: dict[int, list] = {}  # this host's port counters, for topology
        self._topo: tuple = (0.0, None)
        self._last_paths = 0.0
        self._keep_served()

    def _keep_served(self) -> None:
        """Once: access points adopted before site networks had to be named
        (unicli serve) keep serving what they served, all of them unless
        their configuration said otherwise."""
        todo = {n for n in ("unifi", "omada-eap")
                if n in self.drivers and not self.store.get_setting(f"site_networks_explicit:{n}")}
        if not todo:
            return
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if d["state"] != "adopted" or drv is None or drv.name not in todo:
                continue
            if drv.name == "unifi" and drv.is_ap(d):
                cfg = json.loads(d["desired_cfg"]) if d.get("desired_cfg") else None
                if cfg is None or "site_networks" not in cfg:
                    cfg = {**(cfg or drv.default_config(d)), "site_networks": True}
                    self.store.upsert_device(d["mac"], desired_cfg=json.dumps(cfg))
            elif drv.name == "omada-eap" and self.store.get_setting(drv.SERVE_KEY.format(d["mac"])) is None:
                drv.set_site_networks(d, True)
        for n in todo:
            self.store.set_setting(f"site_networks_explicit:{n}", True)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def inform_url(self) -> str:
        return self.s.inform_url()

    def driver_for(self, dev: dict) -> Driver:
        name = dev.get("driver") or drivers.DEFAULT
        d = self.drivers.get(name)
        if d is None:
            raise APIError(f"{dev['mac']} needs the {name!r} driver, which is not enabled")
        return d

    def device_creds(self) -> dict:
        """Site-wide SSH credentials pushed to adopted devices."""
        if self.site:
            return self.site.ssh_creds()
        c = self.store.get_setting("device_ssh")
        if not c:
            pw = secrets.token_urlsafe(15)
            c = {"username": "admin", "password": pw, "hash": sshutil.sha512_crypt(pw)}
            self.store.set_setting("device_ssh", c)
        return c

    def resolve(self, ref: str) -> dict:
        """Find a device by MAC, IP, name or unique prefix."""
        if not ref:
            raise APIError("no device given")
        mac = norm_mac(ref)
        devs = self.store.devices()
        if mac:
            for d in devs:
                if d["mac"] == mac:
                    return d
        for key in ("ip", "name"):
            m = [d for d in devs if d[key] and d[key].lower() == ref.lower()]
            if len(m) == 1:
                return m[0]
        low = ref.lower().replace("-", ":")
        m = [d for d in devs if d["mac"].startswith(low) or d["mac"].replace(":", "").endswith(low.replace(":", ""))
             or (d["name"] or "").lower().startswith(low)]
        if len(m) == 1:
            return m[0]
        if len(m) > 1:
            raise APIError(f"{ref!r} is ambiguous: " + ", ".join(d["mac"] for d in m))
        raise APIError(f"no such device: {ref}")

    def cfg(self, dev: dict) -> dict:
        """The device's desired configuration (the default until one is set)."""
        if dev.get("desired_cfg"):
            return json.loads(dev["desired_cfg"])
        return self.driver_for(dev).default_config(dev)

    def networks(self) -> dict:
        """The site networks (see unicli/networks.py)."""
        return self.store.get_setting("networks") or {}

    def api_serve(self, device: str, networks=None) -> dict:
        """Which site networks an access point broadcasts the SSIDs of:
        "all", "none" or a list of VLAN ids ("untagged" for 0). Without
        networks: show it. New access points serve none until told."""
        d = self.resolve(device)
        drv = self.driver_for(d)
        if networks is not None:
            if networks in ("all", True):
                value = True
            elif networks in ("none", False, ""):
                value = False
            else:
                items = networks if isinstance(networks, list) else str(networks).split(",")
                from . import networks as netmod
                value = sorted({netmod.parse_vid(v) for v in items if str(v).strip()})
                unknown = [v for v in value if str(v) not in self.networks()]
                if unknown:
                    raise APIError("no such site network: " + ", ".join(netmod.label(v) for v in unknown))
            drv.set_site_networks(d, value)
            with self.lock:
                from . import networks as netmod
                self.store.event(d["mac"], "serve", "site networks served: " + (
                    "all" if value is True else "none" if value is False else
                    ", ".join(netmod.label(v) for v in value)))
                self.cond.notify_all()
            drv.changed(d["mac"])
            d = self.resolve(device)
        sn = drv.site_networks(d)
        return {"mac": d["mac"], "name": d["name"], "site_networks": sn,
                "serves": [vid for vid in sorted(self.networks(), key=int) if drv.serves(d, vid)]}

    def mesh(self) -> dict | None:
        """The site's wireless mesh for UniFi access points ({essid, psk}), or
        None when it is off."""
        m = self.store.get_setting("mesh") or {}
        if not m.get("enabled"):
            return None
        drv = self.drivers.get("unifi")
        vlans = set()
        for d in self.store.devices() if drv else ():
            if d["state"] == "adopted" and d.get("driver", "unifi") in (None, "", "unifi") and drv.is_ap(d):
                vlans |= drv.mesh_vlans(d)
        return {"essid": m["essid"], "psk": m["psk"], "vlans": sorted(vlans)}

    def api_mesh_pin(self, device: str, parent: str = "auto") -> dict:
        """Preferred mesh parent of a UniFi access point ("auto": none). The
        AP tries it first and falls back to any other parent."""
        d = self.resolve(device)
        drv = self.driver_for(d)
        if drv.name != "unifi" or not drv.is_ap(d):
            raise APIError(f"{d['name'] or d['mac']} is not a UniFi access point")
        mac = None
        if parent != "auto":
            p = self.resolve(parent)
            if p["mac"] == d["mac"] or self.driver_for(p).name != "unifi" or not self.driver_for(p).is_ap(p):
                raise APIError(f"{parent}: the parent must be another UniFi access point")
            mac = p["mac"]
        self.api_set_config(d["mac"], {**self.cfg(d), "mesh_parent": mac})
        return self.api_mesh("status")

    def api_mesh(self, action: str = "status") -> dict:
        """UniFi wireless mesh: status, on or off. On: every UniFi access
        point that takes part (its config "mesh", default true) offers a
        hidden backhaul on 5 GHz and uplinks through another one's when its
        Ethernet link is down. The SSID and key are made once per site."""
        if action not in ("status", "on", "off"):
            raise APIError("mesh: status, on or off")
        with self.lock:
            m = self.store.get_setting("mesh") or {}
            if action != "status":
                if not m.get("essid"):
                    import secrets
                    m = {"essid": "vwire-" + secrets.token_hex(8), "psk": secrets.token_hex(16)}
                m["enabled"] = action == "on"
                self.store.set_setting("mesh", m)
                self.store.event(None, "mesh", f"wireless mesh {action}")
            aps = []
            for d in self.store.devices():
                drv = self.drivers.get(d.get("driver"))
                if d["state"] != "adopted" or not drv or drv.name != "unifi" or not drv.is_ap(d):
                    continue
                aps.append({"mac": d["mac"], "name": d["name"], **drv.mesh_state(d)})
        if action != "status":
            for a in aps:
                self.drivers["unifi"].changed(a["mac"])
        cands = self.drivers["unifi"].mesh_candidates() if "unifi" in self.drivers and m.get("enabled") else []
        return {"enabled": bool(m.get("enabled")), "essid": m.get("essid"), "aps": aps, "candidates": cands}

    # how long a parent offers the mesh to a factory-default AP (firmware)
    MESH_OFFER_SECS = 300

    def api_mesh_adopt(self, device: str, via: str = "auto") -> dict:
        """Let a factory-default UniFi access point with no wired uplink join
        the mesh: the parent(s) put the mesh SSID, key and this controller's
        address, for that AP only, into their backhaul beacons for five
        minutes. The AP then joins and informs, and can be adopted as usual.
        device: its MAC (the serial number on its label); via: the parent,
        or "auto": every meshing AP that hears it (else every meshing AP)."""
        mac = re.sub(r"[^0-9a-f]", "", str(device).lower())
        if len(mac) != 12:
            raise APIError(f"{device}: give the access point's MAC address (its serial number)")
        mac = ":".join(mac[i:i + 2] for i in range(0, 12, 2))
        if not self.mesh():
            raise APIError("the wireless mesh is off: unicli mesh on")
        drv = self.drivers["unifi"]
        known = self.store.get_device(mac)
        if known and known["state"] == "adopted":
            raise APIError(f"{known['name'] or mac} is already adopted")
        meshing = []
        for d in self.store.devices():
            if (d["state"] == "adopted" and d.get("driver", "unifi") in (None, "", "unifi") and drv.is_ap(d)
                    and drv.mesh_state(d)["takes_part"]):
                meshing.append(d)
        if via != "auto":
            p = self.resolve(via)
            if p["mac"] not in {d["mac"] for d in meshing}:
                raise APIError(f"{via}: not a UniFi access point taking part in the mesh")
            parents = [p]
        else:
            heard = next((c["heard_by"] for c in drv.mesh_candidates() if c["mac"] == mac), [])
            hm = {h["mac"] for h in heard}
            parents = [d for d in meshing if d["mac"] in hm] or meshing
        if not parents:
            raise APIError("no UniFi access point takes part in the mesh")
        for p in parents:
            self.store.add_command(p["mac"], {"action": "mesh_offer", "mac": mac})
            drv.changed(p["mac"])
        with self.lock:
            self.cond.notify_all()
        names = [p["name"] or p["mac"] for p in parents]
        self.store.event(mac, "mesh_offer", "mesh offered over the air via " + ", ".join(names))
        return {"mac": mac, "via": names, "seconds": self.MESH_OFFER_SECS}

    def radius_profiles(self) -> dict:
        """RADIUS server profiles (see unicli/radius.py), with secrets; with
        the built-in server enabled, also its profile "local" (its address
        differs per device: see radius_profile)."""
        out = dict(self.store.get_setting("radius") or {})
        srv = self.store.get_setting("radius_server") or {}
        if srv.get("enabled"):
            out[radiusd.LOCAL] = {"auth": [{"ip": "0.0.0.0", "port": 1812, "secret": srv["secret"]}],
                                  "acct": [{"ip": "0.0.0.0", "port": 1813, "secret": srv["secret"]}]}
        return out

    # this host's address towards a device (replaced in tests)
    route_source = staticmethod(radiusd.route_source)

    def radius_profile(self, name: str, dev: dict | None = None) -> dict | None:
        """A profile as device dev uses it: "local" points at this host's
        address on the route to the device."""
        p = self.radius_profiles().get(name)
        if p and name == radiusd.LOCAL and dev is not None:
            ip = (self.route_source(dev["ip"]) if dev.get("ip") else None) or "0.0.0.0"
            p = {k: [{**x, "ip": ip} for x in p[k]] for k in ("auth", "acct")}
        return p

    def desired_version(self, dev: dict) -> str | None:
        if dev["state"] != "adopted":
            return None
        return self.driver_for(dev).desired_version(dev)

    def is_online(self, dev: dict) -> bool:
        drv = self.drivers.get(dev.get("driver") or drivers.DEFAULT)
        limit = max(self.s.offline_after, 2.5 * getattr(drv, "poll_interval", 0))  # polled devices
        return bool(dev.get("last_seen")) and time.time() - dev["last_seen"] < limit

    # ------------------------------------------------------------------
    # called by drivers
    # ------------------------------------------------------------------
    def observe(self, mac: str, raw: dict, full: bool = True, hostname: str | None = None, **fields) -> dict:
        """A driver read fresh status from a device (core lock held).

        raw is the driver's status document; full is False for partial
        updates that carry no port data.  fields are device columns (ip,
        model, version, cfgversion, ...)."""
        now = time.time()
        dev = self.store.get_device(mac)
        drv = self.driver_for(dev)
        prev = drv.ports(dev) if full else None
        was_up = self._uptime(drv, dev)
        fields.update(last_seen=now, last_inform=json.dumps(raw))
        if hostname and not dev.get("name"):
            fields["name"] = hostname
        self.store.upsert_device(mac, **fields)
        if self._online.get(mac) is False:
            self.store.event(mac, "online", "device is back online")
            self._came_back.add(mac)
        self._online[mac] = True
        dev = self.store.get_device(mac)
        up = self._uptime(drv, dev)
        if was_up is not None and up is not None and up + 30 < was_up:
            # its uptime went back: it restarted, even if too briefly to be seen offline
            self.store.event(mac, "restarted", f"device restarted (up {fmt_secs(up)}; it had been up "
                                               f"{fmt_secs(was_up)})")
        if full:
            cur = drv.ports(dev)
            self._port_events(mac, prev, cur)
            self._collect(dev, drv, cur, now)
        return self.store.get_device(mac)

    @staticmethod
    def _uptime(drv: Driver, dev: dict) -> float | None:
        """The uptime in the device's last status, in seconds, if known."""
        if not dev or not dev.get("last_inform"):
            return None
        try:
            v = drv.info(dev).get("uptime")
            return float(v) if v is not None else None
        except Exception:   # a status the driver cannot read: no restart detection
            return None

    def on_discovery(self, info: dict, driver: str) -> None:
        """A driver found a device. info: mac, ip, seen, model,
        model_display, version, hostname, default."""
        with self.lock:
            mac = info["mac"]
            dev = self.store.get_device(mac)
            fields = dict(last_discovered=info["seen"])
            if info.get("ip"):
                fields["ip"] = info["ip"]
            if not dev or dev["state"] == "pending":
                fields.update(model=info.get("model"), model_display=info.get("model_display"),
                              version=info.get("version"), driver=driver)
                if not (dev and dev.get("name")):
                    fields["name"] = info.get("hostname")
            if dev and dev.get("last_seen") and self.is_online(dev):
                fields.pop("ip", None)  # status data is authoritative
            self.store.upsert_device(mac, **fields)
            if not dev:
                self.store.event(mac, "discovered", f"{info.get('model_display') or '?'} at {info.get('ip')} "
                                                    f"(fw {info.get('version') or '?'}, default={info.get('default')})")
            self.cond.notify_all()

    RETRY_ADDRESS = 300      # seconds before the same address is tried again for a missing device

    def _address_seen(self, mac: str | None, ip: str | None, wait: bool = False) -> None:
        """A sighting with an address (a device's client list, a router's ARP
        table or DHCP leases): if it is a managed device that stopped reporting,
        at an address other than its own, try it there (in the background)."""
        if not mac or not ip or self._online.get(mac) is not False:
            return
        dev = self.store.get_device(mac)
        if not dev or dev["state"] != "adopted" or dev.get("ip") == ip:
            return
        drv = self.drivers.get(dev.get("driver") or drivers.DEFAULT)
        if not drv or not getattr(drv, "poll_interval", 0) or not hasattr(drv, "try_address"):
            return               # devices that report on their own say where they are
        now = time.time()
        if now - self._addr_tried.get((mac, ip), 0) < self.RETRY_ADDRESS or mac in self._addr_busy:
            return
        self._addr_tried[(mac, ip)] = now
        self._addr_busy.add(mac)

        def run():
            try:
                drv.try_address(dev, ip)
            finally:
                self._addr_busy.discard(mac)
        if wait:
            run()
        else:
            threading.Thread(target=run, name="relocate", daemon=True).start()

    def _port_events(self, mac: str, prev: list[dict], cur: list[dict]) -> None:
        old = {p["port"]: p for p in prev}
        for p in cur:
            o = old.get(p["port"])
            if o is not None and bool(o["up"]) != bool(p["up"]):
                if p["up"]:
                    self.store.event(mac, "port_up", f"port {p['port']} up at {p['speed']} Mbps")
                else:
                    self.store.event(mac, "port_down", f"port {p['port']} down")

    def _collect(self, dev: dict, drv: Driver, ports: list[dict], now: float) -> None:
        mac = dev["mac"]
        for c in drv.clients(dev, ports):
            self.store.execute(
                "INSERT INTO clients(mac, device, port, vlan, ip, first_seen, last_seen, ssid, band, signal, "
                "hostname, vendor) VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(mac, device) DO UPDATE SET port=excluded.port, vlan=excluded.vlan, "
                "ip=COALESCE(excluded.ip, clients.ip), last_seen=excluded.last_seen, ssid=excluded.ssid, "
                "band=excluded.band, signal=excluded.signal, hostname=COALESCE(excluded.hostname, clients.hostname), "
                "vendor=COALESCE(excluded.vendor, clients.vendor)",
                (c.get("mac"), mac, c.get("port"), c.get("vlan"), _ipv4(c.get("ip")), now, now, c.get("ssid"),
                 c.get("band"), c.get("signal"), c.get("hostname"), c.get("vendor")))
            self._address_seen(c.get("mac"), _ipv4(c.get("ip")))
        for le in drv.leases_seen(dev):          # a router's DHCP leases, from this status
            self._address_seen(le.get("mac"), _ipv4(le.get("ip")))
        if now - (dev.get("last_stats") or 0) < self.s.stats_interval:
            return
        rows = [(now, mac, p["port"], int(bool(p["up"])), p["speed"],
                 p["rx_bytes"], p["tx_bytes"], p["rx_packets"], p["tx_packets"],
                 p["rx_errors"], p["tx_errors"], p["rx_dropped"], p["tx_dropped"],
                 float(p["poe_power"] or 0)) for p in ports]
        with self.store.lock:
            self.store.db.executemany("INSERT INTO port_stats VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)

        def f(v):
            try:
                return float(v)
            except (TypeError, ValueError):
                return None
        inf = drv.info(dev)
        poe_used = sum(f(p["poe_power"]) or 0 for p in ports)
        self.store.execute("INSERT INTO device_stats VALUES (?,?,?,?,?,?,?)",
                           (now, mac, inf.get("uptime"), f(inf.get("cpu")), f(inf.get("mem")),
                            f(inf.get("temperature")), poe_used))
        self.store.upsert_device(mac, last_stats=now)

    # ------------------------------------------------------------------
    # lifecycle
    # ------------------------------------------------------------------
    def start(self) -> list[str]:
        warnings = []
        self._stable_keys()
        for d in self.drivers.values():
            warnings += d.start()
        return warnings

    def _stable_keys(self) -> None:
        """Devices adopted under a MAC that is not their hardware's (a
        router's bridge) move to one that is, before their drivers run."""
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or "")
            new = drv.stable_mac(d) if drv and d.get("state") == "adopted" else None
            if new and not self.store.get_device(new):
                self._rekey(d, new)

    def _rekey(self, d: dict, new: str) -> None:
        """Keep device d under the MAC new (before its driver runs)."""
        old = d["mac"]
        self.store.rekey_device(old, new)
        c = backup.config(self.store)
        for m in backup.runs(c):        # backups name devices by MAC: restore must still find them
            p = os.path.join(c["dir"], m.get("id", ""), "manifest.json")
            if m.get("incomplete") or not any(x.get("mac") == old for x in m.get("devices", [])):
                continue
            for x in m["devices"]:
                if x.get("mac") == old:
                    x["mac"] = new
            try:
                backup.write(p, json.dumps(m, indent=2).encode())
            except OSError as e:
                log.warning("%s: %s", p, e)
        self.store.event(new, "rekeyed", f"now kept under {new}, a MAC of its own hardware (was {old})")
        log.warning("%s (%s): now kept under %s", d.get("name") or old, old, new)

    def stop(self) -> None:
        for d in self.drivers.values():
            d.stop()
        if self._metrics_srv:
            self._metrics_srv.close()
            self._metrics_srv = None

    # -- metrics export (unicli/metrics.py) ---------------------------------
    _metrics_srv = None
    _metrics_on: tuple = ()

    def _metrics_config(self) -> dict:
        return {**metrics.DEFAULTS, **(self.store.get_setting("metrics") or {})}

    def _metrics_sync(self) -> None:
        """Service mode: run the metrics listener as configured."""
        c = self._metrics_config()
        want = (c["listen"], c["token"]) if c["listen"] else ()
        if want == self._metrics_on and (self._metrics_srv or not want):
            return
        if self._metrics_srv:
            self._metrics_srv.close()
            self._metrics_srv = None
        self._metrics_on = want
        if not want:
            return
        try:
            self._metrics_srv = metrics.MetricsServer(metrics.check_listen(c["listen"]), self, c["token"])
            log.info("metrics on http://%s/metrics", c["listen"])
        except (OSError, ValueError) as e:
            log.error("metrics: cannot listen on %s: %s", c["listen"], e)
            self.store.event(None, "metrics", f"cannot listen on {c['listen']}: {e}")

    def api_metrics(self) -> str:
        """The metrics text (Prometheus format), as the listener serves it."""
        return metrics.collect(self)

    def api_metrics_config(self, listen: str | None = None, token: str | None = None) -> dict:
        """Where the service serves /metrics ('' = off, the default) and an
        optional bearer token. Root only: it opens a network port."""
        c = self._metrics_config()
        if listen is not None or token is not None:
            if not self._caller_is_root():
                raise APIError("only root may change the metrics listener")
            if listen is not None:
                try:
                    metrics.check_listen(listen)
                except ValueError as e:
                    raise APIError(str(e)) from None
                c["listen"] = listen.strip()
            if token is not None:
                if token and (len(token) < 16 or not token.isprintable() or " " in token):
                    raise APIError("the token is at least 16 printable characters without spaces (or '' for none)")
                c["token"] = token
            self.store.set_setting("metrics", c)
            self.store.event(None, "metrics", f"metrics listener {c['listen'] or 'off'}"
                             + (" (token required)" if c["token"] else ""))
            if self.service:
                self._metrics_sync()
        running = bool(self._metrics_srv)
        return {"listen": c["listen"], "token": bool(c["token"]), "running": running,
                "service": self.service}

    def probe(self) -> None:
        for d in self.drivers.values():
            d.probe()

    def maintenance(self) -> None:
        """Service mode, every few seconds."""
        gone, back = [], []
        with self.lock:
            for d in self.store.devices():
                if not d.get("last_seen"):
                    continue
                online = self.is_online(d)
                drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
                if not online and drv and drv.quiet(d):
                    continue
                if self._online.get(d["mac"], online) and not online:
                    self.store.event(d["mac"], "offline", "no status for %ds" % int(time.time() - d["last_seen"]))
                    gone.append(d)
                if online and not self._online.get(d["mac"], False):    # came back, or first look after a start
                    back.append(d)
                self._online[d["mac"]] = online
            for m in self._came_back - {d["mac"] for d in back}:   # an inform flipped it before this look
                d = self.store.get_device(m)
                if d and self.is_online(d):
                    back.append(d)
            self._came_back.clear()
        now = time.time()
        for m in [m for m, t in self._expect_down.items() if t < now]:
            self._expect_down.pop(m, None)
        for d in gone:
            if d["mac"] in self._expect_down:   # a reboot, upgrade or reset UniCLI started
                continue
            self.alert("device-offline", f"{d['name'] or d['mac']} ({d.get('ip') or '-'}) stopped reporting",
                       mac=d["mac"], data={"device": d["name"], "ip": d.get("ip"), "model": d.get("model"),
                                           "last_seen": d.get("last_seen")})
        for d in back:
            self._device_back(d)
        for drv in self.drivers.values():
            try:
                drv.tick()
            except Exception:
                log.exception("%s driver tick failed", drv.name)
        self._sample_host()
        for mac in list(self.store.get_setting("pending_templates") or {}):
            try:
                self.apply_pending_template(mac)
            except Exception:
                log.exception("applying the template for %s failed", mac)
        if time.time() - self._last_paths > 60:
            self._last_paths = time.time()
            try:
                self._enforce_paths(self.networks())
            except Exception:
                log.exception("VLAN path check failed")
        bc = backup.config(self.store)
        if bc["schedule"] != "off" and not self._backup_busy and \
                backup.due(bc, self.store.get_setting("backup_last") or 0.0, time.time()):
            self.store.set_setting("backup_last", time.time())
            self._backup_busy = True
            threading.Thread(target=self._backup_scheduled, name="backup", daemon=True).start()
        rules = alerts.config(self.store)["rules"]
        if rules["firmware-available"].get("enabled") and not self._fw_busy and \
                time.time() - (self.store.get_setting("firmware_check") or {}).get("time", 0) >= 86400:
            self._fw_busy = True
            threading.Thread(target=self._firmware_scheduled, name="firmware-check", daemon=True).start()
        self._metrics_sync()
        dr = rules["config-drift"]
        if dr.get("enabled") and not self._drift_busy and \
                time.time() - self._drift_at >= max(5, int(dr.get("interval") or 60)) * 60:
            self._drift_at, self._drift_busy = time.time(), True
            threading.Thread(target=self._drift_scheduled, args=(bool(dr.get("fix")),), name="drift",
                             daemon=True).start()
        if (rules["camera-motion"].get("enabled") or camwatch.config(self.store)["enabled"]) and \
                not self._camwatch_busy and time.time() - self._camwatch_at >= camwatch.EVERY:
            self._camwatch_at, self._camwatch_busy = time.time(), True
            threading.Thread(target=self._camera_watch, name="camera-watch", daemon=True).start()
        on = [rules[k] for k in alerts.DHCP_KINDS if rules[k].get("enabled")]
        if on and not self._dhcp_watch_busy:
            every = max(5, min(int(r.get("interval") or 15) for r in on)) * 60
            if time.time() - self._dhcp_watch_at >= every:
                self._dhcp_watch_at, self._dhcp_watch_busy = time.time(), True
                threading.Thread(target=self._dhcp_watch, name="dhcp-watch", daemon=True).start()
        if time.time() - max(self._history_at, self._history_try) > self.HISTORY_EVERY:
            self._history_try = time.time()
            try:
                self.api_hosts(max_age=30 * 86400)   # records the client history
            except Exception:
                log.exception("client history snapshot failed")
        self.store.prune(self.s.stats_retention_days, self.s.history_retention_days)

    # ------------------------------------------------------------------
    # physical topology (unicli/topology.py)
    # ------------------------------------------------------------------
    SAMPLE_KEEP = 2700  # seconds of counters kept for correlation

    def _sample_host(self) -> None:
        t = time.time()
        for p in topology.host_ports():
            buf = self._host_samples.setdefault(p["port"], [])
            if buf and t - buf[-1][0] < 30:
                continue
            buf.append((t, p["rx_bytes"], p["tx_bytes"], p["rx_packets"], p["tx_packets"]))
            while buf and t - buf[0][0] > self.SAMPLE_KEEP:
                buf.pop(0)

    def _samples(self) -> dict:
        out: dict = {}

        def put(key, ts, rxb, txb, rxp, txp):
            e = out.setdefault(key, {"bytes": [], "packets": []})
            if rxb is not None and txb is not None:
                e["bytes"].append((ts, rxb, txb))
            if rxp is not None and txp is not None:
                e["packets"].append((ts, rxp, txp))
        for r in self.store.query("SELECT ts, mac, port, rx_bytes, tx_bytes, rx_packets, tx_packets "
                                  "FROM port_stats WHERE ts > ? ORDER BY ts", (time.time() - self.SAMPLE_KEEP,)):
            put((r["mac"], r["port"]), r["ts"], r["rx_bytes"], r["tx_bytes"], r["rx_packets"], r["tx_packets"])
        for port, buf in self._host_samples.items():
            for row in buf:
                put(("controller", port), *row)
        return out

    def _topo_nodes(self) -> list:
        nodes = []
        devs = []
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if d["state"] != "adopted" or not drv or not d.get("last_inform"):
                continue
            try:
                devs.append((d, drv, {str(m).lower(): p for m, p in drv.macs(d).items()}, drv.role(d)))
            except Exception:  # noqa: BLE001 - a bad status document must not hide the rest
                log.exception("topology: %s", d["mac"])
        # which adopted device's MACs belong to whom: a Wi-Fi client of an AP
        # that is itself adopted (a camera) hangs off that AP over the air
        mine = {m: d["mac"] for d, _, macs, _ in devs for m in list(macs) + [d["mac"].lower()]}
        air: dict[str, str] = {}
        ap_clients: dict[str, set] = {}
        for d, drv, _, role in devs:
            if role != "ap":
                continue
            try:
                cl = {str(c["mac"]).lower() for c in drv.clients(d, []) if c.get("mac")}
            except Exception:  # noqa: BLE001
                log.exception("topology: %s clients", d["mac"])
                cl = set()
            ap_clients[d["mac"]] = cl
            for m in cl:
                if m in mine and mine[m] != d["mac"]:
                    air.setdefault(mine[m], d["mac"])
        for d, drv, macs, role in devs:
            try:
                # Wi-Fi clients are reached through the AP: where another
                # device learns them (e.g. the router's ARP on a VLAN of a
                # port), the AP is behind that port
                for m in ap_clients.get(d["mac"], ()):
                    if m not in mine:
                        macs.setdefault(m, None)
                uplink, via = drv.wireless_uplink(d), "mesh"
                if not uplink and d["mac"] in air:
                    uplink, via = air[d["mac"]], "wifi"
                nodes.append(topology.Node(d["mac"], d["name"] or d["mac"], role or "device",
                                           drv.ports(d), macs, drv.fdb(d), drv.lldp(d),
                                           bridge=role in ("switch", "router"), partial=drv.fdb_partial(d),
                                           uplink=uplink, uplink_via=via))
            except Exception:  # noqa: BLE001 - a bad status document must not hide the rest
                log.exception("topology: %s", d["mac"])
        hp = topology.host_ports()
        nodes.append(topology.Node("controller", "controller", "controller", hp,
                                   {p["mac"]: p["port"] for p in hp if p.get("mac")}, None, [], bridge=False))
        return nodes

    def topology(self, fresh: bool = False) -> tuple[list, dict]:
        t, cached = self._topo
        if cached and not fresh and time.time() - t < 20:
            return cached
        nodes = self._topo_nodes()
        topo = topology.infer(nodes, self.store.get_setting("links") or [], self._samples())
        self._topo = (time.time(), (nodes, topo))
        return nodes, topo

    @staticmethod
    def _root(nodes: list) -> str:
        return next((n.id for n in nodes if n.role == "router"), "controller")

    def port_toward_controller(self, mac: str) -> int | None:
        """The port of device mac on the path to this host, if known
        through trusted links (lock-out guards)."""
        nodes, topo = self.topology()
        trusted = {**topo, "links": [lk for lk in topo["links"] if lk["via"] in topology.TRUSTED],
                   "segments": topo["segments"]}
        hops = topology.paths(nodes, trusted, "controller").get(mac)
        return hops[-1]["in"] if hops else None

    def _resolve_port(self, node, port) -> int:
        if node is None:
            raise APIError("no such device in the topology")
        idx = node.port_from_id(str(port))
        if idx is None:
            raise APIError(f"{node.name} has no port {port!r}: "
                           + ", ".join(node.label(i) for i in sorted(node.ports)))
        return idx

    def _topo_node(self, ref: str):
        nodes, _ = self.topology(fresh=True)
        if ref in ("controller", "this", "host"):
            return next(n for n in nodes if n.id == "controller")
        d = self.resolve(ref)
        n = next((n for n in nodes if n.id == d["mac"]), None)
        if n is None:
            raise APIError(f"{d['name'] or d['mac']} has no status yet")
        return n

    def api_link_add(self, a: str, a_port, b: str, b_port) -> dict:
        """Declare a cable: device a port a_port to device b port b_port
        ("controller" is this host)."""
        na, nb = self._topo_node(a), self._topo_node(b)
        pa, pb = self._resolve_port(na, a_port), self._resolve_port(nb, b_port)
        if na.id == nb.id:
            raise APIError("a link joins two different devices")
        with self.lock:
            links = [lk for lk in self.store.get_setting("links") or []
                     if not ({tuple(lk["a"]), tuple(lk["b"])} & {(na.id, pa), (nb.id, pb)})]
            links.append({"a": [na.id, pa], "b": [nb.id, pb]})
            self.store.set_setting("links", links)
            self.store.event(None, "topology", f"link {na.label(pa)} - {nb.label(pb)} declared")
        self._topo = (0.0, None)
        return {"a": na.label(pa), "b": nb.label(pb)}

    # -- link probe: where is this host's interface plugged in? ------------------
    PROBE_RATE = 200          # pings per second
    PROBE_SIZE = 1000         # ping payload bytes (frame ~1042 bytes)
    PROBE_WINDOW = 12         # seconds per counter window (UniFi informs every ~10 s)

    def _probe_target(self, iface: str) -> str:
        try:
            out = subprocess.run(["ip", "-j", "-4", "route", "show", "default", "dev", iface],
                                 capture_output=True, text=True, timeout=5).stdout
            for r in json.loads(out or "[]"):
                if r.get("gateway"):
                    return r["gateway"]
        except (OSError, ValueError, subprocess.TimeoutExpired):
            pass
        nets = [a.network for i, a in dhcpprobe.local_interfaces() if i == iface]
        devs = [d for d in self.store.devices() if d["state"] == "adopted" and d.get("ip")]
        role = {}
        for d in devs:
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            role[d["mac"]] = drv.role(d) if drv else None
        for want in ("router", None):
            for d in devs:
                try:
                    inside = any(ipaddress.IPv4Address(d["ip"]) in n for n in nets)
                except ValueError:
                    inside = False
                if inside and (want is None or role[d["mac"]] == want):
                    return d["ip"]
        raise APIError(f"{iface}: no default gateway and no UniCLI device on its subnet to send to; "
                       "give one with --target IP")

    def _fresh_counters(self, mac: str, after: float, timeout: float = 25.0):
        """(timestamp, {port: (rx, tx, kind)}) from status newer than 'after':
        polled devices are asked now, the others (UniFi) send their next inform."""
        if after > time.time():
            time.sleep(after - time.time())   # a reading from before 'after' would not do
        dev = self.store.get_device(mac)
        drv = self.drivers.get(dev.get("driver") or drivers.DEFAULT)
        if isinstance(drv, PushDriver):
            run_job = getattr(drv, "_job", None)
            if run_job:
                threading.Thread(target=run_job, args=(mac, False), daemon=True).start()
        end = time.time() + timeout
        while time.time() < end:
            dev = self.store.get_device(mac)
            if dev and (dev.get("last_seen") or 0) > after:
                out = {}
                for p in drv.ports(dev):
                    if p.get("rx_packets") is not None and p.get("tx_packets") is not None:
                        out[p["port"]] = (p["rx_packets"], p["tx_packets"], "packets")
                    elif p.get("rx_bytes") is not None and p.get("tx_bytes") is not None:
                        out[p["port"]] = (p["rx_bytes"], p["tx_bytes"], "bytes")
                return dev["last_seen"], out
            time.sleep(0.5)
        return None

    @staticmethod
    def _iface_counters(iface: str):
        base = f"/sys/class/net/{iface}/statistics/"
        try:
            return time.time(), int(open(base + "rx_packets").read()), int(open(base + "tx_packets").read())
        except (OSError, ValueError):
            return None

    def api_link_probe(self, interface: str, target: str | None = None, dry_run: bool = False) -> dict:
        """Find the switch port this host's interface is cabled to: read every
        device's port counters, send a burst of pings out of the interface,
        read them again; the burst shows on every port along its way, and the
        one that no known link explains is where this host is plugged in."""
        iface = interface.split(":", 1)[1] if interface.startswith(("controller:", "this:", "host:")) else interface
        if iface not in {p["name"] for p in topology.host_ports()}:
            raise APIError(f"{iface!r} is not one of this host's wired interfaces: "
                           + ", ".join(p["name"] for p in topology.host_ports()))
        if not self._iface_counters(iface):
            raise APIError(f"cannot read {iface}'s counters")
        target = target or self._probe_target(iface)
        try:
            ipaddress.IPv4Address(target)
        except ValueError:
            raise APIError(f"{target!r} is not an IPv4 address") from None
        if not shutil.which("ping"):
            raise APIError("ping is not installed")
        nodes, topo = self.topology(fresh=True)
        by_id = {n.id: n for n in nodes}
        ctl_node = by_id["controller"]
        my_port = ctl_node.port_from_id(iface)
        devs = [n.id for n in nodes if n.id != "controller"]

        def windows(start_at: float, results: dict) -> None:
            def one(mac):
                a = self._fresh_counters(mac, start_at)
                b = a and self._fresh_counters(mac, a[0] + self.PROBE_WINDOW - 2)
                results[mac] = (a, b) if a and b else None
            threads = [threading.Thread(target=one, args=(m,), daemon=True) for m in devs]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        base: dict = {}
        h0 = self._iface_counters(iface)
        windows(time.time(), base)
        h1 = self._iface_counters(iface)
        burst: dict = {}
        proc = subprocess.Popen(["ping", "-I", iface, "-q", "-n", "-i", str(1 / self.PROBE_RATE),
                                 "-s", str(self.PROBE_SIZE), "-w", "90", target],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            time.sleep(1.5)
            hb0 = self._iface_counters(iface)
            windows(time.time(), burst)
            hb1 = self._iface_counters(iface)
        finally:
            proc.terminate()
            try:
                _, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                err = ""
        sent = (hb1[2] - hb0[2]) / max(hb1[0] - hb0[0], 0.1) - (h1[2] - h0[2]) / max(h1[0] - h0[0], 0.1)
        back = (hb1[1] - hb0[1]) / max(hb1[0] - hb0[0], 0.1) - (h1[1] - h0[1]) / max(h1[0] - h0[0], 0.1)
        if sent < self.PROBE_RATE * 0.3:
            raise APIError(f"the burst did not leave {iface} ({sent:.0f} packets/s): {(err or '').strip()[:200]}")
        if back < sent * 0.5:
            raise APIError(f"{target} answered only {back:.0f} of {sent:.0f} pings/s; try another --target")
        rate = (sent + back) / 2
        host_base = ((h1[1] - h0[1]) + (h1[2] - h0[2])) / max(h1[0] - h0[0], 0.1)
        frame = self.PROBE_SIZE + 46

        linked = set()   # ports a link (not this interface's) explains
        for lk in topo["links"]:
            ends = {tuple(lk["a"]), tuple(lk["b"])}
            if ("controller", my_port) in ends:
                continue
            linked |= ends
        for sg in topo["segments"]:
            linked.add(tuple(sg["at"]))
        path, silent = [], []
        for mac in devs:
            if not base.get(mac) or not burst.get(mac):
                silent.append(by_id[mac].name)
                continue
            (ta, ca), (tb, cb) = base[mac]
            (tc, cc), (td, cd) = burst[mac]
            for port in cd:
                if port not in ca or port not in cb or port not in cc:
                    continue
                kind = cd[port][2]
                d_base = [(cb[port][k] - ca[port][k]) / max(tb - ta, 0.1) for k in (0, 1)]
                d_burst = [(cd[port][k] - cc[port][k]) / max(td - tc, 0.1) for k in (0, 1)]
                if min(d_base + d_burst) < 0:
                    continue    # a counter reset
                ex = [(d_burst[k] - d_base[k]) / (frame if kind == "bytes" else 1) for k in (0, 1)]
                score = min(ex) / rate
                if score >= 0.5:
                    path.append({"device": by_id[mac].name, "id": mac, "port": port, "role": by_id[mac].role,
                                 "label": by_id[mac].label(port), "score": round(score, 2),
                                 "linked": (mac, port) in linked,
                                 "other_traffic": round(max(0.0, sum(d_base) / (frame if kind == "bytes" else 1)
                                                            - host_base), 1)})
        path.sort(key=lambda x: (x["linked"], -x["score"]))
        free = [x for x in path if not x["linked"]]
        out = {"interface": iface, "target": target, "rate": round(rate), "path": path, "silent": sorted(silent),
               "attach": None, "note": None, "added": None}
        if len(free) == 1:
            att = free[0]
            out["attach"] = att
            if att["other_traffic"] > max(20.0, host_base * 0.5):
                out["note"] = (f"the port carries about {att['other_traffic']:.0f} packets/s that aren't this "
                               "host's: probably an unmanaged switch (or another device) in between")
            if not dry_run:
                out["added"] = self.api_link_add("controller", iface, att["id"], str(att["port"]))
        elif not free:
            out["note"] = ("the burst crossed no managed port that a known link doesn't explain: " + iface +
                           " is probably on an unmanaged switch or directly on the device the path starts at"
                           if path else "the burst showed on no managed port: " + iface +
                           " does not reach " + target + " through any device UniCLI manages")
        else:
            out["note"] = "several unexplained ports carried the burst: " + ", ".join(x["label"] for x in free)
        self.store.event(None, "topology", f"link probe {iface}: " + (
            f"{out['attach']['label']}" if out["attach"] else "not placed") + (" (dry run)" if dry_run else ""))
        return out

    def api_link_remove(self, device: str, port) -> dict:
        n = self._topo_node(device)
        p = self._resolve_port(n, port)
        with self.lock:
            links = self.store.get_setting("links") or []
            keep = [lk for lk in links if (n.id, p) not in {tuple(lk["a"]), tuple(lk["b"])}]
            if len(keep) == len(links):
                raise APIError(f"no declared link on {n.label(p)}")
            self.store.set_setting("links", keep)
            self.store.event(None, "topology", f"declared link on {n.label(p)} removed")
        self._topo = (0.0, None)
        return {"removed": n.label(p)}

    def api_topology(self) -> dict:
        nodes, topo = self.topology(fresh=True)
        by = {n.id: n for n in nodes}

        def end(e):
            n = by[e[0]]
            return {"id": n.id, "name": n.name, "role": n.role, "port": e[1],
                    "label": n.label(e[1]) if e[1] is not None else f"{n.name} (port unknown)"}
        links = [{"a": end(lk["a"]), "b": end(lk["b"]), "via": lk["via"], "speed": lk["speed"],
                  "note": lk["note"], "trusted": lk["via"] in topology.TRUSTED} for lk in topo["links"]]
        segments = [{"at": end(sg["at"]), "devices": [by[i].name for i in sg["nodes"]], "hosts": sg["hosts"]}
                    for sg in topo["segments"]]
        hosts = [{"at": end(list(k)), "count": v} for k, v in sorted(topo["hosts"].items(), key=str)]
        root = self._root(nodes)
        tree, seen, island = [], set(), 0
        starts = [root] + ["controller"] + [n.id for n in nodes]
        for start in starts:
            if start in seen:
                continue
            pth = topology.paths(nodes, topo, start)
            if len(pth) < 2 and start != root:
                continue  # a device on its own: listed as unplaced
            for nid, hops in sorted(pth.items(), key=lambda kv: [str(h["node"]) + str(h["in"]) for h in kv[1]]):
                parent = hops[-2] if len(hops) > 1 else None
                tree.append({"id": nid, "name": by[nid].name, "role": by[nid].role, "depth": len(hops) - 1,
                             "via": hops[-1]["via"], "island": island,
                             "from": by[parent["node"]].label(parent["out"]) if parent and parent["out"] is not None
                             else (by[parent["node"]].name if parent else None),
                             "port": by[nid].label(hops[-1]["in"]) if hops[-1]["in"] is not None else None})
            seen |= set(pth)
            island += 1
        unplaced = [{"id": n.id, "name": n.name, "role": n.role} for n in nodes if n.id not in seen]
        return {"root": by[root].name, "links": links, "segments": segments, "hosts": hosts,
                "tree": tree, "unplaced": unplaced, "declared": len(self.store.get_setting("links") or [])}

    def _vlan_paths(self, nets: dict, fresh: bool = False) -> tuple[dict, dict]:
        """Per site network with SSIDs, the path from the router to every
        access point and whether each switch port on it carries the VLAN
        tagged.  Also returns {switch mac: {port: {vids}}}: tags missing on
        paths made only of trusted links."""
        nodes, topo = self.topology(fresh)
        by = {n.id: n for n in nodes}
        root = self._root(nodes)
        pth = topology.paths(nodes, topo, root)
        router = by[root] if by[root].role == "router" else None
        trunk = self.cfg(self.store.get_device(router.id)).get("trunk") if router else None
        res: dict = {}
        need: dict = {}
        for vid, net in nets.items():
            out = res.setdefault(vid, [])
            if not net.get("ssids") or vid == "0":  # untagged: rides each port's native VLAN, not checked here
                continue
            for ap in (n for n in nodes if n.role == "ap"):
                apdev = self.store.get_device(ap.id)
                apdrv = self.driver_for(apdev) if apdev else None
                if apdrv and not apdrv.serves(apdev, vid):
                    continue
                hops = pth.get(ap.id)
                if not hops:
                    out.append({"ap": ap.name, "state": "unknown", "path": "",
                                "detail": f"no known path from {by[root].name}: see unicli topology"})
                    continue
                problems, notes, desc, add = [], [], [], []
                guess = [h for h in hops[1:] if h["via"] == "speed"]
                for h in hops:
                    n = by.get(h["node"])
                    if n.role == "router":
                        pname = (n.ports.get(h["out"], {}).get("name") or "").split(" ")[0]
                        desc.append(n.label(h["out"]))
                        if trunk and pname and pname != trunk:
                            problems.append(f"{ap.name} is behind {pname}, the trunk is {trunk}")
                    elif n.role == "switch":
                        dev = self.store.get_device(n.id)
                        cfg = self.cfg(dev)
                        desc.append(f"{n.name} {h['in'] if h['in'] is not None else '?'}→"
                                    f"{h['out'] if h['out'] is not None else '?'}")
                        for port in (h["in"], h["out"]):
                            if port is None:
                                notes.append(f"a port of {n.name} on the path is unknown")
                                continue
                            if str(port) not in cfg.get("ports", {}):
                                continue
                            mem = devcfg.port_vlan_membership(cfg, str(port)).get(int(vid))
                            if mem != "tagged":
                                problems.append(f"{n.name} port {port} " + (
                                    f"has VLAN {vid} untagged" if mem else f"does not carry VLAN {vid}"))
                                if mem is None:
                                    add.append((n.id, port))
                    elif h["node"] == ap.id:
                        desc.append(f"(mesh) {ap.name}" if h["via"] == "mesh" else ap.name)
                    elif n.role == "ap":
                        desc.append(f"(mesh) {n.name}" if h["via"] == "mesh" else n.name)
                    if h["via"] == "segment":
                        notes.append("through an unmanaged switch")
                if guess:
                    notes.append("a link on the path is a guess (confirm it with unicli link add)")
                elif add:
                    for sid, port in add:
                        need.setdefault(sid, {}).setdefault(port, set()).add(int(vid))
                state = "missing" if problems else ("unverified" if guess or any("unknown" in x for x in notes)
                                                    else "ok")
                out.append({"ap": ap.name, "state": state, "path": " → ".join(desc),
                            "detail": "; ".join(problems + notes)})
        return res, need

    def _enforce_paths(self, nets: dict, fresh: bool = False) -> list[str]:
        """Tag site VLANs on the switch ports between the router and the
        access points (trusted links only; ports set to "all" already carry
        every VLAN).  Returns what was changed."""
        if not nets:
            return []
        _, need = self._vlan_paths(nets, fresh)
        done = []
        for sid, ports in need.items():
            with self.lock:
                d = self.store.get_device(sid)
                drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
                if "vlans" not in drv.caps(d) or drv.role(d) == "ap":
                    continue
                cfg = self.cfg(d)
                changed = []
                for port, vids in sorted(ports.items()):
                    p = cfg["ports"].get(str(port))
                    if p is None or p.get("tagged", "all") == "all":
                        continue
                    have = [] if p["tagged"] == "none" else list(p["tagged"])
                    new = [v for v in sorted(vids) if v not in have and v != p.get("native_vlan")
                           and str(v) in cfg["vlans"]]
                    if new:
                        p["tagged"] = sorted(have + new)
                        changed.append(f"port {port} +{','.join(map(str, new))}")
                if not changed:
                    continue
                try:
                    cfg = drv.validate(cfg, d)
                except (devcfg.ConfigError, APIError) as e:
                    self.store.event(sid, "topology", f"could not tag the VLAN path: {e}")
                    continue
                self.store.upsert_device(sid, desired_cfg=json.dumps(cfg))
                msg = "tagged on the path to the access points: " + "; ".join(changed)
                self.store.event(sid, "topology", msg)
                done.append(f"{d['name'] or sid}: {msg}")
                self.cond.notify_all()
            drv.changed(sid)
        return done

    # ------------------------------------------------------------------
    # API (exposed over the control socket and used by on-demand mode)
    # ------------------------------------------------------------------
    def api_status(self) -> dict:
        devs = self.store.devices()
        return {
            "mode": "service" if self.service else "on-demand",
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "inform_url": self.inform_url(),
            "devices": len(devs),
            "adopted": sum(d["state"] == "adopted" for d in devs),
            "online": sum(self.is_online(d) for d in devs),
            "pending_commands": len(self.store.pending_commands()),
            "discovery": any(d.discovering for d in self.drivers.values()),
            "drivers": list(self.drivers),
            "site_networks": len(self.networks()),
            "site_key": self.site.fingerprint if self.site else None,
        }

    def api_drivers(self) -> list[dict]:
        return [{"name": d.name, "title": d.title, "role": d.site_role or d.kind, "capabilities": sorted(d.capabilities),
                 "discovering": d.discovering} for d in self.drivers.values()]

    # -- site networks -----------------------------------------------------
    def api_networks(self) -> dict:
        return networks.public(self.networks())

    def api_network_set(self, vlan: int, name: str | None = None, subnet: str | None = None,
                        dhcp=None, ssids: list | None = None, merge: bool = True,
                        guest: bool | None = None) -> dict:
        """Add or change a site network. With merge, fields not given keep
        their value and ssids are added to (or replace, by name) the
        network's SSIDs."""
        cur = self.networks()
        key = str(networks.parse_vid(vlan))
        old = cur.get(key, {})
        new = dict(old) if merge else {}
        if name is not None:
            new["name"] = name
        if subnet is not None:
            new["subnet"] = subnet or None
            if not subnet:
                new["dhcp"] = None
        if guest is not None:
            new["guest"] = bool(guest)
        if dhcp is not None:
            new["dhcp"] = dhcp
        elif key not in cur and new.get("subnet"):
            new["dhcp"] = True
        if ssids is not None:
            have = {s["name"]: s for s in (new.get("ssids") or [])} if merge else {}
            for s in ssids:
                prev = have.get(s.get("name"), {})
                e = {**prev, **{k: v for k, v in s.items() if v is not None}}
                personal = e.get("security", "wpa2") not in radius.ENTERPRISE
                if s.get("security"):  # a change of kind drops the other kind's settings
                    drop = (("radius", "radius_vlan") if not e.get("mac_auth") else ()) if personal else ("passphrase",)
                    for k in drop:
                        if k not in s or s[k] is None:
                            e.pop(k, None)
                if s.get("mac_auth") is False:  # off: a WPA-Personal SSID needs no profile any more
                    e.pop("mac_auth", None)
                    if personal:
                        for k in ("radius", "radius_vlan"):
                            if s.get(k) is None:
                                e.pop(k, None)
                have[s.get("name")] = e
            new["ssids"] = list(have.values())
        return self._set_networks({**cur, key: new}, f"{networks.label(key)} " + ("changed" if old else "added"))

    def api_network_remove_ssid(self, vlan: int, ssid: str) -> dict:
        cur = self.networks()
        key = str(networks.parse_vid(vlan))
        if key not in cur:
            raise APIError(f"{networks.label(key)} is not a site network")
        ss = [s for s in cur[key]["ssids"] if s["name"] != ssid]
        if len(ss) == len(cur[key]["ssids"]):
            raise APIError(f"SSID {ssid!r} is not on {networks.label(key)}")
        return self._set_networks({**cur, key: {**cur[key], "ssids": ss}}, f"SSID {ssid} removed from {networks.label(key)}")

    def api_network_remove(self, vlan: int) -> dict:
        cur = self.networks()
        key = str(networks.parse_vid(vlan))
        if key not in cur:
            raise APIError(f"{networks.label(key)} is not a site network")
        return self._set_networks({k: v for k, v in cur.items() if k != key}, f"{networks.label(key)} removed")

    # ------------------------------------------------------------------
    # DHCP: who serves each site network
    # ------------------------------------------------------------------
    def _dhcp_scopes(self) -> list[dict]:
        out = []
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if d["state"] != "adopted" or not drv:
                continue
            for sc in drv.dhcp_scopes(d):
                out.append({**sc, "device": d["mac"], "device_name": d["name"] or d["mac"],
                            "online": self.is_online(d)})
        return out

    def api_dhcp(self) -> dict:
        """Per site network: the DHCP servers UniCLI knows of (its own and
        the devices' own), and warnings: none, several, or one that is
        configured but not running.  "other": scopes on interfaces that
        are no site network."""
        nets = self.networks()
        res = {vid: {"name": n["name"], "dhcp": n["dhcp"], "reservations": n.get("reservations") or [],
                     "servers": [], "warnings": []} for vid, n in nets.items()}
        other = []
        for sc in self._dhcp_scopes():
            e = {k: sc.get(k) for k in ("device", "device_name", "backend", "interface", "start", "end", "ours",
                                        "active", "why", "online")}
            e["fixed"] = len(sc.get("reservations") or [])
            (res[sc["vid"]]["servers"] if sc.get("vid") in res else other).append(e)
            if sc.get("vid") in res:
                foreign = [r for r in sc.get("reservations") or [] if not r["ours"]]
                if sc["ours"] and foreign:
                    res[sc["vid"]]["warnings"].append(
                        f"{sc['device_name']}: {len(foreign)} fixed address(es) in {sc['backend']} that UniCLI "
                        f"does not manage (unicli dhcp reserve, or remove them on the router)")
        for vid, r in res.items():
            label = networks.label(vid)
            act = [s for s in r["servers"] if s["active"]]
            def name(s):
                return f"{s['device_name']} ({s['backend']} {s['start']}-{s['end']}" + \
                    ("" if s["ours"] else ", not UniCLI's") + ")"
            if len(act) > 1:
                r["warnings"].insert(0, f"{len(act)} DHCP servers on {label}: " + ", ".join(map(name, act)))
            elif not act:
                r["warnings"].insert(0, f"no DHCP server known on {label}" + (
                    "" if r["dhcp"] else " (UniCLI knows only the routers' own); give it a range: "
                    f"unicli site set {'untagged' if vid == '0' else vid} --dhcp on"))
            for s in r["servers"]:
                if not s["active"]:
                    r["warnings"].append(f"{name(s)} is configured but {s['why']}")
                if r["dhcp"] and not s["ours"]:
                    r["warnings"].append(f"{name(s)} serves {label} besides UniCLI's range: "
                                         f"unicli dhcp takeover {'untagged' if vid == '0' else vid}")
        return {"networks": res, "other": other}

    def dhcp_probe_mac(self) -> str:
        """The made-up MAC the DHCP probe asks from: one per controller, so
        switches learn one MAC (left out of the clients view), not a new
        one every run."""
        m = self.store.get_setting("dhcp_probe_mac")
        if not m:
            m = dhcpprobe.probe_mac()
            self.store.set_setting("dhcp_probe_mac", m)
        return m

    _dhcp_watch_at = 0.0
    _dhcp_watch_busy = False

    def _dhcp_watch(self) -> None:
        """The scheduled DHCP check behind the rogue-dhcp and dhcp-down alerts."""
        try:
            res = self.api_dhcp_probe()
        except Exception as e:  # noqa: BLE001
            log.warning("scheduled DHCP probe failed: %s", e)
            return
        finally:
            self._dhcp_watch_busy = False
        for key, e in res.items():
            if not e.get("interface") or e.get("error"):
                continue   # this host is not on that network: nothing to say
            label = networks.label(e["network"]) + (f" ({e['name']})" if e.get("name") else "")
            for o in e["offers"]:
                if o.get("known"):
                    continue
                srv = o.get("server") or o.get("from")
                self.alert("rogue-dhcp", f"unknown DHCP server {srv}"
                           + (" (this host)" if o.get("from_mac") == "this host" else
                              f" ({o['from_mac']}, {oui_vendor(o['from_mac']) or 'unknown vendor'})"
                              if o.get("from_mac") else "")
                           + f" on {label} offered {o['ip']}"
                           + (f" with router {o['router']}" if o.get("router") else ""),
                           mac=o.get("from_mac") if o.get("from_mac") not in (None, "this host") else srv,
                           data={"network": e["network"], "server": srv, "server_mac": o.get("from_mac"),
                                 "offered": o["ip"], "router": o.get("router"), "dns": o.get("dns")})
            for x in e["expected"]:
                if not any(o.get("known") == x["device_name"] for o in e["offers"]):
                    self.alert("dhcp-down", f"{x['device_name']} ({x['backend']}) did not answer DHCP on {label}",
                               mac=x.get("device"), data={"network": e["network"], "device": x["device_name"],
                                                          "backend": x["backend"]})

    # -- camera watch: motion alerts and the clip archive (unicli/camwatch.py) -------
    def _cameras(self) -> list[dict]:
        return [d for d in self.store.devices() if d.get("driver") == "tapo" and d.get("adopt_pass")]

    def _camera_watch(self) -> None:
        """Every 30 seconds: new motion clips -> camera-motion alerts; then the archive."""
        work = []
        try:
            ac = camwatch.config(self.store)
            for d in self._cameras():
                if not self.is_online(d):
                    continue
                try:
                    clips = self._camera_watch_one(d, ac)
                except Exception as e:  # noqa: BLE001
                    log.warning("camera watch %s: %s", d.get("name") or d["mac"], e)
                    continue
                work.append((d, clips))
        finally:
            self._camwatch_busy = False
        if ac["enabled"] and not self._archive_busy:
            self._archive_busy = True
            threading.Thread(target=self._archive_run, args=(ac, work), name="clip-archive", daemon=True).start()

    def _camera_watch_one(self, d: dict, ac: dict) -> list[dict]:
        drv = self.drivers["tapo"]
        now = int(time.time())
        key = f"camera_watch:{d['mac']}"
        st = self.store.get_setting(key) or {}
        lo = now - 86400
        if ac["enabled"]:
            lo = min(lo, max(int(ac.get("since") or lo), now - camwatch.BACK, now - ac["keep_days"] * 86400))
        clips = drv.clips(d, lo, now)
        seen = st.get("seen")
        if seen is None:                        # what was there before UniCLI looked is not news
            seen = max([c["start"] for c in clips], default=now)
        new = [c for c in clips if c["start"] > seen]
        st["seen"] = max([seen] + [c["start"] for c in new])
        rule = alerts.config(self.store)["rules"]["camera-motion"]
        motion = [c for c in new if c["kind"] == "motion" and c["start"] >= now - camwatch.FRESH
                  and (c.get("person") or not rule.get("person"))]
        if rule.get("enabled") and motion and now - st.get("alerted", 0) >= int(rule.get("cooldown", 10)) * 60:
            c, name = motion[-1], d.get("name") or d["mac"]
            what = "person" if c.get("person") else "motion"
            image = None
            if rule.get("image"):
                try:
                    with self._cam_locks.setdefault(d["mac"], threading.Lock()):
                        image = drv.picture(d, c["start"], c["end"])
                except APIError as e:
                    self.store.event(d["mac"], "camera", f"no picture for the motion alert: {e}")
            self.alert("camera-motion", f"{name}: {what} at {time.strftime('%H:%M:%S', time.localtime(c['start']))}"
                       + (f" (and {len(motion) - 1} more clip(s))" if len(motion) > 1 else ""), mac=d["mac"],
                       data={"camera": name, "start": c["start"], "clips": [m["start"] for m in motion]},
                       repeat=True, image=image)
            st["alerted"] = now
        self.store.set_setting(key, st)
        return clips

    def _archive_run(self, ac: dict, work: list) -> None:
        try:
            for d, clips in work:
                try:
                    self._archive_camera(d, clips, ac)
                except Exception:  # noqa: BLE001
                    log.exception("clip archive %s", d.get("name") or d["mac"])
            self._archive_prune(ac)
        finally:
            self._archive_busy = False

    def _archive_camera(self, d: dict, clips: list, ac: dict) -> None:
        drv, now, mac = self.drivers["tapo"], int(time.time()), d["mac"]
        key = f"camera_archive:{mac}"
        idx = self.store.get_setting(key) or {}
        lo = max(int(ac.get("since") or 0), now - camwatch.BACK, now - ac["keep_days"] * 86400)
        name = camwatch.safe_name(d)
        for c in sorted(clips, key=lambda c: c["start"]):
            if c["start"] < lo or c["end"] > now - camwatch.SETTLE or str(c["start"]) in idx:
                continue
            if not self._archive_room(ac, d):
                return
            day = time.strftime("%Y-%m-%d", time.localtime(c["start"]))
            sub = os.path.join(ac["dir"], name, day)
            try:
                os.makedirs(sub, mode=0o750, exist_ok=True)
                prev = self._clip_downloads(mac).get(str(c["start"]))
                r = self._camera_save(d, drv, c["start"], c["end"], sub, why="archived")
                idx[str(c["start"])] = r["file"]
                if prev:                                # a copy saved by hand stays the one shown
                    self._clip_downloads(mac, (c["start"], prev))
            except (APIError, OSError) as e:
                if "exists already" in str(e):          # saved by hand to the same place: that is the copy
                    idx[str(c["start"])] = ""
                else:
                    n = self._archive_fails[(mac, c["start"])] = self._archive_fails.get((mac, c["start"]), 0) + 1
                    if n < camwatch.TRIES:
                        continue
                    idx[str(c["start"])] = ""
                    self.alert("archive-failed", f"{d.get('name') or mac}: the recording of "
                               f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(c['start']))} could not be "
                               f"archived ({e})", mac=mac, data={"start": c["start"], "error": str(e)}, repeat=True)
            self._archive_fails.pop((mac, c["start"]), None)
            with self._clip_lock:
                cur = self.store.get_setting(key) or {}
                cur.update(idx)
                self.store.set_setting(key, cur)
                idx = cur

    def _archive_room(self, ac: dict, d: dict) -> bool:
        try:
            os.makedirs(ac["dir"], mode=0o750, exist_ok=True)
            free = shutil.disk_usage(ac["dir"]).free
        except OSError as e:
            self.alert("archive-failed", f"clip archive {ac['dir']}: {e.strerror}", data={"dir": ac["dir"]})
            return False
        if free < ac["min_free_gb"] * 1e9:
            self.alert("archive-failed", f"clip archive {ac['dir']}: only {free / 1e9:.1f} GB free (keeps "
                       f"{ac['min_free_gb']:g} GB); archiving paused", data={"dir": ac["dir"], "free": free})
            return False
        return True

    def _archive_prune(self, ac: dict) -> None:
        """Delete archived recordings older than keep_days (only files in the archive)."""
        cut = time.time() - ac["keep_days"] * 86400
        for d in self._cameras():
            key = f"camera_archive:{d['mac']}"
            with self._clip_lock:
                idx = self.store.get_setting(key) or {}
            old = [k for k in idx if int(k) < cut]
            if not old:
                continue
            for k in old:
                f = idx[k]
                if f and camwatch.under(f, ac["dir"]):
                    try:
                        self._clip_files_remove(f)
                    except APIError as e:
                        log.warning("clip archive: %s", e)
                        continue
                    for p in (os.path.dirname(f), os.path.dirname(os.path.dirname(f))):
                        if p != os.path.normpath(ac["dir"]):
                            try:
                                os.rmdir(p)                # only if empty
                            except OSError:
                                pass
                if f and self._clip_downloads(d["mac"]).get(k) == f:
                    self._clip_downloads(d["mac"], drop=k)
            with self._clip_lock:
                cur = self.store.get_setting(key) or {}
                for k in old:
                    cur.pop(k, None)
                self.store.set_setting(key, cur)
            self.store.event(d["mac"], "camera", f"clip archive: {len(old)} recording(s) older than "
                             f"{ac['keep_days']} days deleted")

    def api_camera_archive(self, **changes) -> dict:
        """The clip archive's settings and what it holds; with changes (root only), set them."""
        c = camwatch.config(self.store)
        if changes:
            if not self._caller_is_root():
                raise APIError("only root may change the clip archive (the service writes it as root)")
            unknown = set(changes) - {"enabled", "dir", "keep_days", "min_free_gb"}
            if unknown:
                raise APIError(f"unknown archive settings: {', '.join(sorted(unknown))}")
            new = camwatch.check({**c, **{k: v for k, v in changes.items() if v is not None}})
            if new["enabled"] and not c["enabled"]:
                new["since"] = int(time.time()) - 86400      # from the last day on, not the whole card
                try:
                    os.makedirs(new["dir"], mode=0o750, exist_ok=True)
                except OSError as e:
                    raise APIError(f"{new['dir']}: {e.strerror}") from None
            self.store.set_setting("camera_archive", new)
            self.store.event(None, "camera", "clip archive: " + ", ".join(
                f"{k}={v}" for k, v in changes.items() if v is not None))
            c = new
        cams = []
        for d in self._cameras():
            idx = self.store.get_setting(f"camera_archive:{d['mac']}") or {}
            files = [f for f in idx.values() if f and os.path.exists(f)]
            size = 0
            for f in files:
                for p in (f, f[:-3] + ".wav"):
                    try:
                        size += os.path.getsize(p)
                    except OSError:
                        pass
            cams.append({"mac": d["mac"], "name": d.get("name") or d["mac"], "clips": len(files), "bytes": size,
                         "newest": max((int(k) for k, f in idx.items() if f), default=None),
                         "skipped": sum(1 for f in idx.values() if not f)})
        try:
            free = shutil.disk_usage(c["dir"]).free if os.path.isdir(c["dir"]) else None
        except OSError:
            free = None
        return {**c, "free": free, "cameras": cams}

    # -- firmware update check (unicli/firmware.py) ------------------------------
    _fw_busy = False
    _drift_busy = False
    _drift_at = 0.0

    # -- configuration drift: changed on the device, not through UniCLI -----
    def _drift_one(self, d: dict) -> dict:
        drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
        row = {"mac": d["mac"], "name": d["name"] or d["mac"], "driver": d.get("driver") or drivers.DEFAULT,
               "status": "ok", "items": [], "error": None}
        if not drv:
            return {**row, "status": "unknown", "error": "driver not enabled"}
        if not self.is_online(d):
            return {**row, "status": "offline"}
        synced, why = self._synced(d["mac"])
        if not synced:
            return {**row, "status": "provisioning", "error": why}   # UniCLI's own change is on its way
        try:
            items = drv.drift(d)
        except Exception as e:  # noqa: BLE001 - one device must not stop the others
            return {**row, "status": "unknown", "error": str(e) or e.__class__.__name__}
        if items is None:
            return {**row, "status": "unsupported"}
        return {**row, "status": "drift" if items else "ok", "items": items}

    def api_drift(self, device: str | None = None, fix: bool = False, why: str = "manual") -> dict:
        """Read each adopted device's running configuration back and compare
        it with UniCLI's: {"time", "devices": [{mac, name, status, items,
        error}]}, status ok | drift | provisioning | offline | unsupported |
        unknown. With fix, UniCLI's configuration is sent again to every
        drifted device. Raises config-drift alerts (once per new difference)."""
        devs = [self.resolve(device)] if device else \
            [d for d in self.store.devices() if d["state"] == "adopted"]
        if device and devs[0]["state"] != "adopted":
            raise APIError(f"{devs[0]['mac']} is not adopted")
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=8) as ex:
            rows = list(ex.map(self._drift_one, devs))
        now = time.time()
        with self.lock:
            last = self.store.get_setting("drift_last") or {"devices": {}}
            seen = dict(last.get("devices") or {})
            for r in rows:
                if r["status"] in ("offline", "unknown", "provisioning"):
                    continue    # not known now: keep what the last check found
                sig = hashlib.sha256("\n".join(r["items"]).encode()).hexdigest()[:16] if r["items"] else None
                r["new"] = bool(sig and seen.get(r["mac"], {}).get("sig") != sig)
                seen[r["mac"]] = {"sig": sig, "items": r["items"], "since": now if r["new"]
                                  else seen.get(r["mac"], {}).get("since") if sig else None}
            self.store.set_setting("drift_last", {"time": now, "devices": seen})
        for r in rows:
            if r["status"] != "drift":
                continue
            if r.get("new"):
                self.store.event(r["mac"], "drift", "configuration changed on the device: " + "; ".join(r["items"]))
                self.alert("config-drift", f"{r['name']}: its configuration was changed on the device "
                           f"({len(r['items'])} difference{'s' if len(r['items']) != 1 else ''}: "
                           f"{r['items'][0]}{', ...' if len(r['items']) > 1 else ''})",
                           mac=r["mac"], data={"items": r["items"]})
            if fix:
                self.api_provision(r["mac"])
                r["fixed"] = True
                self.store.event(r["mac"], "drift", f"UniCLI's configuration sent again ({why})")
            if fix:
                self.api_alert_ack(mac=r["mac"], kinds=["config-drift"])
        return {"time": now, "devices": rows}

    def api_drift_status(self) -> dict:
        """The last drift check's findings (no device is asked)."""
        last = self.store.get_setting("drift_last") or {}
        return {"time": last.get("time"), "devices": last.get("devices") or {}}

    def _drift_scheduled(self, fix: bool) -> None:
        try:
            self.api_drift(fix=fix, why="scheduled check, config-drift fix on")
        except Exception:  # noqa: BLE001
            log.exception("configuration drift check failed")
        finally:
            self._drift_busy = False

    def _firmware_scheduled(self) -> None:
        try:
            self.api_firmware_check()
        except Exception:  # noqa: BLE001
            log.exception("firmware check failed")
        finally:
            self._fw_busy = False

    def api_firmware_check(self, device: str | None = None, fresh: bool = False) -> dict:
        """Look up newer firmware for every adopted device (or one).  Nothing
        is installed."""
        devs = [self.resolve(device)] if device else \
            [d for d in self.store.devices() if d["state"] == "adopted"]
        rows = []
        for d in devs:
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            row = {"mac": d["mac"], "name": d["name"] or d["mac"], "model": d.get("model_display") or d.get("model"),
                   "driver": d.get("driver"), "current": d.get("version"), "latest": None, "available": None,
                   "url": None, "note": None, "source": False}
            try:
                r = drv.firmware_check(d, fresh) if drv else None
            except Exception as e:  # noqa: BLE001
                row["note"] = f"check failed: {e}"
                row["source"] = True
            else:
                if r is None:
                    row["note"] = "no online source: check the vendor's site"
                else:
                    row.update(r, source=True)
            rows.append(row)
            if row["available"]:
                self.alert("firmware-available", f"{row['name']} ({row['model']}): firmware {row['latest']} is out "
                           f"(running {row['current']})", mac=d["mac"],
                           data={"current": row["current"], "latest": row["latest"], "url": row["url"]})
        out = {"time": time.time(), "devices": rows}
        if not device:
            self.store.set_setting("firmware_check", out)
            n = sum(1 for r in rows if r["available"])
            self.store.event(None, "firmware", f"firmware check: {n} device(s) with newer firmware")
        return out

    def api_firmware_status(self) -> dict:
        """The last firmware check (unicli firmware check runs one), against
        what each device runs now: one upgraded since is up to date, and its
        firmware-available alert is acknowledged."""
        r = self.store.get_setting("firmware_check") or {"time": None, "devices": []}
        for row in r["devices"]:
            d = self.store.get_device(row["mac"])
            if not d or not d.get("version"):
                continue
            row["current"] = d["version"]
            if row.get("available") and row.get("latest") and not firmware.newer(row["latest"], d["version"]):
                row["available"] = False
                row["note"] = "upgraded since the check"
                self.api_alert_ack(mac=row["mac"], kinds=["firmware-available"])
        return r

    # -- configuration backups (unicli/backup.py) --------------------------------
    _backup_busy = False

    def _backup_scheduled(self) -> None:
        try:
            self.api_backup_now(why="scheduled")
        except Exception:  # noqa: BLE001
            log.exception("scheduled backup failed")
        finally:
            self._backup_busy = False

    def api_backup_config(self, **changes) -> dict:
        """The backup settings; with changes, set them (dir: root only)."""
        c = backup.config(self.store)
        if not changes:
            return {**c, "last": self.store.get_setting("backup_last")}
        unknown = set(changes) - set(backup.DEFAULTS)
        if unknown:
            raise APIError(f"unknown backup settings: {', '.join(sorted(unknown))}")
        if "dir" in changes and changes["dir"] != c["dir"] and not self._caller_is_root():
            raise APIError("only root may move the backups (the service writes there as root)")
        if "devices" in changes and changes["devices"] is not None:
            names = []
            for ref in changes["devices"]:
                d = self.resolve(ref)
                names.append(d["name"] or d["mac"])
            changes["devices"] = names or None
        c = backup.check({**c, **changes})
        self.store.set_setting("backup", c)
        self.store.event(None, "backup", "backup settings: " + ", ".join(f"{k}={v}" for k, v in changes.items()))
        return {**c, "last": self.store.get_setting("backup_last")}

    def api_backup_now(self, devices: list | None = None, why: str = "manual") -> dict:
        """Back up now: every chosen device (UniCLI's configuration of it and
        what the device itself gives) and UniCLI's database."""
        c = backup.config(self.store)
        with self.lock:
            if self._backup_busy and why != "scheduled":
                raise APIError("a backup is running")
            self._backup_busy = True
        try:
            return self._backup_run(c, devices, why)
        finally:
            self._backup_busy = False

    def _backup_run(self, c: dict, devices: list | None, why: str) -> dict:
        os.makedirs(c["dir"], mode=0o700, exist_ok=True)
        os.chmod(c["dir"], 0o700)
        run = time.strftime("%Y%m%d-%H%M%S")
        path = os.path.join(c["dir"], run)
        while os.path.exists(path):   # two in one second
            time.sleep(1)
            run = time.strftime("%Y%m%d-%H%M%S")
            path = os.path.join(c["dir"], run)
        os.makedirs(path, mode=0o700)
        want = devices if devices is not None else c["devices"]
        pick = None
        if want:
            pick = {self.resolve(ref)["mac"] for ref in want}
        man = {"id": run, "time": time.time(), "why": why, "devices": [], "state": None, "errors": []}
        used = set()
        for d in self.store.devices():
            if d["state"] != "adopted" or (pick is not None and d["mac"] not in pick):
                continue
            name = d["name"] or d["mac"]
            base = backup.safe_name(name)
            while base in used:
                base += "_"
            used.add(base)
            ent = {"mac": d["mac"], "name": name, "model": d.get("model"), "driver": d.get("driver"),
                   "base": base, "files": [], "error": None}
            try:
                backup.write(os.path.join(path, f"{base}.unicli.json"),
                             json.dumps(self.cfg(d), indent=2, sort_keys=True).encode())
                ent["files"].append(f"{base}.unicli.json")
            except Exception as e:  # noqa: BLE001
                ent["error"] = f"UniCLI configuration: {e}"
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if drv and self.is_online(d):
                try:
                    for fname, data in drv.backup(d):
                        fn = f"{base}.{backup.safe_name(fname)}"
                        backup.write(os.path.join(path, fn), data)
                        ent["files"].append(fn)
                except Exception as e:  # noqa: BLE001
                    ent["error"] = str(e)
            elif drv:
                ent["error"] = "offline: only UniCLI's configuration of it was saved"
            if ent["error"]:
                man["errors"].append(f"{name}: {ent['error']}")
            man["devices"].append(ent)
        if c["state"]:
            try:
                backup.copy_db(self.store.path, os.path.join(path, "unicli-state.db.gz"))
                man["state"] = "unicli-state.db.gz"
            except Exception as e:  # noqa: BLE001
                man["errors"].append(f"UniCLI database: {e}")
        man["size"] = sum(os.path.getsize(os.path.join(path, f)) for f in os.listdir(path))
        backup.write(os.path.join(path, "manifest.json"), json.dumps(man, indent=2).encode())
        man["pruned"] = backup.prune(c)
        man["path"] = path
        msg = (f"backup {run} ({why}): {len(man['devices'])} device(s)"
               + (", UniCLI database" if man["state"] else "")
               + (f"; {len(man['errors'])} problem(s): " + "; ".join(man["errors"]) if man["errors"] else ""))
        self.store.event(None, "backup", msg)
        if man["errors"]:
            self.alert("backup-failed", msg, data={"run": run, "errors": man["errors"]})
        return man

    def api_backup_list(self) -> dict:
        c = backup.config(self.store)
        return {"config": {**c, "last": self.store.get_setting("backup_last")}, "runs": backup.runs(c)}

    def _backup_find(self, run: str | None) -> dict:
        rs = backup.runs(backup.config(self.store))
        if not rs:
            raise APIError("no backups yet: unicli backup now")
        if run in (None, "", "latest"):
            return rs[0]
        m = next((r for r in rs if r["id"] == run or r["id"].startswith(run)), None)
        if not m:
            raise APIError(f"no backup {run!r} (see unicli backup list)")
        return m

    def api_backup_show(self, run: str | None = None) -> dict:
        m = self._backup_find(run)
        return {**m, "path": os.path.join(backup.config(self.store)["dir"], m["id"])}

    def api_backup_restore(self, device: str, run: str | None = None) -> dict:
        """Put back UniCLI's configuration of a device from a backup (the
        device then gets it as with unicli config load)."""
        m = self._backup_find(run)
        try:
            d = self.resolve(device)
        except APIError:
            # after a factory reset the device has its default name again: the
            # name it had in the backup still finds it (by its MAC)
            e = next((e for e in m.get("devices", []) if e["name"].lower() == device.lower()), None)
            if not e:
                raise
            d = self.resolve(e["mac"])
        ent = next((e for e in m.get("devices", []) if e["mac"] == d["mac"]), None)
        if not ent:
            raise APIError(f"backup {m['id']} has nothing of {d['name'] or d['mac']}")
        f = next((x for x in ent["files"] if x.endswith(".unicli.json")), None)
        if not f:
            raise APIError(f"backup {m['id']} has no UniCLI configuration of {ent['name']}")
        with open(os.path.join(backup.config(self.store)["dir"], m["id"], f)) as fh:
            cfg = json.load(fh)
        r = self.api_set_config(d["mac"], cfg)
        self.store.event(d["mac"], "backup", f"configuration restored from backup {m['id']}")
        others = [x for x in ent["files"] if x != f]
        return {**r, "run": m["id"], "device": ent["name"], "other_files": others}

    def api_dhcp_probe(self, network=None, interface: str | None = None, timeout: float = 5.0) -> dict:
        """Ask each site network (or one, or one interface) which DHCP
        servers answer: a DISCOVER from a made-up MAC on this host's
        interface in that network; no lease is taken.  Warns about servers
        UniCLI does not know of (a rogue or forgotten one), expected ones
        that are silent, several answering, or none."""
        nets = self.networks()
        local = dhcpprobe.local_interfaces()
        scopes = self._dhcp_scopes()
        ips = {d["mac"]: d.get("ip") for d in self.store.devices()}

        def site_of(iface):
            for name, addr in local:
                if name == iface:
                    for vid, n in nets.items():
                        try:
                            if n.get("subnet") and addr in ipaddress.IPv4Interface(n["subnet"]).network:
                                return vid
                        except ValueError:
                            continue
            return None
        jobs = {}  # key -> (vid or None, interface or None)
        if interface:
            if interface not in {n for n, _ in local} and not os.path.exists(f"/sys/class/net/{interface}"):
                raise APIError(f"no interface {interface!r} on this host")
            jobs[interface] = (site_of(interface), interface)
        else:
            want = [str(networks.parse_vid(network))] if network not in (None, "") else list(nets)
            for vid in want:
                if vid not in nets:
                    raise APIError(f"{networks.label(vid)} is not a site network")
                sub = nets[vid].get("subnet")
                iface = None
                if sub:
                    net = ipaddress.IPv4Interface(sub).network
                    iface = next((n for n, a in local if a in net), None)
                jobs[vid] = (vid, iface)
        results: dict = {}

        pmac = self.dhcp_probe_mac()

        def one(key, vid, iface):
            try:
                results[key] = dhcpprobe.probe(iface, timeout, mac=pmac) if iface else None
            except OSError as e:
                results[key] = {"error": str(e)}
        th = [threading.Thread(target=one, args=(k, v, i)) for k, (v, i) in jobs.items()]
        for t in th:
            t.start()
        for t in th:
            t.join()
        out = {}
        for key, (vid, iface) in jobs.items():
            r = results.get(key)
            label = networks.label(vid) if vid is not None else iface
            e = {"network": vid, "name": nets[vid]["name"] if vid in nets else None, "interface": iface,
                 "offers": [], "expected": [], "warnings": []}
            out[key] = e
            if vid is not None:
                for sc in scopes:
                    if sc.get("vid") == vid and sc.get("active"):
                        cand = {ips.get(sc["device"])}
                        if nets[vid].get("subnet"):
                            cand.add(str(ipaddress.IPv4Interface(nets[vid]["subnet"]).ip))
                        e["expected"].append({"device_name": sc["device_name"], "backend": sc["backend"],
                                              "device": sc["device"], "ips": sorted(x for x in cand if x)})
            if r is None:
                e["warnings"].append(f"{label}: this host has no address on it, so it cannot be probed "
                                     f"(probe another interface with --interface)")
                continue
            if r.get("error"):
                e["warnings"].append(f"{label}: probe failed: {r['error']}")
                continue
            e["mac"] = r["mac"]
            known = {ip: x["device_name"] for x in e["expected"] for ip in x["ips"]}
            for o in r["offers"]:
                o["known"] = known.get(o["server"]) or known.get(o["from"])
                e["offers"].append(o)
            servers = {o["server"] or o["from"] for o in e["offers"]}
            if not e["offers"]:
                e["warnings"].append(f"{label}: no DHCP server answered")
            elif len(servers) > 1:
                e["warnings"].append(f"{label}: {len(servers)} DHCP servers answered: {', '.join(sorted(servers))}")
            for o in e["offers"]:
                if vid is not None and not o["known"]:
                    e["warnings"].append(f"{label}: unknown DHCP server {o['server'] or o['from']}"
                                         + (f" ({o['from_mac']})" if o.get("from_mac") else "")
                                         + f" offered {o['ip']}")
            for x in e["expected"]:
                if not any(o["known"] == x["device_name"] for o in e["offers"]):
                    e["warnings"].append(f"{label}: {x['device_name']} ({x['backend']}) should serve it but did "
                                         f"not answer")
        return out

    def _client_where(self) -> dict[str, str]:
        """MAC -> where UniCLI last saw it: the access point, or the switch
        and port (uplinks and routers left out; access points preferred)."""
        best: dict[str, tuple] = {}
        devs = {d["mac"]: d for d in self.store.devices()}
        for r in self.api_clients(max_age=900):
            d = devs.get(r["device"])
            drv = self.drivers.get((d or {}).get("driver") or drivers.DEFAULT)
            role = drv.role(d) if d and drv else None
            if r["uplink"] or role in (None, "router"):
                continue
            name = d["name"] or d["mac"]
            label = name if role == "ap" or r["port"] is None else f"{name} port {r['port']}"
            rank = (role == "ap", r["last_seen"] or 0)
            if r["mac"] not in best or rank > best[r["mac"]][0]:
                best[r["mac"]] = (rank, label)
        return {m: v[1] for m, v in best.items()}

    def addresses_of(self, mac: str) -> list[str]:
        """Where a MAC is now, by its layer-2 address: this host's ARP table,
        the routers' ARP tables and DHCP leases (from their last status), then
        recent sightings by the devices. No device is asked anything."""
        mac = mac.lower()
        out = []
        try:
            with open("/proc/net/arp") as f:
                for ln in f.readlines()[1:]:
                    w = ln.split()
                    if len(w) >= 4 and w[3].lower() == mac and w[2] != "0x0":
                        out.append(w[0])
        except OSError:
            pass
        for d in self.store.devices():
            if d["state"] != "adopted" or not d.get("last_inform"):
                continue
            try:
                raw = json.loads(d["last_inform"])
            except ValueError:
                continue
            out += [a["ip"] for a in raw.get("arp", []) + raw.get("leases", []) if isinstance(a, dict)
                    and str(a.get("mac", "")).lower() == mac and a.get("ip")]
        out += [r["ip"] for r in self.store.query("SELECT ip FROM clients WHERE mac=? AND ip IS NOT NULL "
                                                  "AND last_seen>=? ORDER BY last_seen DESC",
                                                  (mac, time.time() - 86400))]
        good = []
        for ip in out:
            try:
                if ipaddress.IPv4Address(ip) and ip not in good:
                    good.append(ip)
            except ValueError:
                pass
        return good

    def _dhcp_servers(self) -> list[tuple[dict, Driver]]:
        out = []
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if d["state"] == "adopted" and drv and type(drv).dhcp_leases is not Driver.dhcp_leases:
                out.append((d, drv))
        return out

    def api_dhcp_leases(self, network=None) -> list[dict]:
        """Every DHCP lease the routers hand out now, with the site network,
        the device UniCLI knows by that MAC and where it is connected."""
        key = None if network in (None, "") else str(networks.parse_vid(network))
        where = self._client_where()
        nets = self.networks()
        out = []
        for d, drv in self._dhcp_servers():
            for le in drv.dhcp_leases(d):
                if key is not None and le.get("vid") != key:
                    continue
                known = self.store.get_device(le["mac"]) if le.get("mac") else None
                out.append({**le, "server": d["name"] or d["mac"], "server_mac": d["mac"],
                            "network": nets.get(le.get("vid") or "", {}).get("name"),
                            "device": known["name"] if known else None,
                            "where": where.get(le.get("mac") or "")})
        return sorted(out, key=lambda x: (int(x["vid"]) if x.get("vid") else 9999, ipaddress.IPv4Address(x["ip"])))

    def api_dhcp_log(self, query: str | None = None, limit: int = 200, since: float | None = None) -> list[dict]:
        """Recent DHCP activity from every router's DHCP servers, oldest
        first; query: a MAC, an IP or any text the log lines contain."""
        q = (query or "").strip()
        m = networks.norm_mac(q) if q else None
        q = m or q
        subnets = []
        for vid, n in self.networks().items():
            if n.get("subnet"):
                subnets.append((ipaddress.IPv4Interface(n["subnet"]).network, vid))
        out = []
        for d, drv in self._dhcp_servers():
            for ev in drv.dhcp_log(d, q, int(limit)):
                if since is not None and (ev.get("ts") or 0) <= since:
                    continue
                if not ev.get("vid") and ev.get("ip"):  # Kea logs no interface: place it by address
                    ip = ipaddress.IPv4Address(ev["ip"])
                    ev["vid"] = next((vid for net, vid in subnets if ip in net), None)
                out.append({**ev, "server": d["name"] or d["mac"]})
        out.sort(key=lambda e: e.get("ts") or 0)
        return out[-int(limit):]

    def api_dhcp_takeover(self, vlan, router: str | None = None, dry_run: bool = False) -> dict:
        """Bring a DHCP range a router serves on a site network, made outside
        UniCLI, under UniCLI: the network gets that range (clients keep
        their addresses) and its fixed addresses, and the router's own
        objects are replaced by UniCLI's in one step.  Fixed addresses with
        settings UniCLI does not model are left as they are."""
        key = str(networks.parse_vid(vlan))
        nets = self.networks()
        if key not in nets:
            raise APIError(f"{networks.label(key)} is not a site network: add it first (unicli site add)")
        n = nets[key]
        rmac = self.resolve(router)["mac"] if router else None
        found = [s for s in self._dhcp_scopes() if s.get("vid") == key and not s["ours"]
                 and (rmac is None or s["device"] == rmac)]
        if not found:
            raise APIError(f"no DHCP range on {networks.label(key)} that UniCLI did not make")
        if len(found) > 1:
            raise APIError(f"{len(found)} DHCP ranges serve {networks.label(key)}: " + ", ".join(
                f"{s['device_name']} {s['backend']} {s['start']}-{s['end']}" for s in found)
                + "; remove all but one first")
        s = found[0]
        if not s["start"]:
            raise APIError(f"{s['device_name']}: the {s['backend']} range on {s['interface']} has no pool")
        subnet = n["subnet"] or s.get("router_subnet")
        if not subnet:
            raise APIError(f"{networks.label(key)} has no subnet, and {s['interface']} has no address")
        have = {r["mac"]: r for r in n.get("reservations") or []}
        take, kept = [], []
        for r in s.get("reservations") or []:
            if r["ours"]:
                continue
            if r["extra"]:
                kept.append({**{k: r[k] for k in ("mac", "ip", "name")}, "why": ", ".join(r["extra"])})
                continue
            if r["mac"] in have and have[r["mac"]]["ip"] != r["ip"]:
                raise APIError(f"{r['mac']} is reserved {have[r['mac']]['ip']} in UniCLI but {r['ip']} on the router")
            take.append({"mac": r["mac"], "ip": r["ip"], "name": r["name"]})
        res = list(have.values()) + [r for r in take if r["mac"] not in have]
        new = {**n, "subnet": subnet, "dhcp": {"start": s["start"], "end": s["end"]}, "reservations": res}
        checked = networks.validate({**nets, key: new}, self.radius_profiles())[key]
        gone = {"dnsmasq_ranges" if s["backend"] == "dnsmasq" else "kea_subnets": [s["uuid"]],
                "dnsmasq_hosts" if s["backend"] == "dnsmasq" else "kea_reservations":
                    [r["uuid"] for r in s.get("reservations") or [] if not r["ours"] and not r["extra"]]}
        plan = {"vlan": key, "router": s["device_name"], "backend_now": s["backend"],
                "backend_after": self.cfg(self.store.get_device(s["device"])).get("dhcp_server") or "dnsmasq",
                "interface": s["interface"], "subnet": checked["subnet"], "range": checked["dhcp"],
                "reservations": take, "kept": kept}
        if dry_run:
            return plan
        self.store.set_setting(f"dhcp_takeover:{s['device']}", {key: gone})
        try:
            r = self._set_networks({**nets, key: new}, f"{networks.label(key)}: DHCP taken over from "
                                   f"{s['device_name']}")
        except Exception:
            self.store.set_setting(f"dhcp_takeover:{s['device']}", None)
            raise
        return {**r, **plan}

    def api_dhcp_reserve(self, vlan, mac: str, ip: str, name: str = "") -> dict:
        key = str(networks.parse_vid(vlan))
        nets = self.networks()
        if key not in nets:
            raise APIError(f"{networks.label(key)} is not a site network")
        m = networks.norm_mac(mac)
        if not m:
            raise APIError(f"{mac!r} is not a MAC address")
        old = next((r for r in nets[key].get("reservations") or [] if r["mac"] == m), {})
        rs = [r for r in nets[key].get("reservations") or [] if r["mac"] != m]
        rs.append({"mac": m, "ip": ip, "name": name or "", **({"internet": False} if old.get("internet") is False
                                                             else {})})
        return self._set_networks({**nets, key: {**nets[key], "reservations": rs}},
                                  f"{networks.label(key)}: {m} reserved {ip}")

    def api_dhcp_unreserve(self, vlan, mac: str) -> dict:
        key = str(networks.parse_vid(vlan))
        nets = self.networks()
        m = networks.norm_mac(mac)
        rs = (nets.get(key) or {}).get("reservations") or []
        if not m or not any(r["mac"] == m for r in rs):
            raise APIError(f"{mac} has no reservation on {networks.label(key)}")
        if any(r["mac"] == m and r.get("internet") is False for r in rs):
            raise APIError(f"{m} has no internet, which needs its reservation: unicli clients internet {m} on, "
                           "then remove the reservation")
        return self._set_networks({**nets, key: {**nets[key], "reservations": [r for r in rs if r["mac"] != m]}},
                                  f"{networks.label(key)}: reservation of {m} removed")

    def _set_networks(self, nets: dict, what: str) -> dict:
        old = self.networks()
        nets = networks.validate(nets, self.radius_profiles())
        # switches: the VLAN in each adopted switch's configuration
        plans = []
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if d["state"] != "adopted" or not drv or drv.role(d) != "switch":
                continue
            cfg = self.cfg(d)
            for vid, n in nets.items():
                if vid != "0":  # untagged: not a switch VLAN
                    cfg["vlans"].setdefault(vid, {})["name"] = n["name"]
            for vid in set(old) - set(nets) - {"0"}:
                if vid in cfg["vlans"]:
                    for pidx, p in cfg["ports"].items():
                        if p.get("native_vlan") == int(vid):
                            raise APIError(f"VLAN {vid} is the native VLAN of port {pidx} on "
                                           f"{d['name'] or d['mac']}; change that port first")
                        if isinstance(p.get("tagged"), list) and int(vid) in p["tagged"]:
                            p["tagged"].remove(int(vid))
                    del cfg["vlans"][vid]
            try:
                plans.append((d, drv, drv.validate(cfg, d)))
            except (devcfg.ConfigError, APIError) as e:
                raise APIError(f"{d['name'] or d['mac']}: {e}") from None
        with self.lock:
            self.store.set_setting("networks", nets)
            self.store.event(None, "network", what)
            for d, drv, cfg in plans:
                if json.dumps(cfg, sort_keys=True) != json.dumps(self.cfg(d), sort_keys=True):
                    self.store.upsert_device(d["mac"], desired_cfg=json.dumps(cfg))
            self.cond.notify_all()
        try:
            self._enforce_paths(nets, fresh=True)
        except Exception:  # noqa: BLE001 - the network itself is stored
            log.exception("VLAN path check failed")
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if d["state"] == "adopted" and drv and drv.role(d):
                drv.changed(d["mac"])
        return {"networks": networks.public(nets)}

    # -- RADIUS profiles ---------------------------------------------------
    def api_radius_list(self) -> dict:
        out = radius.public(self.radius_profiles())
        if radiusd.LOCAL in out:
            for x in out[radiusd.LOCAL]["auth"] + out[radiusd.LOCAL]["acct"]:
                x["ip"] = "(this controller)"
        return out

    def _radius_users(self, name: str) -> list[str]:
        """What uses RADIUS profile name: site SSIDs, devices' own SSIDs and
        switches' 802.1X."""
        out = [f"SSID {s['name']} (VLAN {vid})" for vid, n in self.networks().items()
               for s in n["ssids"] if s.get("radius") == name]
        for d in self.store.devices():
            if d.get("desired_cfg"):
                for s in json.loads(d["desired_cfg"]).get("ssids") or []:
                    if isinstance(s, dict) and s.get("radius") == name:
                        out.append(f"SSID {s.get('name')} on {d['name'] or d['mac']}")
                dx = json.loads(d["desired_cfg"]).get("dot1x") or {}
                if dx.get("enabled") and dx.get("profile") == name:
                    out.append(f"802.1X on {d['name'] or d['mac']}")
        return out

    def api_radius_set(self, name: str, auth: list | None = None, acct: list | None = None) -> dict:
        """Add or replace a RADIUS profile.  auth/acct: [{ip, port, secret}]
        or "IP[:PORT]" strings with the secret given per server; a list not
        given keeps its servers (secrets included)."""
        if name == radiusd.LOCAL:
            raise APIError(f"{name!r} is the built-in server's profile (see unicli radius server)")
        cur = self.store.get_setting("radius") or {}
        old = cur.get(name) or {}
        new = {"auth": auth if auth is not None else old.get("auth") or [],
               "acct": acct if acct is not None else old.get("acct") or []}
        profiles = radius.validate({**cur, name: new})
        with self.lock:
            self.store.set_setting("radius", profiles)
            self.store.event(None, "network", f"RADIUS profile {name} {'changed' if old else 'added'}")
            self.cond.notify_all()
        if old and self._radius_users(name):
            self._resync_radius()
        return radius.public(profiles)

    def api_radius_remove(self, name: str) -> dict:
        if name == radiusd.LOCAL:
            raise APIError(f"{name!r} is the built-in server's profile: unicli radius server disable")
        cur = self.store.get_setting("radius") or {}
        if name not in cur:
            raise APIError(f"no RADIUS profile {name!r}")
        users = self._radius_users(name)
        if users:
            raise APIError(f"RADIUS profile {name} is in use: {', '.join(users)}")
        profiles = {k: v for k, v in cur.items() if k != name}
        with self.lock:
            self.store.set_setting("radius", profiles)
            self.store.event(None, "network", f"RADIUS profile {name} removed")
        return radius.public(profiles)

    # -- built-in RADIUS server (unicli/radiusd.py) -------------------------
    RADIUS_UNIT = "unicli-radius"

    def _systemctl(self, *args: str) -> str:
        try:
            r = subprocess.run(["systemctl", *args], capture_output=True, text=True, timeout=30)
            return (r.stdout or r.stderr).strip()
        except (OSError, subprocess.SubprocessError) as e:
            return str(e)

    def api_radius_server(self, enable: bool | None = None, listen: list | None = None,
                          cert: str | None = None, key: str | None = None, ca: str | None = None,
                          new_certs: bool = False) -> dict:
        """Status of the built-in RADIUS server; enable/disable it, set the
        addresses it listens on, or install a certificate (PEM)."""
        cur = dict(self.store.get_setting("radius_server") or {})
        changed = False
        if listen is not None:
            try:
                listen = sorted({str(ipaddress.IPv4Address(str(x).strip())) for x in listen}, key=ipaddress.IPv4Address)
            except ValueError as e:
                raise APIError(f"--listen: {e}") from None
            if not listen:
                raise APIError("--listen: at least one address")
            cur["listen"], changed = listen, True
        if cert or key or ca:
            if not (cert and key and ca):
                raise APIError("give the certificate, its key and the CA together")
            cur.update(radiusd.check_certs(cert, key, ca))
            changed = True
        if new_certs:
            cur.update(radiusd.make_certs())
            changed = True
        if enable is False and cur.get("enabled"):
            users = self._radius_users(radiusd.LOCAL)
            if users:
                raise APIError(f"the built-in server is in use: {', '.join(users)}")
            cur["enabled"], changed = False, True
        elif enable and not cur.get("enabled"):
            cur["enabled"], changed = True, True
        if cur.get("enabled") or enable:
            if not cur.get("secret"):
                cur["secret"] = radiusd.new_secret()
            if not cur.get("cert"):
                cur.update(radiusd.make_certs())
            if not cur.get("listen"):
                cur["listen"] = sorted({ip for c in radiusd.clients(self.store.devices())
                                        for ip in [self.route_source(c["ip"])] if ip},
                                       key=ipaddress.IPv4Address) or [self.s.resolved_inform_host()]
        if changed:
            with self.lock:
                self.store.set_setting("radius_server", cur)
                self.store.event(None, "radius", "built-in server " + (
                    "enabled" if enable else "disabled" if enable is False else "changed"))
            if enable is not None:
                self._systemctl("enable" if enable else "disable", "--now", self.RADIUS_UNIT)
            if self._radius_users(radiusd.LOCAL):
                self._resync_radius()
        return self.radius_server_status()

    def radius_server_status(self) -> dict:
        cur = self.store.get_setting("radius_server") or {}
        out = {"enabled": bool(cur.get("enabled")), "listen": cur.get("listen") or [],
               "running": self._systemctl("is-active", self.RADIUS_UNIT) == "active",
               "users": len(self.store.get_setting("radius_users") or {}),
               "macs": len(self.store.get_setting("radius_macs") or {}),
               "certs": len(self.store.get_setting("radius_certs") or {}),
               "used_by": self._radius_users(radiusd.LOCAL) if cur.get("enabled") else []}
        if cur.get("cert"):
            out["certificate"] = radiusd.cert_info(cur["cert"])
            out["ca"] = radiusd.cert_info(cur["ca"])
        out["clients"] = [{**c, "server": self.route_source(c["ip"])} for c in radiusd.clients(self.store.devices())]
        for c in out["clients"]:
            c["reachable"] = c["server"] in out["listen"]
        out["recent"] = [e for e in self.store.events(500) if e["kind"] == "radius"][-10:]
        return out

    def api_radius_ca(self) -> dict:
        cur = self.store.get_setting("radius_server") or {}
        if not cur.get("ca"):
            raise APIError("the built-in RADIUS server has no certificate yet: unicli radius server enable")
        return {"ca": cur["ca"], **radiusd.cert_info(cur["ca"])}

    def _end_sessions(self, kind: str, name: str, why: str) -> None:
        """End the sessions RADIUS accepted for a user / MAC (kind "user" or
        "mac") on the devices where they were accepted: switches keep an
        authorized port open until the link drops, APs keep the station.
        Outcomes are events ("ended the session of ...")."""
        for station, x in radiusd.sessions_of(self.store, kind, name).items():
            dev = self.store.get_device(x["device"])
            radiusd.forget_session(self.store, station)
            if not dev or dev["state"] != "adopted":
                continue
            drv = self.driver_for(dev)
            where = (dev["name"] or dev["mac"]) + (f" port {x['port']}" if x.get("port") and drv.role(dev) == "switch"
                                                   else "")
            who = (name if kind == "user" else f"MAC {name}") + (f" ({station})" if station != name else "")
            try:
                r = drv.end_session(dev, station, x.get("port"))
            except NotImplementedError:
                self.store.event(dev["mac"], "radius", f"{who} {why}: {drv.title} devices cannot end "
                                 f"its session on {where}; it stays connected until it logs in again")
                continue
            except Exception as e:  # noqa: BLE001 -- one device failing must not stop the rest
                self.store.event(dev["mac"], "radius", f"could not end the session of {who} "
                                 f"on {where}: {e}")
                continue
            self.store.event(dev["mac"], "radius",
                             f"no session of {who} left on {where}" if r == "none" else
                             f"ended the session of {who} on {where} ({why})")

    def api_radius_user_list(self) -> dict:
        return {n: {"vlan": u.get("vlan")} for n, u in sorted((self.store.get_setting("radius_users") or {}).items())}

    _KEEP = object()

    def api_radius_user_set(self, name: str, password: str | None = None, vlan=_KEEP,
                            create: bool | None = None) -> dict:
        """Add or change a user of the built-in server.  vlan: a VLAN id the
        server returns for the user, or None (the SSID's own)."""
        users = dict(self.store.get_setting("radius_users") or {})
        if vlan is self._KEEP:
            vlan = (users.get(name) or {}).get("vlan")
        elif vlan is not None:
            try:
                vlan = int(vlan)
            except (TypeError, ValueError):
                raise APIError("VLAN must be a number") from None
        radiusd.check_user(name, password, vlan)
        if create is True and name in users:
            raise APIError(f"user {name} exists (use set)")
        if create is False and name not in users:
            raise APIError(f"no user {name!r}")
        if name not in users and password is None:
            raise APIError("a new user needs a password")
        u = dict(users.get(name) or {})
        if password is not None:
            u["nt"] = radiusd.nt_hash(password)
        moved = name in users and users[name].get("vlan") != vlan
        u["vlan"] = vlan
        with self.lock:
            self.store.set_setting("radius_users", {**users, name: u})
            self.store.event(None, "radius", f"user {name} {'changed' if name in users else 'added'}")
        if moved:  # the VLAN is given at login: log in again to get the new one
            self._end_sessions("user", name, "VLAN changed")
        return self.api_radius_user_list()

    def api_radius_user_remove(self, name: str) -> dict:
        users = dict(self.store.get_setting("radius_users") or {})
        if name not in users:
            raise APIError(f"no user {name!r}")
        del users[name]
        with self.lock:
            self.store.set_setting("radius_users", users)
            self.store.event(None, "radius", f"user {name} removed")
        self._end_sessions("user", name, "user removed")
        return self.api_radius_user_list()

    def api_radius_mac_list(self) -> dict:
        return {m: {"name": x.get("name"), "vlan": x.get("vlan")}
                for m, x in sorted((self.store.get_setting("radius_macs") or {}).items())}

    def api_radius_mac_set(self, mac: str, name=_KEEP, vlan=_KEEP, create: bool | None = None) -> dict:
        """Add or change a MAC address the built-in server accepts for MAC
        authentication.  vlan: a VLAN id for the client, or None (the port's)."""
        macs = dict(self.store.get_setting("radius_macs") or {})
        m = radiusd.norm_mac(mac)
        old = macs.get(m) or {}
        if vlan is self._KEEP:
            vlan = old.get("vlan")
        elif vlan is not None:
            try:
                vlan = int(vlan)
            except (TypeError, ValueError):
                raise APIError("VLAN must be a number") from None
        if name is self._KEEP:
            name = old.get("name")
        m = radiusd.check_mac(mac, name, vlan)
        if create is True and m in macs:
            raise APIError(f"MAC {m} exists (use set)")
        if create is False and m not in macs:
            raise APIError(f"no MAC {m}")
        with self.lock:
            self.store.set_setting("radius_macs", {**macs, m: {"name": name, "vlan": vlan}})
            self.store.event(None, "radius", f"MAC {m} {'changed' if m in macs else 'added'}")
        if m in macs and old.get("vlan") != vlan:
            self._end_sessions("mac", m, "VLAN changed")
        return self.api_radius_mac_list()

    def api_radius_mac_remove(self, mac: str) -> dict:
        macs = dict(self.store.get_setting("radius_macs") or {})
        m = radiusd.norm_mac(mac)
        if m not in macs:
            raise APIError(f"no MAC {mac}")
        del macs[m]
        with self.lock:
            self.store.set_setting("radius_macs", macs)
            self.store.event(None, "radius", f"MAC {m} removed")
        self._end_sessions("mac", m, "MAC removed")
        return self.api_radius_mac_list()

    # -- EAP-TLS client certificates ------------------------------------------
    def api_radius_cert_list(self) -> dict:
        certs = self.store.get_setting("radius_certs") or {}
        srv = self.store.get_setting("radius_server") or {}
        return {"certs": {n: {"serial": c["serial"], "expires": c["expires"], "vlan": c.get("vlan")}
                          for n, c in sorted(certs.items())},
                "revoked": len(srv.get("revoked") or []),
                "client_ca": radiusd.cert_info(srv["client_ca"]) if srv.get("client_ca") else None}

    def api_radius_cert_issue(self, name: str, vlan=None, days: int = 730, format: str = "p12") -> dict:
        """Issue an EAP-TLS client certificate for name (its CN and the
        identity the device must use).  A certificate issued before for the
        same name is revoked.  Returns the certificate and its private key
        (base64; a PKCS#12 file with its password, or PEM) -- the key is not
        kept."""
        import base64
        if vlan is not None:
            try:
                vlan = int(vlan)
            except (TypeError, ValueError):
                raise APIError("VLAN must be a number") from None
        radiusd.check_user(name, None, vlan)
        if not 1 <= int(days) <= 3650:
            raise APIError("days: 1-3650")
        if format not in ("p12", "pem"):
            raise APIError("format: p12 or pem")
        with self.lock:
            srv = dict(self.store.get_setting("radius_server") or {})
            if not srv.get("enabled"):
                raise APIError("the built-in RADIUS server is off: unicli radius server enable")
            certs = dict(self.store.get_setting("radius_certs") or {})
            if not srv.get("client_ca"):
                srv.update(radiusd.make_client_ca())
            pem, key, serial, expires = radiusd.issue_client_cert(srv["client_ca"], srv["client_ca_key"],
                                                                  name, int(days))
            old = certs.get(name)
            if old:
                srv["revoked"] = (srv.get("revoked") or []) + [{"serial": old["serial"], "name": name,
                                                                 "at": int(time.time())}]
            srv["crl"] = radiusd.make_crl(srv["client_ca"], srv["client_ca_key"], srv.get("revoked") or [])
            certs[name] = {"serial": serial, "expires": expires, "vlan": vlan, "issued": int(time.time())}
            self.store.set_setting("radius_server", srv)
            self.store.set_setting("radius_certs", certs)
            self.store.event(None, "radius", f"certificate for {name} issued" + (" (the previous one revoked)"
                                                                                 if old else ""))
        data, password = radiusd.client_bundle(name, pem, key, srv["ca"], format)
        return {"name": name, "serial": serial, "expires": expires, "format": format,
                "data": base64.b64encode(data).decode(), "password": password, "server_ca": srv["ca"]}

    def api_radius_cert_set(self, name: str, vlan=_KEEP) -> dict:
        with self.lock:
            certs = dict(self.store.get_setting("radius_certs") or {})
            if name not in certs:
                raise APIError(f"no certificate for {name!r}")
            if vlan is not self._KEEP and vlan is not None:
                try:
                    vlan = int(vlan)
                except (TypeError, ValueError):
                    raise APIError("VLAN must be a number") from None
                radiusd.check_user(name, None, vlan)
            moved = vlan is not self._KEEP and certs[name].get("vlan") != vlan
            if vlan is not self._KEEP:
                certs[name] = {**certs[name], "vlan": vlan}
            self.store.set_setting("radius_certs", certs)
            self.store.event(None, "radius", f"certificate for {name} changed")
        if moved:
            self._end_sessions("user", name, "VLAN changed")
        return self.api_radius_cert_list()

    def api_radius_cert_revoke(self, name: str) -> dict:
        with self.lock:
            certs = dict(self.store.get_setting("radius_certs") or {})
            srv = dict(self.store.get_setting("radius_server") or {})
            if name not in certs:
                raise APIError(f"no certificate for {name!r}")
            c = certs.pop(name)
            srv["revoked"] = (srv.get("revoked") or []) + [{"serial": c["serial"], "name": name,
                                                             "at": int(time.time())}]
            srv["crl"] = radiusd.make_crl(srv["client_ca"], srv["client_ca_key"], srv["revoked"])
            self.store.set_setting("radius_server", srv)
            self.store.set_setting("radius_certs", certs)
            self.store.event(None, "radius", f"certificate for {name} revoked")
        self._end_sessions("user", name, "certificate revoked")
        return self.api_radius_cert_list()

    def _resync_radius(self) -> None:
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            if d["state"] == "adopted" and drv and (drv.role(d) == "ap" or (
                    json.loads(d.get("desired_cfg") or "{}").get("dot1x") or {}).get("profile")):
                drv.changed(d["mac"])

    def api_network_status(self) -> dict:
        """Per site network, each adopted device's part of it."""
        nets = self.networks()
        res = {vid: {"name": n["name"], "devices": [], "converged": True} for vid, n in nets.items()}
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            role = drv.role(d) if drv else None
            if d["state"] != "adopted" or not role:
                continue
            if role == "switch":
                states = self._switch_network_state(d, drv, {v: n for v, n in nets.items() if v != "0"})
                if "0" in nets:
                    states["0"] = ("n/a", "untagged: each port's native VLAN")
            else:
                states = drv.network_state(d, nets)
                ok, why = self._synced(d["mac"])
                if not ok:
                    states = {vid: (st if st != "ok" else "pending", detail if st != "ok" else why)
                              for vid, (st, detail) in states.items()}
            for vid in nets:
                st, detail = states.get(vid, ("missing", "?"))
                if not self.is_online(d) and st == "ok":
                    st, detail = "unknown", "device offline"
                res[vid]["devices"].append({"mac": d["mac"], "name": d["name"], "role": role,
                                            "state": st, "detail": detail})
                if st not in ("ok", "n/a"):
                    res[vid]["converged"] = False
        if nets:
            try:
                dh = self.api_dhcp()["networks"]
            except Exception as e:  # noqa: BLE001 -- status must not fail on it
                log.warning("DHCP overview failed: %s", e)
                dh = {}
            for vid in res:
                res[vid]["dhcp_warnings"] = (dh.get(vid) or {}).get("warnings", [])
            paths, _ = self._vlan_paths(nets, fresh=True)
            for vid, ps in paths.items():
                res[vid]["paths"] = ps
                if any(p["state"] != "ok" for p in ps):
                    res[vid]["converged"] = False
        return res

    def _switch_network_state(self, d: dict, drv: Driver, nets: dict) -> dict:
        cfg = self.cfg(d)
        ok, why = self._synced(d["mac"])
        out = {}
        for vid in nets:
            if vid not in cfg.get("vlans", {}):
                out[vid] = ("missing", "VLAN not in the switch configuration")
                continue
            trunk = [p for p, pc in sorted(cfg["ports"].items(), key=lambda kv: int(kv[0]))
                     if devcfg.port_vlan_membership(cfg, p).get(int(vid))]
            ports = ",".join(trunk) or "no ports"
            out[vid] = ("ok", f"ports {ports}") if ok else ("pending", why)
        return out

    def _summary(self, d: dict) -> dict:
        drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
        inf = drv.info(d) if drv else {}
        want = self.desired_version(d) if drv else None
        return {
            "mac": d["mac"], "name": d["name"], "model": d["model"], "model_display": d["model_display"],
            "driver": d.get("driver") or drivers.DEFAULT, "role": drv.role(d) if drv else None,
            "kind": drv.device_kind(d) if drv else None,
            "ports": len(drv.ports(d)) if drv else 0,
            "ip": d["ip"], "version": d["version"], "state": d["state"], "online": self.is_online(d),
            "last_seen": d["last_seen"], "last_discovered": d["last_discovered"],
            "uptime": inf.get("uptime"), "in_sync": (want == d["cfgversion"]) if want else None,
            "pending_commands": len(self.store.pending_commands(d["mac"])),
            "default": inf.get("default"), "provision_error": d.get("provision_error"),
        }

    def api_devices(self) -> list[dict]:
        return [self._summary(d) for d in self.store.devices()]

    def api_device(self, device: str) -> dict:
        d = self.resolve(device)
        drv = self.driver_for(d)
        res = self._summary(d)
        info = drv.info(d)
        res.update({k: v for k, v in info.items() if k not in res})
        res.update({
            "serial": d["serial"], "first_seen": d["first_seen"], "adopted_at": d["adopted_at"],
            "provisioned_at": d["provisioned_at"], "cfgversion": d["cfgversion"],
            "desired_cfgversion": self.desired_version(d),
            "capabilities": sorted(drv.caps(d)),
        })
        return res

    def api_raw(self, device: str) -> dict:
        return Driver.raw(self.resolve(device))

    def api_ports(self, device: str) -> list[dict]:
        d = self.resolve(device)
        cfg = self.cfg(d) if d["state"] == "adopted" else None
        if cfg:
            try:
                cfg = devcfg.validate(cfg)
            except devcfg.ConfigError:
                pass
        lag_of = {m: int(lid) for lid, lag in ((cfg or {}).get("lags") or {}).items() for m in lag["ports"]}
        mirror = (cfg or {}).get("mirror") or {}
        dot1x_on = bool(((cfg or {}).get("dot1x") or {}).get("enabled"))
        out = []
        for p in self.driver_for(d).ports(d):
            idx = p["port"]
            pc = (cfg or {}).get("ports", {}).get(str(idx), {})
            roles = []
            if idx in lag_of:
                roles.append(f"lag{lag_of[idx]}" + ("" if p["lacp_active"] else " (inactive)"))
            if mirror.get("destination") == idx:
                roles.append(f"mirror<-{mirror['source']}")
            if mirror.get("source") == idx:
                roles.append(f"mirrored->{mirror['destination']}")
            if dot1x_on and pc.get("dot1x", "force_authorized") != "force_authorized":
                roles.append(f"802.1X {pc['dot1x']} ({p['dot1x_status'] or '?'})")
            vl = devcfg.port_vlan_membership(cfg, str(idx)) if cfg and str(idx) in cfg.get("ports", {}) else {}
            out.append({
                "port": idx, "name": pc.get("name") or p["name"] or f"Port {idx}",
                "enabled": p["enabled"], "up": p["up"], "speed": p["speed"],
                "full_duplex": p["full_duplex"], "media": p["media"], "uplink": p["uplink"],
                "stp_state": p["stp_state"], "poe_capable": p["poe_capable"], "poe_mode": p["poe_mode"],
                "poe_enable": p["poe_enable"], "poe_power": p["poe_power"], "poe_class": p["poe_class"],
                "native_vlan": pc.get("native_vlan"), "tagged": pc.get("tagged"),
                "vlans": {str(k): v for k, v in vl.items()},
                "rx_bytes": p["rx_bytes"], "tx_bytes": p["tx_bytes"],
                "rx_packets": p["rx_packets"], "tx_packets": p["tx_packets"],
                "rx_errors": p["rx_errors"], "tx_errors": p["tx_errors"],
                "macs": p["mac_count"],
                "lag": lag_of.get(idx), "lacp_active": p["lacp_active"],
                "dot1x_mode": pc.get("dot1x") if dot1x_on else None, "dot1x_status": p["dot1x_status"],
                "role": ", ".join(roles),
            })
        return out

    def api_clients(self, device: str | None = None, max_age: int = 300) -> list[dict]:
        cutoff = time.time() - max_age
        if device:
            mac = self.resolve(device)["mac"]
            rows = self.store.query("SELECT * FROM clients WHERE device=? AND last_seen>=? ORDER BY port, mac",
                                    (mac, cutoff))
        else:
            rows = self.store.query("SELECT * FROM clients WHERE last_seen>=? ORDER BY device, port, mac", (cutoff,))
        uplinks = {}
        for d in self.store.devices():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            uplinks[d["mac"]] = {p["port"] for p in drv.ports(d) if p["uplink"]} if drv else set()
        for r in rows:
            r["uplink"] = r["port"] in uplinks.get(r["device"], set())
        return rows

    HOST_FIELDS = ("mac", "ip", "name", "label", "hostname", "vendor", "vlan", "network", "link", "where", "at", "port", "ssid", "band",
                   "signal",
                   "dhcp", "expire", "reserved", "mac_auth", "managed", "random", "first_seen", "last_seen",
                   "online")

    def _untagged_vids(self, d: dict, uplink_ports: set) -> set:
        """The switch VLANs that carry the untagged network: those its
        uplink ports send untagged (the switch's own "VLAN 1" by default)."""
        out = set()
        if d.get("state") == "adopted":
            try:
                ports = (self.cfg(d) or {}).get("ports") or {}
            except Exception:  # noqa: BLE001
                ports = {}
            for p in uplink_ports:
                nv = (ports.get(str(p)) or {}).get("native_vlan", 1)
                if nv is not None:
                    out.add(int(nv))
        return out or {1}

    @staticmethod
    def _site_vid(vid, untagged: set | None, nets: dict) -> str:
        """A VLAN a switch learned a host in, as a site network key: the
        switch-internal VLAN of untagged frames is the untagged network "0"
        (a site VLAN is never 1), not "VLAN 1"."""
        v = int(vid)
        if str(v) in nets and v != networks.UNTAGGED:
            return str(v)
        if v == 1 or v in (untagged or {1}):
            return str(networks.UNTAGGED)
        return str(v)

    def _blind_neighbours(self) -> dict:
        """{(switch mac, port): name} for switch ports cabled straight to a
        switch that has no readable MAC table."""
        try:
            nodes, topo = self.topology()
        except Exception:  # noqa: BLE001 -- hosts still work without topology
            log.exception("topology for hosts")
            return {}
        by_id = {n.id: n for n in nodes}
        out = {}
        for lk in topo["links"]:
            for here, there in ((lk["a"], lk["b"]), (lk["b"], lk["a"])):
                n = by_id.get(there[0])
                if here[1] is not None and n is not None and n.bridge and n.fdb is None and n.role == "switch":
                    out[(here[0], here[1])] = n.name
        return out

    _link_places: set = set()

    def api_hosts(self, network=None, max_age: int = 86400, leases: bool = True) -> dict:
        """Every host on the site networks, managed by UniCLI or not, one per
        MAC: what the switches' MAC tables, the access points, the routers'
        ARP tables and DHCP servers, the reservations and the RADIUS MAC
        list know about it.  {"hosts": [...], "warnings": [...]}; a host
        is online when a device saw it in the last 5 minutes."""
        now = time.time()
        devs = {d["mac"]: d for d in self.store.devices()}
        labels = self.store.get_setting("host_labels") or {}
        nets = self.networks()
        role, uplinks, own, native = {}, {}, {}, {}
        for d in devs.values():
            drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
            role[d["mac"]] = drv.role(d) if drv else None
            uplinks[d["mac"]] = {p["port"] for p in drv.ports(d) if p["uplink"]} if drv else set()
            native[d["mac"]] = self._untagged_vids(d, uplinks[d["mac"]])
            if drv and d["state"] == "adopted":
                for m in drv.macs(d):   # a device's other MACs (router interfaces, switch ports)
                    own.setdefault(str(m).lower(), d["name"] or d["mac"])
        hosts: dict[str, dict] = {}

        def host(mac: str) -> dict:
            if mac not in hosts:
                hosts[mac] = {k: None for k in self.HOST_FIELDS} | {"mac": mac, "dhcp": None, "seen_by": []}
            return hosts[mac]
        rows = self.store.query("SELECT * FROM clients WHERE last_seen>=? ORDER BY last_seen", (now - max_age,))
        for m in _local_macs():          # this controller's own interfaces are no clients
            own.setdefault(m, "controller")
        # a switch port that sees another managed device (or the controller) links to it: what is
        # learned there is behind it, so it tells nothing about where a host is (an uplink)
        for r in rows:
            if r["port"] is not None and role.get(r["device"]) == "switch" and r["mac"] != r["device"] and (
                    (r["mac"] in devs and devs[r["mac"]].get("state") == "adopted"
                     and role.get(r["mac"]) in ("switch", "router", "ap")) or r["mac"] in own):
                uplinks.setdefault(r["device"], set()).add(r["port"])
        # an uplink straight to a switch whose MAC table UniCLI cannot read (an
        # Easy Smart switch): what is learned there and nowhere better is on it
        blind = self._blind_neighbours()
        # link ports are no place for a host: a move away from one is no move
        self._link_places = {(devs[m].get("name") or m, p) for m, ps in uplinks.items() if m in devs for p in ps}
        for r in rows:  # oldest first: later sightings win
            if not r["mac"]:
                continue
            h = host(r["mac"])
            d = devs.get(r["device"]) or {}
            rl = role.get(r["device"])
            name = d.get("name") or r["device"]
            h["first_seen"] = min(h["first_seen"] or r["first_seen"], r["first_seen"])
            h["last_seen"] = max(h["last_seen"] or 0, r["last_seen"])
            h["seen_by"].append(name)
            if r.get("vendor"):
                h["vendor"] = r["vendor"]
            if r.get("hostname"):
                h["_wifi_name"] = r["hostname"]
            if _ipv4(r["ip"]) and (rl == "router" or not h["ip"]):
                h["ip"] = r["ip"]   # the router's ARP is the most reliable
            if r["vlan"] is not None and (h["vlan"] is None or rl != "router"):
                h["vlan"] = self._site_vid(r["vlan"], native.get(r["device"]) if rl == "switch" else {1}, nets)
            if rl == "ap":
                h.update(link="wifi", where=name, at=name, port=None, ssid=r.get("ssid"), band=r.get("band"),
                         signal=r.get("signal"), _where_ts=r["last_seen"])
            elif rl not in (None, "router") and r["port"] is not None and r["port"] not in uplinks.get(r["device"], ()):
                if h["link"] != "wifi" or r["last_seen"] > (h.get("_where_ts") or 0) + 300:
                    h.update(link="wired", where=f"{name} port {r['port']}", at=name, port=r["port"], ssid=None,
                             band=None, signal=None, _where_ts=r["last_seen"])
            elif rl == "switch" and (r["device"], r["port"]) in blind and r["mac"] not in devs:
                h["_blind"] = blind[(r["device"], r["port"])]
        warnings = []
        if leases:
            for d, drv in self._dhcp_servers():
                try:
                    for le in drv.dhcp_leases(d):
                        if not le.get("mac"):
                            continue
                        h = host(le["mac"])
                        h["ip"] = h["ip"] or le["ip"]   # a current ARP entry wins
                        h["dhcp"] = "fixed" if le["fixed"] else "dynamic"
                        h["expire"] = le["expire"]
                        h["_lease_name"] = le.get("hostname") or None
                        if le.get("vendor") and not h["vendor"]:
                            h["vendor"] = le["vendor"]
                        if h["vlan"] is None and le.get("vid") is not None:
                            h["vlan"] = le["vid"]
                except APIError as e:
                    warnings.append(f"{d['name'] or d['mac']}: DHCP leases: {e}")
        for vid, n in nets.items():
            for rv in n.get("reservations") or []:
                h = host(rv["mac"])
                h["reserved"] = rv["ip"]
                h["internet"] = rv.get("internet", True)
                h["_res_name"] = rv.get("name") or None
                if not h["ip"]:
                    h["ip"] = rv["ip"]
                if h["vlan"] is None:
                    h["vlan"] = vid
        for m, x in (self.store.get_setting("radius_macs") or {}).items():
            h = host(m)
            h["mac_auth"] = "yes" if x.get("vlan") is None else f"vlan {x['vlan']}"
            h["_auth_name"] = x.get("name") or None
            if h["vlan"] is None and x.get("vlan") is not None:
                h["vlan"] = str(x["vlan"])   # the VLAN RADIUS assigns it
        bases = [(d["mac"], d["name"] or d["mac"]) for d in devs.values() if d["state"] == "adopted"]
        out = []
        for m, h in hosts.items():
            if h.get("_blind") and not h["at"]:
                h.update(link="wired", where=f"{h['_blind']} (port unknown)", at=h["_blind"], port=None)
            dev = devs.get(m)
            h["managed"] = (dev.get("name") or m) if dev and dev.get("state") == "adopted" else own.get(m)
            if dev and dev.get("state") == "adopted" and dev.get("ip") and self.is_online(dev):
                h["ip"] = dev["ip"]      # where UniCLI reaches it now beats older sightings
            if not h["managed"]:   # a radio or BSSID of a managed AP (seen on another AP over mesh)
                h["managed"] = next((n for b, n in bases if sibling_mac(m, b)), None)
            h["hostname"] = (h["managed"] or h.pop("_res_name", None) or h.pop("_auth_name", None)
                             or h.pop("_lease_name", None) or h.pop("_wifi_name", None))
            h["label"] = None if h["managed"] else labels.get(m)
            h["name"] = h["label"] or h["hostname"]
            try:
                first = int(m.split(":")[0], 16)
            except ValueError:
                first = 0
            h["random"] = bool(first & 2)
            if not h["vendor"]:
                h["vendor"] = "(random MAC)" if h["random"] else oui_vendor(m)
            h["network"] = nets.get(h["vlan"] or "", {}).get("name")
            h["online"] = bool(h["last_seen"] and now - h["last_seen"] < 300)
            h["seen_by"] = sorted(set(h["seen_by"]))
            if network not in (None, "") and h["vlan"] != str(networks.parse_vid(network)):
                continue
            out.append({k: v for k, v in h.items() if not k.startswith("_")})
        pm = self.store.get_setting("dhcp_probe_mac")
        if pm:
            out = [h for h in out if h["mac"] != pm]   # UniCLI's own DHCP probe
        if network in (None, "") and leases and max_age >= 86400:
            try:
                self._record_history(out, now)
            except Exception:  # noqa: BLE001 -- the view still works without history
                log.exception("client history")
        return {"hosts": out, "warnings": warnings}

    # -- actions on one host of the clients view ---------------------------
    def host(self, mac: str) -> dict:
        """One host of api_hosts by MAC (seen in the last 30 days, or known
        only from a lease, reservation or RADIUS MAC rule)."""
        m = networks.norm_mac(mac)
        if not m:
            raise APIError(f"{mac!r} is not a MAC address")
        h = next((x for x in self.api_hosts(max_age=30 * 86400)["hosts"] if x["mac"] == m), None)
        return h or {"mac": m, "ip": None, "name": None, "vlan": None, "network": None,
                     "reserved": None, "mac_auth": None}

    @staticmethod
    def _host_name(h: dict) -> str:
        """The host's name as a DHCP host name ('' when it is not one)."""
        n = re.sub(r"[^A-Za-z0-9_.-]+", "-", (h.get("name") or "").strip()).strip("-.")[:63]
        return n if n and networks.valid_host_name(n) else ""

    def api_host_reserve(self, mac: str, ip: str | None = None, name: str | None = None,
                         network=None) -> dict:
        """Reserve a host's address on the DHCP server of its network: by
        default the address and network it has now and its name."""
        h = self.host(mac)
        key = str(networks.parse_vid(network)) if network not in (None, "") else h["vlan"]
        nets = self.networks()
        if key is None or key not in nets:
            where = "on no known network" if key is None else f"on {networks.label(key)}, not a site network"
            raise APIError(f"{h['mac']} is {where}; name a site network")
        ip = ip or h["ip"]
        if not ip:
            raise APIError(f"{h['mac']} has no known address; give one")
        try:
            if ipaddress.IPv4Address(ip) not in ipaddress.IPv4Interface(nets[key]["subnet"]).network:
                raise APIError(f"{ip} is not in {networks.label(key)} ({nets[key]['subnet']}); give an address "
                               f"in it or the network")
        except (ValueError, KeyError, TypeError):
            if not nets[key].get("subnet"):
                raise APIError(f"{networks.label(key)} has no subnet, so no DHCP reservations") from None
            raise APIError(f"{ip!r} is not an IPv4 address") from None
        taken = next((r for r in nets[key].get("reservations") or [] if r["ip"] == ip and r["mac"] != h["mac"]),
                     None)
        if taken:
            raise APIError(f"{ip} is already reserved for {taken['mac']}"
                           + (f" ({taken['name']})" if taken.get("name") else ""))
        name = self._host_name({"name": name}) if name is not None else self._host_name(h)
        r = self.api_dhcp_reserve(key, h["mac"], ip, name)
        return {**r, "mac": h["mac"], "ip": ip, "name": name, "network": key}

    def api_host_unreserve(self, mac: str) -> dict:
        """Remove a host's reservations, on whichever networks it has one."""
        m = networks.norm_mac(mac)
        if not m:
            raise APIError(f"{mac!r} is not a MAC address")
        keys = [k for k, n in self.networks().items() if any(r["mac"] == m for r in n.get("reservations") or [])]
        if not keys:
            raise APIError(f"{m} has no DHCP reservation")
        r = {}
        for k in keys:
            r = self.api_dhcp_unreserve(k, m)
        return {**r, "mac": m, "networks": keys}

    def api_host_internet(self, mac: str, allow: bool) -> dict:
        """Let a host reach the internet or not. Without: the router lets it ask
        itself for DNS, DHCP and the time (its time queries to any server are
        answered by the router) and blocks the rest beyond its own network. It
        needs a DHCP reservation (the rules go by its address)."""
        m = networks.norm_mac(mac)
        if not m:
            raise APIError(f"{mac!r} is not a MAC address")
        nets = self.networks()
        key = next((k for k, n in nets.items() if any(r["mac"] == m for r in n.get("reservations") or [])), None)
        if key is None:
            if allow:
                return {"mac": m, "internet": True, "changed": False}
            raise APIError(f"{m} needs a fixed address first: unicli clients reserve {m}")
        rs = nets[key]["reservations"]
        cur = next(r for r in rs if r["mac"] == m)
        if (cur.get("internet") is not False) == bool(allow):
            return {"mac": m, "ip": cur["ip"], "network": key, "internet": bool(allow), "changed": False}
        new = [{k: v for k, v in r.items() if k != "internet"} | ({} if allow else {"internet": False})
               if r["mac"] == m else r for r in rs]
        r = self._set_networks({**nets, key: {**nets[key], "reservations": new}},
                               f"{networks.label(key)}: {m} ({cur['ip']}) " + ("may reach the internet again"
                                                                               if allow else "has no internet"))
        return {**r, "mac": m, "ip": cur["ip"], "network": key, "internet": bool(allow), "changed": True}

    def api_host_mac_auth(self, mac: str, vlan=_KEEP, name: str | None = None) -> dict:
        """Let a host in by MAC authentication (switch ports in mac_based
        mode, SSIDs with MAC authentication): add or change its RADIUS MAC
        rule, named after the host unless a name is given."""
        h = self.host(mac)
        exists = h["mac"] in (self.store.get_setting("radius_macs") or {})
        if name is None and not exists:
            name = re.sub(r"[^\w .@+-]+", "", h.get("name") or "").strip()[:64] or None
        kw = {} if name is None else {"name": name or None}
        r = self.api_radius_mac_set(h["mac"], vlan=vlan, **kw)
        return {"mac": h["mac"], **r[h["mac"]], "added": not exists}

    def api_host_mac_auth_remove(self, mac: str) -> dict:
        m = networks.norm_mac(mac)
        if not m:
            raise APIError(f"{mac!r} is not a MAC address")
        self.api_radius_mac_remove(m)
        return {"mac": m}

    # -- client history ------------------------------------------------------
    HISTORY_EVERY = 120       # seconds between snapshots (service mode; also on each full clients view)
    OFFLINE_AFTER = 900       # unseen this long -> "offline" (phones doze: no flapping at 5 minutes)
    RETURN_AFTER = 3600       # a host back after this long offline was not "moved": it is just back
    _history_at = 0.0         # last recorded snapshot
    _history_try = 0.0        # last attempt (a failing router must not be asked every 5 s)

    def _record_history(self, hosts: list[dict], now: float) -> None:
        """Compare the merged view with each MAC's last recorded state and
        record what changed: new, ip, moved, network, name, online,
        offline.  The very first snapshot is a baseline (no "new")."""
        if now - self._history_at < 60:
            return
        self._history_at = now
        with self.lock:
            st = {r["mac"]: r for r in self.store.query("SELECT * FROM host_state")}
            baseline = not st
            wired_at = set()   # names of switches and routers: a place without a port is still wired
            for d in self.store.devices():
                drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
                if drv and drv.role(d) in ("switch", "router"):
                    wired_at.add(d["name"] or d["mac"])
            ev = []
            new_hosts = []
            moves = []      # (host, what, old, new): for the host-moved alert

            def add(mac, kind, old=None, new=None):
                ev.append((now, mac, kind, None if old is None else str(old), None if new is None else str(new)))
            seen_macs = set()
            for h in hosts:
                if not (h.get("last_seen") or h.get("dhcp")) or h.get("managed"):
                    continue   # only reserved / MAC-auth entries, or UniCLI's own devices
                m = h["mac"]
                seen_macs.add(m)
                last = h.get("last_seen") or (st[m]["last_seen"] if m in st else None) or now
                online = 1 if h.get("last_seen") and now - h["last_seen"] < 300 else 0
                where = h.get("where") if h.get("at") else None
                cur = {"ip": h.get("ip"), "at": h.get("at"), "port": h.get("port"), "ssid": h.get("ssid"),
                       "vlan": h.get("vlan"), "name": h.get("hostname")}
                old = st.get(m)
                returned = old is not None and not old["online"] and now - (old["last_seen"] or 0) > self.RETURN_AFTER
                if old is None:
                    if not baseline:
                        add(m, "new", None, " ".join(x for x in (h.get("ip"), where, h.get("name")) if x) or None)
                        new_hosts.append(h)
                    self.store.execute(
                        "INSERT INTO host_state(mac, first_seen, last_seen, ip, at, port, ssid, vlan, name, online) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (m, h.get("first_seen") or now, last, cur["ip"], cur["at"], cur["port"], cur["ssid"],
                         cur["vlan"], cur["name"], online))
                    continue
                if cur["ip"] and old["ip"] and cur["ip"] != old["ip"]:
                    add(m, "ip", old["ip"], cur["ip"])
                if cur["at"] and (cur["at"], cur["port"], cur["ssid"]) != (old["at"], old["port"], old["ssid"]):
                    def place(a, p, s):
                        return (f"{a} port {p}" if p is not None else a or "") + (f" {s}" if s else "")
                    add(m, "moved", place(old["at"], old["port"], old["ssid"]) or None,
                        place(cur["at"], cur["port"], cur["ssid"]))
                    was_wired = not old["ssid"] and (old["port"] is not None or old["at"] in wired_at)
                    now_wired = h.get("link") == "wired"
                    off_link = (old["at"], old["port"]) in self._link_places   # never a real place
                    if old["at"] and was_wired == now_wired and not returned and not off_link:
                        moves.append((h, "wired" if now_wired else "wifi",
                                      place(old["at"], old["port"], None if now_wired else old["ssid"]),
                                      place(cur["at"], cur["port"], None if now_wired else cur["ssid"])))
                # before UniCLI told a switch's untagged VLAN from the untagged
                # network, hosts were recorded in "VLAN 1": the same network
                old_vlan = str(networks.UNTAGGED) if old["vlan"] == "1" else old["vlan"]
                if cur["vlan"] is not None and old_vlan is not None and cur["vlan"] != old_vlan:
                    add(m, "network", old_vlan, cur["vlan"])
                    if not returned:
                        moves.append((h, "network", old_vlan, cur["vlan"]))
                if cur["name"] and old["name"] and cur["name"] != old["name"]:
                    add(m, "name", old["name"], cur["name"])
                if online and not old["online"]:
                    add(m, "online", None, where or cur["ip"])
                state_online = old["online"]
                if online:
                    state_online = 1
                elif old["online"] and now - last > self.OFFLINE_AFTER:
                    add(m, "offline", None, f"last seen {time.strftime('%H:%M', time.localtime(last))}")
                    state_online = 0
                self.store.execute(
                    "UPDATE host_state SET last_seen=?, ip=?, at=?, port=?, ssid=?, vlan=?, name=?, online=? "
                    "WHERE mac=?",
                    (max(last, old["last_seen"] or 0), cur["ip"] or old["ip"], cur["at"] or old["at"],
                     cur["port"] if cur["at"] else old["port"], cur["ssid"] if cur["at"] else old["ssid"],
                     cur["vlan"] if cur["vlan"] is not None else old["vlan"], cur["name"] or old["name"],
                     state_online, m))
            for m, old in st.items():   # no longer in the view at all
                if m not in seen_macs and old["online"] and now - (old["last_seen"] or 0) > self.OFFLINE_AFTER:
                    add(m, "offline", None, f"last seen {time.strftime('%H:%M', time.localtime(old['last_seen']))}")
                    self.store.execute("UPDATE host_state SET online=0 WHERE mac=?", (m,))
            for e in ev:
                self.store.execute("INSERT INTO host_history(ts, mac, kind, old, new) VALUES (?,?,?,?,?)", e)
        for h in new_hosts:
            self._alert_new_host(h)
        if moves:
            self._alert_host_moved(moves, now)

    def _alert_host_moved(self, moves: list, now: float) -> None:
        """host-moved: a host changed network, or (wired) switch port, or
        (Wi-Fi, off by default: roaming is normal) access point. Not for a
        host that only just arrived at its old place (flapping, roaming
        laptops), nor for mesh links (an access point's own uplink)."""
        rule = alerts.config(self.store)["rules"]["host-moved"]
        if not rule.get("enabled"):
            return
        settle = float(rule.get("settle", 60)) * 60
        nets = self.networks()

        def net(v):
            n = nets.get(str(v), {}).get("name")
            return networks.label(v) + (f" ({n})" if n else "")
        for h, what, old, new in moves:
            if not rule.get(what, what != "wifi") or h.get("managed") or (h.get("ssid") or "").startswith("vwire"):
                continue
            st = self.store.query("SELECT first_seen FROM host_state WHERE mac=?", (h["mac"],))
            if not st or (st[0]["first_seen"] or now) > now - settle:
                continue     # UniCLI has not known it long
            prev = self.store.query("SELECT MAX(ts) AS ts FROM host_history WHERE mac=? AND kind=? AND ts<?",
                                    (h["mac"], "network" if what == "network" else "moved", now))
            if prev and prev[0]["ts"] and prev[0]["ts"] > now - settle:
                continue     # it had only just moved there
            who = f"{h['name']} ({h['mac']})" if h.get("name") else h["mac"]
            msg = (f"{who} changed network: {net(old)} -> {net(new)}" if what == "network"
                   else f"{who} moved from {old} to {new}")
            self.alert("host-moved", msg, mac=h["mac"],
                       data={"what": what, "from": old, "to": new, "ip": h.get("ip"), "name": h.get("name")})

    def api_host_history(self, mac: str | None = None, since: float | None = None, limit: int = 500,
                         kinds: list | None = None) -> list[dict]:
        """Recorded changes, newest first: of one MAC, or of every host."""
        q, args = "SELECT * FROM host_history WHERE 1=1", []
        if mac:
            m = networks.norm_mac(mac)
            if not m:
                raise APIError(f"{mac!r} is not a MAC address")
            q += " AND mac=?"
            args.append(m)
        if since:
            q += " AND ts>=?"
            args.append(since)
        if kinds:
            q += f" AND kind IN ({','.join('?' * len(kinds))})"
            args += list(kinds)
        rows = self.store.query(q + " ORDER BY ts DESC, id DESC LIMIT ?", (*args, int(limit)))
        labels = self.store.get_setting("host_labels") or {}
        names = {r["mac"]: r["name"] for r in self.store.query("SELECT mac, name FROM host_state")}
        return [{**r, "name": labels.get(r["mac"]) or names.get(r["mac"])} for r in rows]

    # -- friendly names ------------------------------------------------------
    def api_host_label(self, mac: str, label: str | None = None) -> dict:
        """Give a host a friendly name UniCLI shows instead of its own (empty: remove it)."""
        m = networks.norm_mac(mac)
        if not m:
            raise APIError(f"{mac!r} is not a MAC address")
        label = " ".join((label or "").split())
        if len(label) > 64 or any(not c.isprintable() for c in label):
            raise APIError("a friendly name is at most 64 printable characters")
        d = self.store.get_device(m)
        if label and d and d.get("state") == "adopted":
            raise APIError(f"{m} is UniCLI's device {d['name'] or m}: it is named in its configuration "
                           f"(unicli config set {d['name'] or m} name=...)")
        with self.lock:
            labels = self.store.get_setting("host_labels") or {}
            old = labels.get(m)
            if label:
                labels[m] = label
            else:
                labels.pop(m, None)
            self.store.set_setting("host_labels", labels)
        acked = 0
        if label:   # named: known now
            acked = self.api_alert_ack(mac=m, kinds=["new-host"])["acked"]
        if old != (label or None):
            self.store.event(None, "clients", f"{m}: friendly name " + (f"{label!r}" if label else "removed")
                             + (f" (was {old!r})" if old and label else ""))
        return {"mac": m, "label": label or None, "old": old, "acked": acked}

    # -- alerts (unicli/alerts.py) ----------------------------------------------
    def alert(self, kind: str, message: str, mac: str | None = None, data: dict | None = None,
              repeat: bool = False, image: bytes | None = None) -> int | None:
        """Raise an alert if its rule is on and it isn't open already (repeat: even
        then, for events that are each news); returns its id."""
        cfg = alerts.config(self.store)
        if not cfg["rules"].get(kind, {}).get("enabled"):
            return None
        with self.lock:
            if not repeat and self.store.query("SELECT id FROM alerts WHERE kind=? AND mac IS ? AND acked IS NULL", (kind, mac)):
                return None
            now = time.time()
            self.store.execute("INSERT INTO alerts(ts, kind, mac, message, data) VALUES (?,?,?,?,?)",
                               (now, kind, mac, message, json.dumps(data or {})))
            aid = self.store.query("SELECT max(id) AS id FROM alerts")[0]["id"]
        self.store.event(mac, "alert", message)
        log.warning("alert: %s", message)
        alerts.dispatch(self.store, {"id": aid, "ts": now, "kind": kind, "mac": mac, "message": message,
                                     "data": data or {}, "image": image}, cfg["notify"])
        return aid

    def _device_back(self, d: dict) -> None:
        """A device reports again: if its latest device-offline alert has not heard
        that yet, tell the notifiers it is back and acknowledge the alert."""
        rows = self.store.query("SELECT id, ts, data, acked FROM alerts WHERE kind='device-offline' AND mac=? "
                                "ORDER BY id DESC LIMIT 1", (d["mac"],))
        if not rows:
            return
        a = rows[0]
        data = json.loads(a["data"] or "{}")
        if data.get("back"):
            return
        now = time.time()
        data["back"] = now
        cfg = alerts.config(self.store)
        rule = cfg["rules"]["device-offline"]
        recovery = bool(rule.get("enabled") and rule.get("recovery", True))
        if "last_seen" not in data:     # raised before UniCLI told recoveries: long over, no news now
            with self.lock:
                self.store.execute("UPDATE alerts SET data=? WHERE id=?", (json.dumps(data), a["id"]))
            return
        with self.lock:      # recovery off: the alert stays open until acknowledged
            self.store.execute("UPDATE alerts SET data=?, acked=CASE WHEN ? THEN COALESCE(acked, ?) ELSE acked "
                               "END WHERE id=?", (json.dumps(data), recovery, now, a["id"]))
        down = now - float(data.get("last_seen") or a["ts"])
        name = d.get("name") or d["mac"]
        msg = f"{name} ({d.get('ip') or '-'}) is back online (offline about {_dur(down)})"
        self.store.event(d["mac"], "alert", msg)
        log.warning("back online: %s", msg)
        if recovery:
            alerts.dispatch(self.store, {"id": a["id"], "ts": now, "kind": "device-online", "mac": d["mac"],
                                         "message": msg, "data": {"device": name, "ip": d.get("ip"),
                                                                  "offline_seconds": int(down),
                                                                  "alert": a["id"]}}, cfg["notify"])

    def _alert_new_host(self, h: dict) -> None:
        rule = alerts.config(self.store)["rules"]["new-host"]
        if not rule.get("enabled") or h.get("managed") or h.get("label") or h.get("reserved") or h.get("mac_auth"):
            return   # known: one of UniCLI's devices, named, reserved or allowed by MAC
        if self.store.get_device(h["mac"]) or h["mac"] in self._expect_down:
            return   # a device UniCLI knows (also before adoption, or just reset to factory defaults)
        if h.get("random") and not rule.get("random", True):
            return
        nets = rule.get("networks")
        if nets and str(h.get("vlan") if h.get("vlan") is not None else "") not in [str(n) for n in nets]:
            return
        where = h.get("where")
        bits = [h.get("vendor") or None, h.get("ip"), f"on {where}" if where else None,
                f"network {h['network']}" if h.get("network") else None,
                f"calls itself {h['hostname']}" if h.get("hostname") else None]
        self.alert("new-host", f"new device {h['mac']}: " + ", ".join(b for b in bits if b),
                   mac=h["mac"], data={k: h.get(k) for k in ("ip", "hostname", "vendor", "vlan", "network",
                                                             "where", "ssid", "random")})

    def api_alerts(self, all: bool = False, limit: int = 200) -> list[dict]:  # noqa: A002
        q = "SELECT * FROM alerts" + ("" if all else " WHERE acked IS NULL") + " ORDER BY id DESC LIMIT ?"
        labels = self.store.get_setting("host_labels") or {}
        return [{**r, "data": json.loads(r["data"] or "{}"), "label": labels.get(r["mac"])}
                for r in self.store.query(q, (int(limit),))]

    def api_alert_ack(self, ids: list | None = None, mac: str | None = None, all: bool = False,  # noqa: A002
                      kinds: list | None = None) -> dict:
        """Acknowledge alerts: by id, every open one of a MAC, or all."""
        q, args = "UPDATE alerts SET acked=? WHERE acked IS NULL", [time.time()]
        if kinds:
            q += f" AND kind IN ({','.join('?' * len(kinds))})"
            args += list(kinds)
        if all:
            pass
        elif mac:
            m = networks.norm_mac(mac)
            if not m:
                raise APIError(f"{mac!r} is not a MAC address")
            q += " AND mac=?"
            args.append(m)
        elif ids:
            try:
                ids = [int(i) for i in ids]
            except ValueError:
                raise APIError("alert ids are numbers (see unicli alerts)") from None
            q += f" AND id IN ({','.join('?' * len(ids))})"
            args += ids
        else:
            raise APIError("acknowledge which alerts? ids, a MAC, or all")
        with self.lock:
            before = self.store.query("SELECT count(*) AS n FROM alerts WHERE acked IS NULL")[0]["n"]
            self.store.execute(q, tuple(args))
            after = self.store.query("SELECT count(*) AS n FROM alerts WHERE acked IS NULL")[0]["n"]
        return {"acked": before - after, "open": after}

    def api_alert_config(self, show: bool = False) -> dict:
        """Rules and notifiers. Notifier URLs are masked unless show: the full URL
        (an ntfy topic is what a phone subscribes to) is for anyone who may use
        UniCLI (root and the socket_group), just not printed by default."""
        cfg = alerts.config(self.store)
        notify = []
        for i, n in enumerate(cfg["notify"]):
            e = {"index": i + 1, "type": n["type"], "describe": alerts.describe(n)}
            if show:
                e.update(target=n.get("url") or n.get("path"), subscribe=alerts.subscribe(n))
            notify.append(e)
        return {"rules": cfg["rules"], "kinds": alerts.ALERT_KINDS, "notify": notify,
                "open": self.store.query("SELECT count(*) AS n FROM alerts WHERE acked IS NULL")[0]["n"]}

    def api_alert_rule(self, kind: str, enabled: bool | None = None, random: bool | None = None,  # noqa: A002
                       nets: list | None = None, interval: int | None = None, wired: bool | None = None,
                       wifi: bool | None = None, network: bool | None = None, settle: int | None = None,
                       fix: bool | None = None, cooldown: int | None = None,
                       recovery: bool | None = None, person: bool | None = None,
                       image: bool | None = None) -> dict:
        if kind not in alerts.ALERT_KINDS:
            raise APIError(f"alert kinds: {', '.join(alerts.ALERT_KINDS)}")
        with self.lock:
            cfg = alerts.config(self.store)
            r = cfg["rules"][kind]
            if enabled is not None:
                r["enabled"] = bool(enabled)
            if random is not None:
                if kind != "new-host":
                    raise APIError("--no-random is for new-host")
                r["random"] = bool(random)
            if interval is not None:
                if kind not in (*alerts.DHCP_KINDS, "config-drift"):
                    raise APIError("--interval is for rogue-dhcp, dhcp-down and config-drift")
                if not 5 <= int(interval) <= 1440:
                    raise APIError("the interval is 5 to 1440 minutes")
                r["interval"] = int(interval)
            for opt, val in (("wired", wired), ("wifi", wifi), ("network", network)):
                if val is not None:
                    if kind != "host-moved":
                        raise APIError(f"--{opt} is for host-moved")
                    r[opt] = bool(val)
            if settle is not None:
                if kind != "host-moved":
                    raise APIError("--settle is for host-moved")
                if not 0 <= int(settle) <= 10080:
                    raise APIError("settle is 0 to 10080 minutes")
                r["settle"] = int(settle)
            if recovery is not None:
                if kind != "device-offline":
                    raise APIError("--recovery is for device-offline")
                r["recovery"] = bool(recovery)
            if image is not None:
                if kind != "camera-motion":
                    raise APIError("--image is for camera-motion")
                if image and not snapshot.available():
                    raise APIError("pictures need ffmpeg on the controller (apt install ffmpeg)")
                r["image"] = bool(image)
            if person is not None:
                if kind != "camera-motion":
                    raise APIError("--person is for camera-motion")
                r["person"] = bool(person)
            if cooldown is not None:
                if kind != "camera-motion":
                    raise APIError("--cooldown is for camera-motion")
                if not 0 <= int(cooldown) <= 1440:
                    raise APIError("the cooldown is 0 to 1440 minutes")
                r["cooldown"] = int(cooldown)
            if fix is not None:
                if kind != "config-drift":
                    raise APIError("--fix is for config-drift")
                r["fix"] = bool(fix)
            if nets is not None:
                if kind != "new-host":
                    raise APIError("networks are for new-host")
                known = {str(k) for k in self.networks()}
                bad = [str(n) for n in nets if str(n) not in known and str(n) != "untagged"]
                if bad:
                    raise APIError(f"not site networks: {', '.join(bad)}")
                r["networks"] = ["" if str(n) == "untagged" else str(n) for n in nets] or None
            alerts.save(self.store, cfg)
        self.store.event(None, "alert", f"rule {kind} " + ("on" if r["enabled"] else "off"))
        return {"kind": kind, **r}

    def _caller_is_root(self) -> bool:
        uid = getattr(self.caller, "uid", None)
        return (os.geteuid() == 0) if uid is None else uid == 0

    def api_alert_notify_add(self, type: str, target: str, format: str = "json") -> dict:  # noqa: A002
        if type == "command" and not self._caller_is_root():
            raise APIError("only root may add a command notifier (the service runs it as root)")
        n = alerts.check_notifier(type, target, format)
        with self.lock:
            cfg = alerts.config(self.store)
            if n in cfg["notify"]:
                raise APIError("that notifier is there already")
            cfg["notify"].append(n)
            alerts.save(self.store, cfg)
        self.store.event(None, "alert", f"notifier added: {alerts.describe(n)}")
        return {"index": len(cfg["notify"]), "describe": alerts.describe(n)}

    def api_alert_notify_remove(self, index: int) -> dict:
        with self.lock:
            cfg = alerts.config(self.store)
            if not 1 <= int(index) <= len(cfg["notify"]):
                raise APIError(f"no notifier {index} (see unicli alerts notify)")
            n = cfg["notify"].pop(int(index) - 1)
            alerts.save(self.store, cfg)
        self.store.event(None, "alert", f"notifier removed: {alerts.describe(n)}")
        return {"removed": alerts.describe(n)}

    def api_alert_test(self) -> list[dict]:
        """Send a test alert through every notifier now; reports each result."""
        cfg = alerts.config(self.store)
        if not cfg["notify"]:
            raise APIError("no notifiers; add one with: unicli alerts notify add webhook URL")
        a = {"id": 0, "ts": time.time(), "kind": "test", "mac": None, "message": "test alert from UniCLI",
             "data": {}}
        out = []
        for n in cfg["notify"]:
            try:
                alerts.send(n, a)
                out.append({"notifier": alerts.describe(n), "ok": True, "error": None})
            except Exception as e:  # noqa: BLE001
                out.append({"notifier": alerts.describe(n), "ok": False, "error": str(e)})
        return out

    def api_hosts_new(self, days: float = 7) -> list[dict]:
        """Hosts UniCLI first saw in the last N days (from the history
        state, so also hosts gone again), newest first."""
        since = time.time() - days * 86400
        rows = self.store.query("SELECT * FROM host_state WHERE first_seen>=? ORDER BY first_seen DESC", (since,))
        labels = self.store.get_setting("host_labels") or {}
        return [{**r, "name": labels.get(r["mac"]) or r["name"], "vendor": oui_vendor(r["mac"]),
                 "online": bool(r["online"])} for r in rows]

    def api_discover(self, timeout: float = 4.0) -> list[dict]:
        start = time.time()
        threads = [threading.Thread(target=d.discover, args=(timeout,), daemon=True) for d in self.drivers.values()]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout + 10)
        found = [d for d in self.store.devices() if (d["last_discovered"] or 0) >= start]
        return [self._summary(d) for d in found]

    def api_adopt(self, device: str, username: str | None = None, password: str | None = None,
                  driver: str | None = None, template: str | None = None) -> dict:
        """Adopt by MAC/IP/name. A device not seen yet needs its IP address
        (and the driver, unless it is the default one).  With a template,
        its configuration is applied as soon as the switch has reported its
        ports."""
        if template:
            self._template(template)
        r = self._adopt(device, username, password, driver)
        if r.get("mac"):   # adopting it makes it known (also when adopted by IP, unknown before)
            self.api_alert_ack(mac=r["mac"], kinds=["new-host"])
        if template:
            with self.lock:
                pending = self.store.get_setting("pending_templates") or {}
                pending[r["mac"]] = template
                self.store.set_setting("pending_templates", pending)
            applied = self.apply_pending_template(r["mac"])
            r["template"] = template
            if applied:
                r.update(applied)
        return r

    def _adopt(self, device: str, username: str | None, password: str | None, driver: str | None) -> dict:
        dev = None
        try:
            dev = self.resolve(device)
        except APIError:
            if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", device):
                raise
        if dev and dev["state"] == "adopted":
            raise APIError(f"{dev['mac']} is already adopted")
        if dev:
            drv = self.driver_for(dev)
            if driver and driver != drv.name:
                raise APIError(f"{dev['mac']} is a {drv.title} device")
        else:
            name = driver or drivers.DEFAULT
            if name not in self.drivers:
                raise APIError(f"driver {name!r} is not enabled; enabled: {', '.join(self.drivers)}")
            drv = self.drivers[name]
        return drv.adopt(dev, dev["ip"] if dev else device, username, password)

    # ------------------------------------------------------------------
    # templates (unicli/templates.py)
    # ------------------------------------------------------------------
    def _templates(self) -> dict:
        return self.store.get_setting("templates") or {}

    def _template(self, name: str) -> dict:
        t = self._templates().get(name)
        if t is None:
            raise APIError(f"no template {name!r}; see unicli template list")
        return t

    def _templated(self, dev: dict, tpl: dict) -> tuple[dict, list[str]]:
        """The device's configuration with the template applied, validated."""
        drv = self.driver_for(dev)
        base = self.cfg(dev)
        if "ports" not in base or "vlans" not in drv.caps(dev):
            raise APIError(f"templates are for switches; {dev['name'] or dev['mac']} is a {drv.title} device")
        name = None
        if tpl.get("name"):
            taken = {(d["name"] or "").lower() for d in self.store.devices() if d["mac"] != dev["mac"]}
            name = templates.device_name(tpl["name"], dev["mac"], taken)
        cfg, warnings = templates.merge(base, tpl, name)
        try:
            cfg = drv.validate(cfg, dev)
        except devcfg.ConfigError as e:
            raise APIError(str(e)) from None
        return cfg, warnings

    def apply_pending_template(self, mac: str) -> dict | None:
        """Apply the template a device was adopted with, once it is adopted
        and its ports are known.  Returns what was done, or None to wait."""
        with self.lock:
            pending = self.store.get_setting("pending_templates") or {}
            name = pending.get(mac)
            d = self.store.get_device(mac)
            if not name or not d or d["state"] != "adopted":
                return None
            drv = self.driver_for(d)
            if not drv.ports(d) and drv.role(d) == "switch":
                return None  # wait for the port list
            del pending[mac]
            self.store.set_setting("pending_templates", pending)
            tpl = self._templates().get(name)
            if tpl is None:
                self.store.event(mac, "template", f"template {name!r} no longer exists; not applied")
                return {"template_error": f"template {name!r} no longer exists"}
            try:
                old = devcfg.validate(self.cfg(d))
            except devcfg.ConfigError:
                old = None
            try:
                cfg, warnings = self._templated(d, tpl)
            except APIError as e:
                self.store.event(mac, "template", f"template {name!r} not applied: {e}")
                return {"template_error": str(e)}
            drv.config_changed(d, old, cfg)
            self.store.upsert_device(mac, desired_cfg=json.dumps(cfg), name=cfg.get("name") or d["name"])
            self.store.event(mac, "template", f"template {name!r} applied" +
                             (" (" + "; ".join(warnings) + ")" if warnings else ""))
            self.cond.notify_all()
        drv.changed(mac)
        return {"template_applied": name, "warnings": warnings}

    def initial_config(self, dev: dict, base: dict) -> dict:
        """For drivers that build a first configuration on adoption: that
        configuration with the pending template applied (core lock held)."""
        name = (self.store.get_setting("pending_templates") or {}).get(dev["mac"])
        if not name:
            return base
        self.store.upsert_device(dev["mac"], desired_cfg=json.dumps(base))
        r = self.apply_pending_template(dev["mac"])
        d = self.store.get_device(dev["mac"])
        return json.loads(d["desired_cfg"]) if r and "template_applied" in r else base

    def api_templates(self) -> dict:
        pending = self.store.get_setting("pending_templates") or {}
        out = {}
        for name, t in sorted(self._templates().items()):
            out[name] = {**t, "pending": sorted(m for m, n in pending.items() if n == name)}
        return out

    def api_template_get(self, name: str) -> dict:
        return self._template(name)

    def api_template_set(self, name: str, template: dict) -> dict:
        if not templates.NAME_RE.fullmatch(name or ""):
            raise APIError("template names may contain letters, digits, '.', '_' and '-'")
        try:
            t = templates.check(template)
        except templates.TemplateError as e:
            raise APIError(str(e)) from None
        with self.lock:
            all_ = self._templates()
            all_[name] = t
            self.store.set_setting("templates", all_)
        return {"template": name, **t}

    def api_template_save(self, name: str, device: str, description: str | None = None,
                          name_pattern: str | None = None) -> dict:
        """Make a template from an adopted switch's configuration."""
        d = self.resolve(device)
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        cfg = self.cfg(d)
        if "ports" not in cfg:
            raise APIError("templates are for switches")
        drv = self.driver_for(d)
        try:
            t = templates.from_config(cfg, description or f"from {d['name'] or d['mac']}",
                                      d.get("model_display") or d.get("model"),
                                      drv.template_keys or templates.TOP_KEYS,
                                      drv.template_port_keys or templates.PORT_KEYS)
        except (devcfg.ConfigError, templates.TemplateError) as e:
            raise APIError(str(e)) from None
        if name_pattern:
            t["name"] = name_pattern
        return self.api_template_set(name, t)

    def api_template_remove(self, name: str) -> dict:
        with self.lock:
            all_ = self._templates()
            if name not in all_:
                raise APIError(f"no template {name!r}")
            del all_[name]
            self.store.set_setting("templates", all_)
            pending = self.store.get_setting("pending_templates") or {}
            left = {m: n for m, n in pending.items() if n != name}
            if left != pending:
                self.store.set_setting("pending_templates", left)
        return {"template": name, "removed": True}

    def api_template_apply(self, name: str, device: str, dry_run: bool = False) -> dict:
        """Apply a template to an adopted switch now (dry_run: only show the result)."""
        tpl = self._template(name)
        d = self.resolve(device)
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted; use unicli adopt --template")
        cfg, warnings = self._templated(d, tpl)
        if dry_run:
            return {"mac": d["mac"], "config": cfg, "warnings": warnings}
        r = self.api_set_config(d["mac"], cfg)
        self.store.event(d["mac"], "template", f"template {name!r} applied" +
                         (" (" + "; ".join(warnings) + ")" if warnings else ""))
        return {**r, "template_applied": name, "warnings": warnings}

    def _queue(self, device: str, action: str, need_adopted: bool = True, **args) -> dict:
        d = self.resolve(device)
        if need_adopted and d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        drv = self.driver_for(d)
        if ACTIONS[action] not in drv.caps(d):
            raise APIError(f"{drv.title} devices do not support {action.replace('_', ' ')}")
        ids = [self.store.add_command(d["mac"], cmd) for cmd in drv.expand(d, {"action": action, **args})]
        with self.lock:
            self.cond.notify_all()
        drv.changed(d["mac"])
        return {"mac": d["mac"], "queued": ids[-1] if ids else None}

    def api_locate(self, device: str, on: bool = True) -> dict:
        return self._queue(device, "locate", on=bool(on))

    def api_login(self, device: str) -> dict:
        """A device's own local login, as UniCLI keeps it (logged as an event)."""
        d = self.resolve(device)
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        r = self.driver_for(d).local_login(d)
        with self.lock:
            self.store.event(d["mac"], "login_shown", "its local login was shown")
        return {"mac": d["mac"], **r}

    def api_omada_mode(self, device: str, mode: str) -> dict:
        """Run an Omada access point in controller or standalone mode (see
        unicli/drivers/omada_eap/controlled.py)."""
        d = self.resolve(device)
        drv = self.driver_for(d)
        if drv.name != "omada-eap" or d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not an adopted Omada access point")
        with self.lock:
            r = drv.controlled.set_mode(d, mode)
            self.cond.notify_all()
        drv.changed(d["mac"])
        return r

    def api_omada_radio(self, device: str, band: str, dfs: bool | None = None) -> dict:
        """Radio options of an Omada access point in controller mode."""
        d = self.resolve(device)
        drv = self.driver_for(d)
        if drv.name != "omada-eap" or d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not an adopted Omada access point")
        with self.lock:
            r = drv.controlled.set_radio(d, band, dfs)
            self.cond.notify_all()
        drv.changed(d["mac"])
        return r

    # restarts UniCLI starts itself: no device-offline alert while they run
    EXPECT_DOWN = {"reboot": 600, "upgrade": 1200, "reset": 900}

    def expect_down(self, mac: str, why: str) -> None:
        self._expect_down[mac] = time.time() + self.EXPECT_DOWN[why]

    def api_reboot(self, device: str) -> dict:
        self.expect_down(self.resolve(device)["mac"], "reboot")
        return self._queue(device, "reboot")

    def api_power_cycle(self, device: str, port: int) -> dict:
        return self._queue(device, "power_cycle", port=int(port))

    def api_clear_counters(self, device: str, port: int | None = None) -> dict:
        return self._queue(device, "clear_counters", port=None if port is None else int(port))

    # -- firmware images downloaded by the controller ----------------------
    def api_firmware_config(self, fetch: str | None = None, keep: int | None = None) -> dict:
        """Who downloads a firmware URL: the controller (once, then it serves
        the image to every device; default) or each device itself; and how
        many downloaded images to keep."""
        c = firmware.fetch_config(self.store.get_setting("firmware_fetch"))
        changes = {k: v for k, v in (("fetch", fetch), ("keep", keep)) if v is not None}
        if changes:
            try:
                c = firmware.check_fetch_config({**c, **changes})
            except firmware.FirmwareError as e:
                raise APIError(str(e)) from None
            self.store.set_setting("firmware_fetch", c)
            self.store.event(None, "firmware", "firmware download settings: "
                             + ", ".join(f"{k}={v}" for k, v in changes.items()))
            self._fw_prune(c["keep"])
        return {**c, "cache": self.api_firmware_cache()}

    def api_firmware_cache(self) -> list[dict]:
        """The images the controller downloaded, newest use first."""
        idx = self.store.get_setting("firmware_cache") or {}
        out = []
        for name, e in idx.items():
            if os.path.isfile(os.path.join(self.s.firmware_dir, name)):
                out.append({"name": name, **e})
        return sorted(out, key=lambda e: -e.get("used", 0))

    def _fw_prune(self, keep: int) -> None:
        with self.lock:
            idx = self.store.get_setting("firmware_cache") or {}
            order = sorted(idx, key=lambda n: -idx[n].get("used", 0))
            for name in order[keep:]:
                try:
                    os.unlink(os.path.join(self.s.firmware_dir, name))
                except FileNotFoundError:
                    pass
                idx.pop(name)
            for name in [n for n in idx if not os.path.isfile(os.path.join(self.s.firmware_dir, n))]:
                idx.pop(name)
            self.store.set_setting("firmware_cache", idx)

    def api_firmware_fetch(self, url: str, sha256: str | None = None) -> dict:
        """Download a firmware image into the controller's cache, or reuse
        the copy already there (same SHA-256, or the same URL when no
        SHA-256 is given). Several upgrades of the same image wait for one
        download. Returns the cache entry plus "cached": reused or not."""
        sha256 = (sha256 or "").strip().lower() or None
        if sha256 and not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise APIError("the SHA-256 is 64 hex digits")
        with self.lock:
            lk = self._fw_locks.setdefault(sha256 or url, threading.Lock())
        with lk:
            for e in self.api_firmware_cache():
                if (e["sha256"] == sha256) if sha256 else (e["url"] == url):
                    if os.path.getsize(os.path.join(self.s.firmware_dir, e["name"])) == e["size"]:
                        self._fw_touch(e["name"])
                        return {**e, "cached": True}
            try:
                r = firmware.download(url, self.s.firmware_dir, sha256)
            except firmware.FirmwareError as e:
                raise APIError(str(e)) from None
            now = time.time()
            with self.lock:
                idx = self.store.get_setting("firmware_cache") or {}
                idx[r["name"]] = {"url": url, "sha256": r["sha256"], "md5": r["md5"], "size": r["size"],
                                  "at": now, "used": now}
                self.store.set_setting("firmware_cache", idx)
            self.store.event(None, "firmware", f"downloaded {url} ({r['size'] >> 20} MB, sha256 {r['sha256'][:12]}...)")
            self._fw_prune(firmware.fetch_config(self.store.get_setting("firmware_fetch"))["keep"])
            return {**idx[r["name"]], "name": r["name"], "cached": False}

    def _fw_touch(self, name: str) -> None:
        with self.lock:
            idx = self.store.get_setting("firmware_cache") or {}
            if name in idx:
                idx[name]["used"] = time.time()
                self.store.set_setting("firmware_cache", idx)

    def api_upgrade(self, device: str, url: str | None = None, file: str | None = None,
                    sha256: str | None = None, fetch: str | None = None) -> dict:
        """Firmware upgrade. A local file is served by the controller's HTTP
        server; so is a URL the controller downloads (fetch "controller", the
        default setting: one download for any number of devices). With fetch
        "device" the device downloads the URL itself. The device verifies the
        checksums after downloading."""
        d = self.resolve(device)
        drv = self.driver_for(d)
        if "upgrade" not in drv.caps(d):
            raise APIError(f"{drv.title} devices do not support upgrade")
        if fetch not in (None, "controller", "device"):
            raise APIError("fetch is controller or device")
        fetch = fetch or firmware.fetch_config(self.store.get_setting("firmware_fetch"))["fetch"]
        args: dict = {}
        res: dict = {}
        if url and not file and fetch == "controller":
            e = self.api_firmware_fetch(url, sha256)
            args.update(md5sum=e["md5"], sha256sum=e["sha256"])
            res = {"fetched": "cached" if e["cached"] else "downloaded", "image": e["name"], "source": url}
            self.store.event(d["mac"], "upgrade", f"firmware upgrade requested: {url} "
                             f"(served by the controller as {e['name']})")
            url = f"http://{self.s.resolved_inform_host()}:{self.s.inform_port}/firmware/{e['name']}"
            self.expect_down(d["mac"], "upgrade")
            return {**self._queue(device, "upgrade", url=url, **args), **res}
        if file:
            os.makedirs(self.s.firmware_dir, exist_ok=True)
            name = os.path.basename(file)
            dest = os.path.join(self.s.firmware_dir, name)
            shutil.copyfile(file, dest)
            md5, sha = hashlib.md5(), hashlib.sha256()
            with open(dest, "rb") as f:
                while chunk := f.read(1 << 20):
                    md5.update(chunk)
                    sha.update(chunk)
            if sha256 and sha256.lower() != sha.hexdigest():
                raise APIError(f"{name}: sha256 mismatch (file is {sha.hexdigest()})")
            args.update(md5sum=md5.hexdigest(), sha256sum=sha.hexdigest())
            url = f"http://{self.s.resolved_inform_host()}:{self.s.inform_port}/firmware/{name}"
        elif sha256:
            args["sha256sum"] = sha256.lower()
        if not url:
            raise APIError("give a firmware URL or file")
        self.store.event(d["mac"], "upgrade", f"firmware upgrade requested: {url}")
        self.expect_down(d["mac"], "upgrade")
        return self._queue(device, "upgrade", url=url, **args)

    def api_forget(self, device: str, reset: bool = True) -> dict:
        d = self.resolve(device)
        with self.lock:
            pending = self.store.get_setting("pending_templates") or {}
            if pending.pop(d["mac"], None):
                self.store.set_setting("pending_templates", pending)
        drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
        if reset and d["state"] == "adopted" and drv and "reset" in drv.caps(d):
            self.expect_down(d["mac"], "reset")
            r = self._queue(device, "reset")
            if not self.store.get_device(d["mac"]):  # a push driver reset and removed it already
                return {"mac": d["mac"], "removed": True, "reset": True}
            return r
        with self.lock:
            self.store.delete_device(d["mac"])
            self.store.event(d["mac"], "forgotten", "removed from controller")
        return {"mac": d["mac"], "removed": True}

    def api_get_config(self, device: str) -> dict:
        return self.cfg(self.resolve(device))

    # -- cameras (unicli/drivers/tapo) ------------------------------------------
    def _tapo(self):
        drv = self.drivers.get("tapo")
        if not drv:
            raise APIError("the tapo driver is not enabled (drivers in the config file)")
        return drv

    def api_camera_onboard(self, ssid: str, netns: str = "unicli-wifi", camera: str | None = None,
                           iface: str | None = None, name: str | None = None, rtsp_user: str = "tapoadmin") -> dict:
        """Cloud-free setup of a factory-fresh Tapo camera: a Wi-Fi card in
        netns joins its setup network, UniCLI sets it up and sends it to the
        site network SSID ssid, then adopts it. Root only (it runs Wi-Fi
        tools in a network namespace)."""
        if not self._caller_is_root():
            raise APIError("only root may set up cameras (it drives a Wi-Fi card)")
        steps: list[str] = []
        try:
            r = self._tapo().onboard(netns, ssid, camera, iface, name, rtsp_user, progress=steps.append)
        except APIError as e:
            raise APIError(f"{e}" + (f" (after: {steps[-1]})" if steps else "")) from None
        return {**r, "steps": steps}

    def api_camera_adopt_onboarded(self, mac: str, ip: str | None = None) -> dict:
        """Adopt a camera UniCLI set up whose address was not found in time."""
        m = networks.norm_mac(mac)
        if not m:
            raise APIError(f"{mac!r} is not a MAC address")
        if not ip:
            ip = next((h.get("ip") for h in self.api_hosts(max_age=3600)["hosts"] if h["mac"] == m), None)
            if not ip:
                raise APIError(f"{m} has no known address yet; give it: --ip ADDR")
        return self._tapo().adopt_onboarded(m, ip)

    def _kvm(self, device: str):
        d = self.resolve(device)
        drv = self.driver_for(d)
        if drv.name != "glkvm" or d["state"] != "adopted":
            raise APIError(f"{d['name'] or d['mac']} is not an adopted KVM")
        return d, drv

    def api_kvm(self, device: str) -> dict:
        """A KVM's status: HDMI capture, the USB link to the computer, ATX
        power (with the board), virtual media, health."""
        d, drv = self._kvm(device)
        return {**drv.info(d), "mac": d["mac"], "name": d["name"], "ip": d["ip"], "online": self.is_online(d),
                "model": d["model_display"] or d["model"], "version": d["version"]}

    def api_kvm_snapshot(self, device: str) -> dict:
        """A screenshot of the computer the KVM is connected to (base64 JPEG)."""
        d, drv = self._kvm(device)
        import base64
        return {"mac": d["mac"], "ts": time.time(), "jpeg": base64.b64encode(drv.snapshot(d)).decode()}

    def api_kvm_power(self, device: str, action: str) -> dict:
        """ATX power of the computer through the KVM's ATX board: on, off,
        force-off or reset."""
        d, drv = self._kvm(device)
        return {"mac": d["mac"], **drv.power(d, action)}

    def api_kvm_media(self, device: str, image: str | None = None, cdrom: bool = True) -> dict:
        """Virtual media: connect an image on the KVM to the computer (as a
        CD-ROM, or a flash drive with cdrom false), or eject with no image."""
        d, drv = self._kvm(device)
        return {"mac": d["mac"], **drv.media(d, image or None, bool(cdrom))}

    def api_kvm_jiggler(self, device: str, on: bool) -> dict:
        """Turn the KVM's mouse jiggler on or off."""
        d, drv = self._kvm(device)
        return {"mac": d["mac"], **drv.jiggler(d, bool(on))}

    def _camera(self, device: str):
        d = self.resolve(device)
        drv = self.driver_for(d)
        if drv.name != "tapo":
            raise APIError(f"{d['name'] or d['mac']} is not a camera")
        return d, drv

    def api_camera_clips(self, device: str, start: float | None = None, end: float | None = None) -> dict:
        """Recordings on the camera's SD card between two Unix times (default:
        the last 24 hours), and the days that have any."""
        d, drv = self._camera(device)
        end = int(end or time.time())
        start = int(start if start is not None else end - 86400)
        if start >= end or end - start > 31 * 86400:
            raise APIError("give a period of up to 31 days")
        saved = self._clip_downloads(d["mac"])
        clips = [{**c, "downloaded": saved.get(str(c["start"]))} for c in drv.clips(d, start, end)]
        return {"mac": d["mac"], "start": start, "end": end, "clips": clips,
                "days": drv.recording_days(d), "sd_card": drv.sd(drv.raw(d))}

    def _clip_downloads(self, mac: str, add: tuple | None = None, drop: str | None = None) -> dict:
        """The recordings of a camera downloaded so far: {start: file}, only those
        whose file is still there; add (start, file) records one, drop forgets one."""
        key = f"camera_downloads:{mac}"
        with self._clip_lock:
            had = self.store.get_setting(key) or {}
            now = {k: f for k, f in had.items() if os.path.exists(f) and k != drop}
            if add:
                now[str(add[0])] = add[1]
            if now != had:
                self.store.set_setting(key, now)
        return now

    def api_camera_download(self, device: str, start: float, end: float, dir: str, track: bool = True) -> dict:
        """Download a recording from the camera's SD card into the directory dir
        (root only): NAME-YYYYMMDD-HHMMSS.ts (video and the camera's audio) and .wav
        (the audio, which players do not take from the .ts). A user who is not root
        (the socket_group) may save only into a directory they own. track=false:
        a passing copy (the web interface's), not recorded as the recording's
        downloaded copy."""
        owner = self._caller_owner()
        d, drv = self._camera(device)
        start, end = int(start), int(end)
        if not 0 < end - start <= 6 * 3600:
            raise APIError("give a recording of up to 6 hours")
        if not os.path.isabs(dir) or not os.path.isdir(dir):
            raise APIError(f"{dir}: not a directory (give an absolute path)")
        return {"mac": d["mac"], **self._camera_save(d, drv, start, end, dir, owner=owner, track=track)}

    def api_camera_picture(self, device: str, start: float, end: float) -> dict:
        """The picture a motion alert sends for a recording (base64 JPEG): its
        busiest moment in the first seconds. Needs ffmpeg."""
        d, drv = self._camera(device)
        start, end = int(start), int(end)
        if not 0 < end - start <= 6 * 3600:
            raise APIError("give a recording of up to 6 hours")
        if not snapshot.available():
            raise APIError("pictures need ffmpeg on the controller (apt install ffmpeg)")
        import base64
        with self._cam_locks.setdefault(d["mac"], threading.Lock()):
            j = drv.picture(d, start, end)
        return {"mac": d["mac"], "start": start, "jpeg": base64.b64encode(j).decode()}

    def _caller_owner(self) -> int | None:
        """None for root (anywhere), else the caller's uid: files only in what they own."""
        if self._caller_is_root():
            return None
        uid = getattr(self.caller, "uid", None)
        if uid is None or uid < 0:
            raise APIError("could not tell who is asking")
        return uid

    def _camera_save(self, d: dict, drv, start: int, end: int, dir: str, why: str = "downloaded",
                     owner: int | None = None, track: bool = True) -> dict:
        base = os.path.join(dir, f"{camwatch.safe_name(d)}-{time.strftime('%Y%m%d-%H%M%S', time.localtime(start))}")
        with self._cam_locks.setdefault(d["mac"], threading.Lock()):
            r = drv.download(d, start, end, base, owner=owner)
        if track:
            self._clip_downloads(d["mac"], (start, r["file"]))
        self.store.event(d["mac"], "camera", f"recording of {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(start))}"
                         f" ({end - start} s) {why} to {r['file']}")
        return r

    @staticmethod
    def _clip_files_remove(f: str, owner: int | None = None) -> list[str]:
        """Delete a saved recording: its .ts and the .wav beside it; with owner (a
        uid), only from a directory that user owns."""
        top = os.path.dirname(f)
        try:
            d = safedir.open_dir(top, owner)
        except APIError:
            if owner is None and not os.path.isdir(top):
                return []          # gone with its directory
            raise
        removed = []
        try:
            for p in (f, f[:-3] + ".wav" if f.endswith(".ts") else None):
                if p and safedir.exists(os.path.basename(p), d):
                    try:
                        os.unlink(os.path.basename(p), dir_fd=d)
                    except OSError as e:
                        raise APIError(f"{p}: {e.strerror}") from None
                    removed.append(p)
        finally:
            os.close(d)
        return removed

    def api_camera_delete_download(self, device: str, start: float) -> dict:
        """Delete the downloaded copy of a recording (root only): the .ts and its
        .wav, only files UniCLI saved. The recording on the camera stays. A user who
        is not root may delete only copies in a directory they own."""
        owner = self._caller_owner()
        d, _ = self._camera(device)
        k = str(int(start))
        f = self._clip_downloads(d["mac"]).get(k)
        if not f:
            raise APIError("that recording has no downloaded copy (or it is gone already)")
        removed = self._clip_files_remove(f, owner)
        self._clip_downloads(d["mac"], drop=k)
        self.store.event(d["mac"], "camera", f"downloaded recording deleted: {f}")
        return {"mac": d["mac"], "removed": removed}

    def api_camera_sd(self, device: str, format: bool = False) -> dict:
        """The SD card; with format (root only): erase and format it."""
        d, drv = self._camera(device)
        if not format:
            return {"mac": d["mac"], "sd_card": drv.sd(drv.raw(d))}
        if not self._caller_is_root():
            raise APIError("only root may format a camera's SD card")
        return {"mac": d["mac"], "sd_card": drv.format_sd(d), "formatted": True}

    def api_camera_rtsp(self, device: str, user: str | None = None, rotate: bool = False) -> dict:
        """The camera's RTSP/ONVIF URLs and account (root only: it shows the
        password). With user or rotate: change the account (applied at once)."""
        if not self._caller_is_root():
            raise APIError("only root may see or change camera stream passwords")
        d = self.resolve(device)
        drv = self.driver_for(d)
        if drv.name != "tapo":
            raise APIError(f"{d['name'] or d['mac']} is not a camera")
        if user or rotate:
            drv.rtsp_credentials(d["mac"], user=user, rotate=rotate)
            self.store.event(d["mac"], "config", "RTSP account " + ("password changed" if rotate else f"user {user}"))
            drv.changed(d["mac"])
        v = drv.vault(d["mac"])
        if not v.get("rtsp_password"):
            raise APIError("UniCLI has no RTSP account for this camera yet (unicli camera rtsp DEVICE --rotate)")
        from urllib.parse import quote
        cred = f"{quote(v['rtsp_user'], safe='')}:{quote(v['rtsp_password'], safe='')}"
        return {"mac": d["mac"], "username": v["rtsp_user"], "password": v["rtsp_password"],
                "enabled": bool(self.cfg(d).get("rtsp", True)),
                "urls": {"high": f"rtsp://{cred}@{d['ip']}:554/stream1", "low": f"rtsp://{cred}@{d['ip']}:554/stream2"},
                "onvif": f"http://{d['ip']}:2020/onvif/device_service"}

    def api_rename(self, device: str, name: str) -> dict:
        """Rename an adopted device: its name in UniCLI, and on devices that
        take one (UniFi, RTLPlayground) its hostname."""
        d = self.resolve(device)
        name = (name or "").strip()
        if not name or len(name) > 64 or not name.isprintable():
            raise APIError("a name is 1 to 64 printable characters")
        if re.fullmatch(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|\d+\.\d+\.\d+\.\d+", name):
            raise APIError("a name can't look like a MAC or IP address (those find devices too)")
        for o in self.store.devices():
            if o["mac"] != d["mac"] and (o.get("name") or "").lower() == name.lower():
                raise APIError(f"{o['mac']} is already called {o['name']}")
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted: adopt it first")
        old = d.get("name") or d["mac"]
        cfg = dict(self.cfg(d))
        cfg["name"] = name
        r = self.api_set_config(d["mac"], cfg)
        self.store.event(d["mac"], "config", f"renamed {old} -> {name}")
        return {**r, "old": old, "name": name}

    def api_set_config(self, device: str, config: dict) -> dict:
        d = self.resolve(device)
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        drv = self.driver_for(d)
        try:
            cfg = drv.validate(config, d)
        except devcfg.ConfigError as e:
            raise APIError(str(e)) from None
        try:
            old = devcfg.validate(self.cfg(d))
        except devcfg.ConfigError:
            old = None
        with self.lock:
            drv.config_changed(d, old, cfg)
            self.store.upsert_device(d["mac"], desired_cfg=json.dumps(cfg))
            if cfg.get("name"):
                self.store.upsert_device(d["mac"], name=cfg["name"])
            self.store.event(d["mac"], "config", "configuration changed")
            self.cond.notify_all()
        drv.changed(d["mac"])
        d = self.store.get_device(d["mac"])
        return {"mac": d["mac"], "cfgversion": self.desired_version(d)}

    def api_set_port(self, device: str, port: int, changes: dict) -> dict:
        d = self.resolve(device)
        cfg = self.cfg(d)
        p = cfg.get("ports", {}).get(str(port))
        if p is None:
            raise APIError(f"device has no port {port}")
        for k, v in changes.items():
            if k not in ("name", "enabled", "poe", "native_vlan", "tagged", "isolation", "speed", "dot1x"):
                raise APIError(f"unknown port setting {k}")
            if k == "poe" and p.get("poe") is None and v is not None:
                raise APIError(f"port {port} is not PoE capable")
            p[k] = v
        return self.api_set_config(device, cfg)

    def api_set_vlan(self, device: str, vlan: int, name: str | None = None, remove: bool = False) -> dict:
        d = self.resolve(device)
        cfg = self.cfg(d)
        key = str(int(vlan))
        if remove:
            if key not in cfg["vlans"]:
                raise APIError(f"VLAN {vlan} is not defined")
            if int(vlan) == int(cfg.get("management_vlan", 1)):
                raise APIError("cannot remove the management VLAN")
            for pidx, p in cfg["ports"].items():
                if p.get("native_vlan") == int(vlan):
                    raise APIError(f"VLAN {vlan} is the native VLAN of port {pidx}")
                if isinstance(p.get("tagged"), list) and int(vlan) in p["tagged"]:
                    p["tagged"].remove(int(vlan))
            del cfg["vlans"][key]
        else:
            cfg["vlans"].setdefault(key, {})
            if name:
                cfg["vlans"][key]["name"] = name
        return self.api_set_config(device, cfg)

    SECTIONS = ("network", "lags", "mirror", "dot1x", "acl")

    def api_set_section(self, device: str, section: str, value) -> dict:
        """Replace one optional section (network, lags, mirror, dot1x, acl)."""
        if section not in self.SECTIONS:
            raise APIError(f"unknown section {section}; one of {', '.join(self.SECTIONS)}")
        d = self.resolve(device)
        cfg = self.cfg(d)
        cfg[section] = value
        return self.api_set_config(device, cfg)

    def api_get_section(self, device: str, section: str):
        if section not in self.SECTIONS:
            raise APIError(f"unknown section {section}")
        d = self.resolve(device)
        try:
            return devcfg.validate(self.cfg(d)).get(section)
        except devcfg.ConfigError as e:
            raise APIError(str(e)) from None

    def api_set(self, device: str, key: str, value) -> dict:
        """Set a top-level or dotted config key, e.g. stp.priority=4096."""
        d = self.resolve(device)
        cfg = self.cfg(d)
        parts = key.split(".")
        if len(parts) == 1 and parts[0] not in cfg:  # a key newer than the stored configuration
            default = self.driver_for(d).default_config(d)
            if parts[0] in default:
                cfg[parts[0]] = default[parts[0]]
        cur = cfg
        for part in parts[:-1]:
            if not isinstance(cur.get(part), dict):
                raise APIError(f"no such setting: {key}")
            cur = cur[part]
        if parts[-1] not in cur and parts[-1] not in ("syslog",) + self.SECTIONS:
            raise APIError(f"no such setting: {key}")
        cur[parts[-1]] = value
        return self.api_set_config(device, cfg)

    def api_provision(self, device: str) -> dict:
        d = self.resolve(device)
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        drv = self.driver_for(d)
        with self.lock:
            drv.provision(d)
            self.cond.notify_all()
        drv.changed(d["mac"])
        return {"mac": d["mac"], "cfgversion": self.desired_version(d)}

    def api_stats(self, device: str, port: int | None = None, since: float = 3600) -> dict:
        d = self.resolve(device)
        t0 = time.time() - since
        dev_rows = self.store.query("SELECT * FROM device_stats WHERE mac=? AND ts>=? ORDER BY ts", (d["mac"], t0))
        if port is None:
            prow = self.store.query("SELECT * FROM port_stats WHERE mac=? AND ts>=? ORDER BY port, ts", (d["mac"], t0))
        else:
            prow = self.store.query("SELECT * FROM port_stats WHERE mac=? AND port=? AND ts>=? ORDER BY ts",
                                    (d["mac"], int(port), t0))
        return {"mac": d["mac"], "device": dev_rows, "ports": prow}

    def api_events(self, limit: int = 50, device: str | None = None) -> list[dict]:
        mac = self.resolve(device)["mac"] if device else None
        return self.store.events(limit, mac)

    def api_ssh_creds(self, username: str | None = None, password: str | None = None) -> dict:
        c = self.device_creds()
        if (username or password) and self.site:
            raise APIError("the device SSH login is derived from the site key; it changes only with the key")
        if username or password:
            if password is not None and len(password) < 8:
                raise APIError("password must be at least 8 characters")
            c = {"username": username or c["username"], "password": password or c["password"]}
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", c["username"]):
                raise APIError("invalid username")
            c["hash"] = sshutil.sha512_crypt(c["password"])
            self.store.set_setting("device_ssh", c)
            self.store.event(None, "config", "device SSH credentials changed")
            with self.lock:
                self.cond.notify_all()
            for d in self.store.devices():
                drv = self.drivers.get(d.get("driver") or drivers.DEFAULT)
                if d["state"] == "adopted" and drv and "ssh_login" in drv.caps(d):
                    drv.changed(d["mac"])
        return {"username": c["username"], "password": c["password"]}

    def api_kick(self, device: str) -> dict:
        """Ask a device to catch up now (best effort)."""
        d = self.resolve(device)
        return {"mac": d["mac"], "kicked": self.driver_for(d).kick(d)}

    def _synced(self, mac: str) -> tuple[bool, str]:
        d = self.store.get_device(mac)
        if d is None:
            return True, "removed"
        if d["state"] != "adopted":
            return False, d["state"]
        if self.store.pending_commands(mac):
            return False, "commands pending"
        return self.driver_for(d).sync_status(d)

    def api_wait(self, device: str, timeout: float = 60, inform_after: float | None = None,
                 kick: bool = False) -> dict:
        """Block until the device has everything it is owed (or fresh status
        arrives, when inform_after is given)."""
        d = self.resolve(device)
        mac = d["mac"]
        end = time.time() + timeout
        next_kick = time.time() + 2
        with self.lock:
            while True:
                if inform_after is not None:
                    cur = self.store.get_device(mac)
                    ok = bool(cur and (cur["last_seen"] or 0) > inform_after)
                    why = "fresh inform" if ok else "waiting for inform"
                else:
                    ok, why = self._synced(mac)
                    if why.startswith("rejected"):
                        return {"mac": mac, "ok": False, "status": why}
                if ok:
                    return {"mac": mac, "ok": True, "status": why}
                left = end - time.time()
                if left <= 0:
                    return {"mac": mac, "ok": False, "status": why}
                if kick and time.time() >= next_kick:
                    next_kick = time.time() + 15
                    threading.Thread(target=self.api_kick, args=(mac,), daemon=True).start()
                self.cond.wait(min(left, 1.0))
