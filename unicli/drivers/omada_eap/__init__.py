"""TP-Link Omada access points in standalone mode (tested: EAP670 on
firmware 1.0.9 to 1.3.13): the access point part of the site networks.

For every SSID listed in a site network the driver makes sure the SSID
exists on the bands asked for and is on the network's VLAN.  SSIDs it
creates are removed again when they leave the site networks; SSIDs that
already existed are only moved back off the VLAN.  Other SSIDs and every
other setting are left alone.

WPA-Enterprise SSIDs use the first authentication and the first
accounting server of their RADIUS profile: the firmware has room for one
of each.  Its "WPA3-Enterprise" is 802.1X with management frame
protection optional -- WPA3-Enterprise transition mode, which UniCLI calls
wpa2/wpa3-enterprise; there is no WPA3-only enterprise mode, and in
standalone mode no VLANs assigned by RADIUS.

Changing SSIDs makes the access point restart its radios: every Wi-Fi
client reconnects (a few seconds).

An access point can instead be run in controller mode (controlled.py):
UniCLI adopts it as TP-Link's controller would and sends it its whole
configuration, which brings WPA3-Enterprise-only, RADIUS-assigned VLANs
and RADIUS MAC authentication.
"""

from __future__ import annotations

import hashlib
import json
import re
import time

from ...errors import APIError
from ...radius import ENTERPRISE
from ..base import PushDriver, port_status
from .client import EAPClient, EAPError
from .controlled import Controlled

BAND = {"2g": 0, "5g": 1}
BAND_NAME = {0: "2g", 1: "5g"}
SECRET_FIELDS = ("psk_key", "wpa_key", "acct_key")


def _mac(s: str) -> str:
    return s.replace("-", ":").lower()


def _uptime(s: str | None) -> int | None:
    m = re.match(r"(\d+) days? (\d+):(\d+):(\d+)", s or "")
    if not m:
        return None
    d, h, mi, se = (int(x) for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + se


def _redact(rows: list[dict]) -> list[dict]:
    return [{k: ("(set)" if k in SECRET_FIELDS and v else v) for k, v in r.items()} for r in rows]


class OmadaEAPDriver(PushDriver):
    name = "omada-eap"
    title = "Omada access point"
    site_role = "ap"
    capabilities = frozenset({"locate", "reboot", "upgrade"})
    default_login = ("admin", "admin")
    poll_interval = 30

    def __init__(self, ctl):
        super().__init__(ctl)
        self._clients: dict[str, EAPClient] = {}
        self.controlled = Controlled(self)

    def start(self) -> list[str]:
        return self.controlled.start()

    def caps(self, dev: dict) -> frozenset[str]:
        return self.capabilities   # standalone over the web interface, controlled over ECSP

    def connect(self, host: str, username: str, password: str):
        return EAPClient(host, username, password)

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
        if self.controlled.is_controlled(dev):
            sess = self.controlled.session(dev["mac"])
            if sess is None or not sess.negotiation:
                raise APIError("controller mode, not connected: the configuration it gets can't be rendered")
            cfg = self.controlled.config(dev, sess.negotiation)
            return [("controller-config.json", json.dumps(cfg, indent=2, sort_keys=True).encode())]
        c = self.client(dev)
        try:
            snap = {"device": c.device(), "radios": {str(r): v for r, v in c.radios().items()},
                    "ssids": {str(r): c.ssids(r) for r in (0, 1)}}
        except Exception as e:  # noqa: BLE001
            raise APIError(f"settings: {e}") from None
        return [("settings.json", json.dumps(snap, indent=2, sort_keys=True).encode())]

    def stop(self) -> None:
        self.controlled.stop()
        for _, c in self._clients.values():
            c.logout()

    # ------------------------------------------------------------------
    # adoption and status
    # ------------------------------------------------------------------
    def adopt(self, dev, host, username, password) -> dict:
        if not host:
            raise APIError("give the access point's address")
        username = username or self.default_login[0]
        password = password or self.default_login[1]
        c = self.connect(host, username, password)
        try:
            info = c.device()
        except EAPError as e:
            raise APIError(f"{host}: {e}") from None
        finally:
            c.logout()
        mac = _mac(info.get("mac", ""))
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise APIError(f"{host} did not report its MAC address")
        with self.ctl.lock:
            cur = self.store.get_device(mac)
            if cur and cur["state"] == "adopted":
                raise APIError(f"{mac} is already adopted")
            self.store.upsert_device(mac, driver=self.name, state="adopted", ip=host, adopted_at=time.time(),
                                     model=info.get("deviceModel"), model_display=info.get("deviceModel"),
                                     version=info.get("firmwareVersion"), name=info.get("deviceName"),
                                     adopt_user=username, adopt_pass=password, desired_cfg=None,
                                     cfgversion=None, provision_error=None)
            self.store.event(mac, "adopted", f"{info.get('deviceModel')} at {host} (standalone mode)")
            self.ctl.cond.notify_all()
        self.changed(mac)
        return {"mac": mac}

    def poll(self, dev: dict) -> tuple[dict, dict]:
        if self.controlled.is_controlled(dev):
            return self.controlled.poll(dev)
        c = self.client(dev)
        info = c.device()
        raw = {
            "device": info,
            "radios": {str(r): v for r, v in c.radios().items()},
            "ssids": {str(r): _redact(c.ssids(r)) for r in (0, 1)},
            "vlans": c.load("wireless.vlan"),
            "clients": c.clients(),
            "lan": c.read("status.traffic.lan"),
        }
        return raw, {"version": info.get("firmwareVersion"), "model": info.get("deviceModel"),
                     "model_display": info.get("deviceModel"), "hostname": info.get("deviceName")}

    def info(self, dev: dict) -> dict:
        raw = self.raw(dev)
        if "ecsp" in raw:
            return self.controlled.info(raw)
        d = raw.get("device", {})
        vl = {(v["ssidname"], v["band"]): v["vlan_id"] if v.get("vlan") else None for v in raw.get("vlans", [])}
        ssids: dict[str, dict] = {}
        for r, rows in raw.get("ssids", {}).items():
            for s in rows:
                e = ssids.setdefault(s["ssidname"], {"name": s["ssidname"], "bands": [], "vlan": None,
                                                     "hidden": not s.get("ssidbcast")})
                e["bands"].append(BAND_NAME.get(int(r), r))
                e["vlan"] = vl.get((s["ssidname"], int(r))) or e["vlan"]
        radios = {BAND_NAME.get(int(r), r): {"enabled": v.get("status") == "on", "channel": v.get("channel") or "auto",
                                             "tx_power": v.get("txpower")} for r, v in raw.get("radios", {}).items()}
        return {"hostname": d.get("deviceName"), "uptime": _uptime(d.get("uptime")), "cpu": d.get("cpu"),
                "mem": d.get("memory"), "netmask": d.get("subnetMask"), "ssids": list(ssids.values()),
                "radios": radios, "wifi_clients": len(raw.get("clients", []))}

    def ports(self, dev: dict) -> list[dict]:
        raw = self.raw(dev)
        if "ecsp" in raw:
            return []
        out = []
        lan = raw.get("lan", {})
        for i, p in enumerate(raw.get("device", {}).get("lan_port_list", []), 1):
            st = p.get("status", "")
            m = re.match(r"(\d+)Mbps - (FD|HD)", st)
            out.append(port_status(port=i, name=p.get("name"), enabled=True, up=bool(m),
                                   speed=int(m.group(1)) if m else 0, full_duplex=bool(m and m.group(2) == "FD"),
                                   uplink=True, **({k: lan.get(k) for k in (
                                       "rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors",
                                       "tx_errors", "rx_dropped", "tx_dropped")} if i == 1 else {})))
        return out

    def clients(self, dev: dict, ports: list[dict]) -> list[dict]:
        raw = self.raw(dev)
        if "ecsp" in raw:
            return self.controlled.clients(raw)
        vl = {(v["ssidname"], v["band"]): v["vlan_id"] if v.get("vlan") else 0 for v in raw.get("vlans", [])}
        return [{"mac": _mac(c["MAC"]), "ip": c.get("IP") or None, "port": None,   # 0 = untagged
                 "vlan": vl.get((c.get("SSID"), c.get("Radio"))), "ssid": c.get("SSID") or None}
                for c in raw.get("clients", []) if c.get("MAC")]

    # ------------------------------------------------------------------
    # configuration: the SSIDs of the site networks
    # ------------------------------------------------------------------
    def local_login(self, dev: dict) -> dict:
        if self.controlled.is_controlled(dev):
            user, pw = self.controlled.account(dev["mac"])
            return {"username": user, "password": pw,
                    "note": "the login UniCLI gave it in controller mode (it takes effect on adoption)"}
        return super().local_login(dev)

    def default_config(self, dev: dict) -> dict:
        return {"name": dev.get("name") or "ap"}

    def validate(self, cfg: dict, dev: dict) -> dict:
        if not isinstance(cfg, dict) or set(cfg) - {"name"}:
            raise APIError("access point configuration has only a name; SSIDs come from the site networks")
        return {"name": str(cfg.get("name") or "")}

    SERVE_KEY = "eap_site_networks:{}"

    def site_networks(self, dev: dict) -> bool | list[int]:
        v = self.store.get_setting(self.SERVE_KEY.format(dev["mac"]))
        return False if v is None else v

    def set_site_networks(self, dev: dict, value: bool | list[int]) -> None:
        self.store.set_setting(self.SERVE_KEY.format(dev["mac"]), value)

    def _plan(self, dev: dict) -> dict[tuple[str, int], dict]:
        plan = {}
        for vid, n in self.served_networks(dev).items():
            for s in n["ssids"]:
                radius = None
                if s.get("radius") and s.get("security", "wpa2") in ENTERPRISE:
                    p = self.ctl.radius_profile(s["radius"], dev)
                    if not p:
                        continue  # profile gone: network_state says so
                    radius = {"auth": p["auth"][0], "acct": (p.get("acct") or [None])[0]}
                for b in s["bands"]:
                    plan[(s["name"], BAND[b])] = {"vid": int(vid), "passphrase": s.get("passphrase"),
                                                  "hidden": s.get("hidden", False),
                                                  "security": s.get("security", "wpa2"),
                                                  "guest": bool(n.get("guest")), "radius": radius}
        return plan

    # wpa_version of an enterprise SSID: 2 WPA2, 3 WPA/WPA2, 4 "WPA3"
    # (802.1X, PMF optional: WPA3-Enterprise transition mode)
    WPA_VERSION = {"wpa2-enterprise": 2, "wpa2/wpa3-enterprise": 4, "wpa3-enterprise": 4}

    @classmethod
    def _enterprise(cls, want: dict) -> dict:
        """The row fields of a WPA-Enterprise SSID."""
        auth, acct = want["radius"]["auth"], want["radius"]["acct"]
        out = {"securityMode": 2, "wpa_version": cls.WPA_VERSION[want["security"]], "wpa_cipher": 3,
               "server": auth["ip"], "port": auth["port"], "wpa_key": auth["secret"],
               "acct_enable": 1 if acct else 0}
        if acct:
            out.update(acct_server=acct["ip"], acct_port=acct["port"], acct_key=acct["secret"],
                       acct_update_enable=1, acct_update_interval=600)
        return out

    @classmethod
    def _enterprise_changes(cls, cur: dict, want: dict) -> dict:
        new = cls._enterprise(want)
        if want["security"] == "wpa2-enterprise" and int(cur.get("wpa_version") or 0) == 3:
            new["wpa_version"] = 3  # WPA/WPA2 still serves WPA2 clients: left alone
        if not new["acct_enable"]:
            for k in ("acct_server", "acct_port", "acct_key", "acct_update_enable", "acct_update_interval"):
                new.pop(k, None)
        return {k: v for k, v in new.items() if str(cur.get(k)) != str(v)}

    @staticmethod
    def _security_changes(cur: dict, want: dict) -> dict:
        """psk_version: 2 WPA2, 3 WPA/WPA2, 4 WPA2/WPA3 (AES only).  The
        firmware has no WPA3-only personal mode.  A wpa2 SSID that is not
        in transition mode is left as it is (WPA/WPA2 still serves WPA2)."""
        have = int(cur.get("psk_version") or 0)
        if want["security"] == "wpa2/wpa3" and have != 4:
            return {"psk_version": 4, "psk_cipher": 3}
        if want["security"] == "wpa2" and have == 4:
            return {"psk_version": 2}
        return {}

    def desired_version(self, dev: dict) -> str | None:
        plan = {f"{k[0]}@{k[1]}": {**v, "passphrase": hashlib.sha256((v["passphrase"] or "").encode()).hexdigest()}
                for k, v in sorted(self._plan(dev).items())}
        if self.controlled.is_controlled(dev):
            plan["mode"] = "controller"
            if self.controlled.radio_settings(dev["mac"]):
                plan["radios"] = self.controlled.radio_settings(dev["mac"])
        return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()[:16]

    def _owned(self, mac: str) -> dict:
        return self.store.get_setting(f"eap_owned:{mac}") or {"created": [], "moved": []}

    def apply(self, dev: dict) -> None:
        if self.controlled.is_controlled(dev):
            return self.controlled.apply(dev)
        c = self.client(dev)
        mac = dev["mac"]
        plan = self._plan(dev)
        owned = self._owned(mac)
        created = {tuple(x) for x in owned["created"]}
        moved = {tuple(x) for x in owned["moved"]}
        guested = {tuple(x) for x in owned.get("guest", [])}
        rows = {r: c.ssids(r) for r in (0, 1)}
        # 1. SSIDs: create missing ones, update passphrase/visibility
        for (name, radio), want in sorted(plan.items()):
            cur = next((s for s in rows[radio] if s["ssidname"] == name), None)
            bcast = 0 if want["hidden"] else 1
            if cur is None and want["radius"]:
                row = {"ssidname": name, "ssidbcast": bcast, "guest": 1 if want["guest"] else 0,
                       "psk_version": 2, **self._enterprise(want)}
                created.add((name, radio))
                self.store.set_setting(f"eap_owned:{mac}", {"created": sorted(created), "moved": sorted(moved),
                                                         "guest": sorted(guested)})
                c.ssid_insert(radio, row)
            elif cur is None:
                if not want["passphrase"]:
                    raise EAPError(f"SSID {name!r} does not exist on the {BAND_NAME[radio]} band; "
                                   "give a passphrase to create it")
                tmpl = next((r for r in rows[radio] if int(r.get("securityMode", 0)) == 3), {})
                row = {"ssidname": name, "ssidbcast": bcast, "guest": 1 if want["guest"] else 0,
                       "securityMode": 3, "psk_key": want["passphrase"], "psk_version": tmpl.get("psk_version", 2),
                       "psk_cipher": tmpl.get("psk_cipher", 3), "psk_key_update": 0}
                row.update(self._security_changes(row, want))
                # ours from the moment it is sent: the AP may accept it and
                # still time out the answer while it restarts its radios
                created.add((name, radio))
                self.store.set_setting(f"eap_owned:{mac}", {"created": sorted(created), "moved": sorted(moved),
                                                         "guest": sorted(guested)})
                c.ssid_insert(radio, row)
            else:
                changes = {}
                if want["radius"]:
                    changes.update(self._enterprise_changes(cur, want))
                elif int(cur.get("securityMode") or 0) != 3:
                    # back from enterprise (or open) to WPA-Personal
                    if not want["passphrase"]:
                        raise EAPError(f"SSID {name!r} ({BAND_NAME[radio]}) is not WPA-Personal; "
                                       "give a passphrase to change it")
                    changes.update(securityMode=3, psk_key=want["passphrase"], psk_version=2, psk_cipher=3)
                    changes.update(self._security_changes({"psk_version": 2}, want))
                else:
                    if want["passphrase"] and cur.get("psk_key") != want["passphrase"]:
                        changes["psk_key"] = want["passphrase"]
                    changes.update(self._security_changes(cur, want))
                if int(cur.get("ssidbcast", 1)) != bcast:
                    changes["ssidbcast"] = bcast
                # guest: on for guest networks; turned off again only where
                # UniCLI created the SSID or turned it on
                if want["guest"] and int(cur.get("guest") or 0) != 1:
                    changes["guest"] = 1
                    guested.add((name, radio))
                elif not want["guest"] and int(cur.get("guest") or 0) == 1 and \
                        ((name, radio) in created or (name, radio) in guested):
                    changes["guest"] = 0
                    guested.discard((name, radio))
                if changes:
                    idx = rows[radio].index(cur)
                    c.ssid_update(radio, cur, {**cur, **changes}, idx)
                if (name, radio) not in created:
                    moved.add((name, radio))
        # 2. SSIDs created by unicli that left the site networks
        for (name, radio) in sorted(created - set(plan)):
            now = c.ssids(radio)
            cur = next((s for s in now if s["ssidname"] == name), None)
            if cur is not None:
                c.ssid_remove(radio, cur["key"], now.index(cur))
            created.discard((name, radio))
        self.store.set_setting(f"eap_owned:{mac}", {"created": sorted(created), "moved": sorted(moved),
                                                         "guest": sorted(guested)})
        # 3. VLANs, all SSIDs in one request (as the VLAN page does)
        vlans = c.load("wireless.vlan")
        new, changed = [], False
        for v in vlans:
            key = (v["ssidname"], v["band"])
            vlan, vid = int(v.get("vlan") or 0), int(v.get("vlan_id") or 0)
            if key in plan:
                vlan, vid = (0, 0) if plan[key]["vid"] == 0 else (1, plan[key]["vid"])
            elif key in moved:
                vlan, vid = 0, 0
            if (vlan, vid) != (int(v.get("vlan") or 0), int(v.get("vlan_id") or 0)):
                changed = True
            new.append((v["ssidname"], v["band"], vlan, vid))
        if changed:
            c.call("wireless.vlan", operation="save", ssidName="\n".join(x[0] for x in new),
                   band="\n".join(str(x[1]) for x in new), vlan="\n".join(str(x[2]) for x in new),
                   vlan_id="\n".join(str(x[3]) for x in new))
        moved = {k for k in moved if k in plan}
        self.store.set_setting(f"eap_owned:{mac}", {"created": sorted(created), "moved": sorted(moved),
                                                         "guest": sorted(guested)})
        # 4. read back
        vlans = {(v["ssidname"], v["band"]): v for v in c.load("wireless.vlan")}
        for key, want in plan.items():
            v = vlans.get(key)
            if want["vid"] == 0:
                if not v or v.get("vlan"):
                    raise EAPError(f"SSID {key[0]} ({BAND_NAME[key[1]]}) is still on a VLAN after saving")
                continue
            if not v or not v.get("vlan") or int(v.get("vlan_id") or 0) != want["vid"]:
                raise EAPError(f"SSID {key[0]} ({BAND_NAME[key[1]]}) is not on VLAN {want['vid']} after saving")

    # ------------------------------------------------------------------
    # commands and status
    # ------------------------------------------------------------------
    def drift(self, dev: dict) -> list[str] | None:
        from ...networks import label
        nets = self.ctl.networks()
        return [f"{label(vid)}: {detail}" for vid, (st, detail) in sorted(self.network_state(dev, nets).items(),
                                                                          key=lambda kv: int(kv[0]))
                if st not in ("ok", "n/a")]

    def network_state(self, dev: dict, nets: dict) -> dict[str, tuple[str, str]]:
        skip = {vid: ("n/a", "this access point does not serve this network (unicli serve)")
                for vid in nets if not self.serves(dev, vid)}
        nets = {vid: n for vid, n in nets.items() if vid not in skip}
        return {**skip, **self._network_state(dev, nets)}

    def _network_state(self, dev: dict, nets: dict) -> dict[str, tuple[str, str]]:
        if self.controlled.is_controlled(dev):
            return self.controlled.network_state(dev, nets)
        raw = self.raw(dev)
        vlans = {(v["ssidname"], v["band"]): v for v in raw.get("vlans", [])}
        rows = {(r.get("ssidname"), int(radio)): r for radio, rs in (raw.get("ssids") or {}).items() for r in rs}
        out = {}
        for vid, n in nets.items():
            if not n["ssids"]:
                out[vid] = ("n/a", "no SSIDs on this network")
                continue
            bad, good = [], []
            for s in n["ssids"]:
                sec = s.get("security", "wpa2")
                prof = self.ctl.radius_profile(s["radius"], dev) if s.get("radius") else None
                if s.get("radius") and not prof:
                    bad.append(f"{s['name']}: no RADIUS profile {s['radius']!r}")
                    continue
                if s.get("mac_auth"):
                    bad.append(f"{s['name']}: the EAP firmware in standalone mode has no RADIUS MAC authentication")
                if sec not in ENTERPRISE:
                    prof = None  # a profile for MAC authentication only
                if sec == "wpa3-enterprise":
                    bad.append(f"{s['name']}: the EAP firmware has no WPA3-Enterprise-only mode "
                               "(its WPA3-Enterprise leaves PMF optional: use wpa2/wpa3-enterprise)")
                if s.get("radius") and s.get("radius_vlan", "off") != "off":
                    bad.append(f"{s['name']}: the EAP firmware in standalone mode cannot take VLANs from RADIUS")
                if sec == "wpa3":
                    bad.append(f"{s['name']}: the EAP firmware has no WPA3-only mode (use wpa2/wpa3)")
                if s.get("isolation") and not n.get("guest"):
                    bad.append(f"{s['name']}: the EAP firmware has no per-SSID isolation (a guest network has it)")
                for b in s["bands"]:
                    row = rows.get((s["name"], BAND[b]))
                    if row is not None and prof:
                        auth = prof["auth"][0]
                        if int(row.get("securityMode") or 0) != 2 or \
                                int(row.get("wpa_version") or 0) not in ((2, 3) if sec == "wpa2-enterprise" else (4,)):
                            bad.append(f"{s['name']} ({b}) not in {sec} mode")
                        elif (row.get("server"), int(row.get("port") or 0)) != (auth["ip"], auth["port"]):
                            bad.append(f"{s['name']} ({b}) uses RADIUS server {row.get('server')}:{row.get('port')}")
                    elif row is not None and int(row.get("securityMode") or 0) != 3:
                        bad.append(f"{s['name']} ({b}) not WPA-Personal")
                    if row is not None and not prof and sec == "wpa2/wpa3" and int(row.get("psk_version") or 0) != 4:
                        bad.append(f"{s['name']} ({b}) not in WPA2/WPA3 mode")
                    if row is not None and n.get("guest") and int(row.get("guest") or 0) != 1:
                        bad.append(f"{s['name']} ({b}) not a guest network")
                    v = vlans.get((s["name"], BAND[b]))
                    if v is None:
                        bad.append(f"{s['name']} ({b}) missing")
                    elif vid == "0" and not v.get("vlan"):
                        good.append(f"{s['name']} ({b})")
                    elif not v.get("vlan") or int(v.get("vlan_id") or 0) != int(vid):
                        bad.append(f"{s['name']} ({b}) on VLAN {v.get('vlan_id') if v.get('vlan') else 'none'}")
                    else:
                        good.append(f"{s['name']} ({b})")
            out[vid] = ("pending", "; ".join(bad)) if bad else ("ok", ", ".join(good))
        return out

    MAX_IMAGE = 128 << 20

    def _image(self, cmd: dict) -> tuple[bytes, str]:
        """The firmware image of an upgrade command: a file UniCLI serves
        itself (unicli upgrade --file) or one downloaded from the URL; its
        SHA-256 is checked when given."""
        import hashlib as _h
        import os
        import urllib.parse
        import urllib.request
        url = cmd.get("url") or ""
        name = os.path.basename(urllib.parse.urlparse(url).path) or "firmware.bin"
        local = os.path.join(self.ctl.s.firmware_dir, name)
        if "/firmware/" in url and os.path.isfile(local) and url.endswith("/firmware/" + name):
            with open(local, "rb") as f:
                data = f.read(self.MAX_IMAGE + 1)
        else:
            if not url.startswith(("https://", "http://")):
                raise APIError("give a firmware file or an http(s) URL")
            try:
                with urllib.request.urlopen(url, timeout=120) as r:
                    data = r.read(self.MAX_IMAGE + 1)
            except OSError as e:
                raise APIError(f"firmware download: {e}") from None
        if len(data) > self.MAX_IMAGE or len(data) < 1 << 20:
            raise APIError(f"{name}: {len(data)} bytes does not look like an EAP firmware image")
        if not name.lower().endswith(".bin"):
            raise APIError(f"{name}: the access point takes the .bin file from TP-Link's firmware zip")
        want = cmd.get("sha256sum")
        if want and _h.sha256(data).hexdigest() != want.lower():
            raise APIError(f"{name}: SHA-256 mismatch")
        return data, name

    def expand(self, dev: dict, cmd: dict) -> list[dict]:
        # commands are carried out at once; nothing is queued
        a = cmd["action"]
        if self.controlled.is_controlled(dev):
            what = self.controlled.command(dev, cmd)
            self.store.event(dev["mac"], "command", what)
            return []
        try:
            if a == "locate":
                self.client(dev).locate(cmd.get("on", True))
                what = f"locate {'on' if cmd.get('on', True) else 'off'}"
            elif a == "reboot":
                self.client(dev).reboot()
                what = "reboot"
            elif a == "upgrade":
                data, name = self._image(cmd)
                self.client(dev).firmware_upgrade(data, name)
                what = (f"firmware {name} ({len(data) >> 20} MB) accepted; the access point writes it and "
                        f"reboots (3-5 minutes)")
            else:
                raise APIError(f"{self.title} devices do not support {a}")
        except EAPError as e:
            raise APIError(str(e)) from None
        self.store.event(dev["mac"], "command", what)
        return []
