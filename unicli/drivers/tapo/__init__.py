"""TP-Link Tapo cameras (C125, C2xx, ...) through their local API, without
the TP-Link cloud.

Setup (unicli camera onboard): a factory-fresh camera opens its own Wi-Fi
network (Tapo_Cam_XXXX). A Wi-Fi card in an isolated network namespace joins
it, and UniCLI creates the RTSP/ONVIF account, sets a random admin password
of its own, and sends the camera to a site network's SSID; the camera is
then found on the LAN and adopted. Nothing is bound to a TP-Link account.

Managed afterwards: LED, privacy mode (lens mask), motion detection, time
zone, the RTSP/ONVIF account (on/off, its password) and reboot; status from
the camera (model, firmware, Wi-Fi signal). The camera's certificate is
pinned at adoption. unicli camera rtsp CAM shows the stream URLs (root).

Only firmware with the "encrypt_type 3" local login works (see client.py).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import time

from ...errors import APIError
from ..base import PushDriver
from .client import SETUP_HOST, Tapo, TapoAuthError, TapoError

SECRET_KEY = "tapo:{}"          # setting: {"rtsp_user", "rtsp_password", "cert"}
CFG_KEYS = {"name": str, "led": bool, "privacy": bool, "motion": bool, "rtsp": bool, "timezone": (str, type(None))}
RTSP_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}$")


def _mac(s: str) -> str:
    return (s or "").strip().lower().replace("-", ":")


def _on(v) -> bool | None:
    return None if v is None else str(v).lower() in ("on", "1", "true")


def _find(d, key):
    """The first value of key anywhere in a nested answer."""
    if isinstance(d, dict):
        if key in d:
            return d[key]
        for v in d.values():
            r = _find(v, key)
            if r is not None:
                return r
    elif isinstance(d, list):
        for v in d:
            r = _find(v, key)
            if r is not None:
                return r
    return None


def utc_offset(zone: str) -> str:
    """'America/Chicago' -> 'UTC-06:00' (now)."""
    from zoneinfo import ZoneInfo
    off = datetime.datetime.now(ZoneInfo(zone)).utcoffset() or datetime.timedelta()
    mins = int(off.total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    return f"UTC{sign}{abs(mins) // 60:02d}:{abs(mins) % 60:02d}"


def host_zone() -> str | None:
    try:
        return os.path.realpath("/etc/localtime").split("/zoneinfo/", 1)[1]
    except (OSError, IndexError):
        return None


class TapoDriver(PushDriver):
    name = "tapo"
    title = "Tapo camera"
    site_role = None            # not part of the site networks: a client of them
    kind = "camera"
    capabilities = frozenset({"reboot"})
    template_keys = ("led", "privacy", "motion", "rtsp", "timezone")
    poll_interval = 60
    default_login = ("admin", "")

    def __init__(self, ctl):
        super().__init__(ctl)
        self._clients: dict = {}

    # -- secrets and connection ---------------------------------------------------
    def vault(self, mac: str) -> dict:
        return self.store.get_setting(SECRET_KEY.format(mac)) or {}

    def set_vault(self, mac: str, **kw) -> dict:
        s = {**self.vault(mac), **kw}
        self.store.set_setting(SECRET_KEY.format(mac), s)
        return s

    def connect(self, host: str, password: str, pin: str | None = None) -> Tapo:
        return Tapo(host, password, pin=pin)

    def client(self, dev: dict) -> Tapo:
        key = (dev["ip"], dev["adopt_pass"], self.vault(dev["mac"]).get("cert"))
        c = self._clients.get(dev["mac"])
        if c is None or c[0] != key:
            c = (key, self.connect(*key))
            self._clients[dev["mac"]] = c
        return c[1]

    def local_login(self, dev: dict) -> dict:
        return {"username": "admin", "password": dev.get("adopt_pass") or "",
                "note": "the camera's local API login (random, set by UniCLI at setup)"}

    def firmware_check(self, dev: dict, fresh: bool = False) -> dict | None:
        return {"latest": None, "available": None, "url": None,
                "note": "Tapo cameras look for firmware through the TP-Link cloud; UniCLI does not ask it"}

    # -- status -------------------------------------------------------------------
    def poll(self, dev: dict) -> tuple[dict, dict]:
        try:
            raw = self.client(dev).read()
        except TapoError as e:
            raise APIError(str(e)) from None
        bi = _find(raw.get("info"), "basic_info") or {}
        return raw, {"version": bi.get("sw_version")}

    @staticmethod
    def state(raw: dict) -> dict:
        """The managed settings as the camera reports them (None: unknown)."""
        tz = _find(raw.get("timezone"), "basic") or {}
        third = _find(raw.get("third_account"), "third_account") or {}
        return {"led": _on(_find(raw.get("led"), "enabled")),
                "privacy": _on(_find(raw.get("lens_mask"), "enabled")),
                "motion": _on(_find(raw.get("motion"), "enabled")),
                "rtsp": _on(third.get("enabled")) if "enabled" in third else (True if third.get("username") else None),
                "rtsp_user": third.get("username"),
                "timezone": tz.get("zone_id")}

    def info(self, dev: dict) -> dict:
        raw = self.raw(dev)
        bi = _find(raw.get("info"), "basic_info") or {}
        conn = raw.get("connection") or {}
        return {"hostname": bi.get("device_alias") or dev.get("name"), "hardware": bi.get("hw_version"),
                "model": bi.get("device_model"), "ssid": _find(conn, "ssid"), "signal": _find(conn, "rssiValue")
                or _find(conn, "rssi"), "link": _find(conn, "link_type")}

    def ports(self, dev: dict) -> list[dict]:
        return []

    def macs(self, dev: dict) -> dict:
        return {dev["mac"]: None}

    def backup(self, dev: dict) -> list[tuple[str, bytes]]:
        raw = {k: v for k, v in self.raw(dev).items() if k != "third_account"}
        return [("settings.json", json.dumps(raw, indent=2, sort_keys=True).encode())]

    # -- configuration --------------------------------------------------------------
    def default_config(self, dev: dict) -> dict:
        st = self.state(self.raw(dev))
        return {"name": dev.get("name") or "camera", "led": st["led"] if st["led"] is not None else True,
                "privacy": bool(st["privacy"]), "motion": st["motion"] if st["motion"] is not None else True,
                "rtsp": True, "timezone": host_zone()}

    def validate(self, cfg: dict, dev: dict) -> dict:
        if not isinstance(cfg, dict):
            raise APIError("a camera configuration is a JSON object")
        bad = set(cfg) - set(CFG_KEYS)
        if bad:
            raise APIError(f"camera settings are {', '.join(CFG_KEYS)}; not {', '.join(sorted(bad))}")
        out = {**self.default_config(dev), **cfg}
        for k, t in CFG_KEYS.items():
            if not isinstance(out[k], t):
                raise APIError(f"{k}: expected {'on/off' if t is bool else 'text'}")
        if out["timezone"]:
            try:
                utc_offset(out["timezone"])
            except Exception:  # noqa: BLE001
                raise APIError(f"timezone: {out['timezone']!r} is not a time zone (e.g. America/Chicago)") from None
        return out

    def desired_version(self, dev: dict) -> str | None:
        cfg = self.validate(self.ctl.cfg(dev), dev)
        s = self.vault(dev["mac"])
        doc = {**cfg, "rtsp_cred": hashlib.sha256(f"{s.get('rtsp_user')}:{s.get('rtsp_password')}".encode())
               .hexdigest()[:12] if cfg["rtsp"] else None}
        return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()[:16]

    def _differences(self, raw: dict, cfg: dict) -> list[str]:
        st, out = self.state(raw), []
        for k, what in (("led", "status LED"), ("privacy", "privacy mode"), ("motion", "motion detection"),
                        ("rtsp", "RTSP/ONVIF account")):
            if st[k] is not None and st[k] != cfg[k]:
                out.append(f"{what} {'on' if st[k] else 'off'} (UniCLI: {'on' if cfg[k] else 'off'})")
        if cfg["timezone"] and st["timezone"] and st["timezone"] != cfg["timezone"]:
            out.append(f"time zone {st['timezone']} (UniCLI: {cfg['timezone']})")
        return out

    def drift(self, dev: dict) -> list[str] | None:
        raw = self.raw(dev)
        if not raw:
            return None
        cfg = self.validate(self.ctl.cfg(dev), dev)
        user = self.vault(dev["mac"]).get("rtsp_user")
        diffs = self._differences(raw, cfg)
        st = self.state(raw)
        if cfg["rtsp"] and user and st["rtsp_user"] and st["rtsp_user"] != user:
            diffs.append(f"RTSP user {st['rtsp_user']} (UniCLI: {user})")
        return diffs

    def apply(self, dev: dict) -> None:
        cfg = self.validate(self.ctl.cfg(dev), dev)
        c = self.client(dev)
        try:
            st = self.state(c.read())
            reqs = []
            if st["led"] != cfg["led"]:
                reqs.append({"method": "setLedStatus",
                             "params": {"led": {"config": {"enabled": "on" if cfg["led"] else "off"}}}})
            if st["privacy"] != cfg["privacy"]:
                reqs.append({"method": "setLensMaskConfig", "params": {"lens_mask": {"lens_mask_info": {
                    "enabled": "on" if cfg["privacy"] else "off"}}}})
            if st["motion"] != cfg["motion"]:
                reqs.append({"method": "setDetectionConfig", "params": {"motion_detection": {"motion_det": {
                    "enabled": "on" if cfg["motion"] else "off"}}}})
            if cfg["timezone"] and st["timezone"] != cfg["timezone"]:
                reqs.append({"method": "setTimezone", "params": {"system": {"basic": {
                    "timing_mode": "ntp", "timezone": utc_offset(cfg["timezone"]), "zone_id": cfg["timezone"]}}}})
            bad = [f"{r.get('method')}: error {r.get('error_code')}" for r in (c.multi(reqs) if reqs else [])
                   if r.get("error_code", 0) != 0]
            s = self.vault(dev["mac"])
            if cfg["rtsp"]:
                if not s.get("rtsp_password") or s.get("rtsp_applied") != self._cred_id(s) or not st["rtsp"]:
                    s = self.rtsp_credentials(dev["mac"])
                    c.set_third_account(s["rtsp_user"], s["rtsp_password"])
                    self.set_vault(dev["mac"], rtsp_applied=self._cred_id(s))
            elif st["rtsp"]:
                c.set_third_account(s.get("rtsp_user") or "tapoadmin", "", enabled=False)
        except TapoError as e:
            raise APIError(str(e)) from None
        if bad:
            raise APIError("; ".join(bad))

    @staticmethod
    def _cred_id(s: dict) -> str:
        return hashlib.sha256(f"{s.get('rtsp_user')}:{s.get('rtsp_password')}".encode()).hexdigest()[:12]

    def rtsp_credentials(self, mac: str, user: str | None = None, rotate: bool = False) -> dict:
        s = self.vault(mac)
        if user and not RTSP_USER_RE.match(user):
            raise APIError("the RTSP user is 1-32 letters, digits, . _ -")
        if rotate or not s.get("rtsp_password") or (user and user != s.get("rtsp_user")):
            s = self.set_vault(mac, rtsp_user=user or s.get("rtsp_user") or "tapoadmin",
                                 rtsp_password=secrets.token_urlsafe(12).replace("-", "x").replace("_", "y"))
        return s

    def expand(self, dev: dict, cmd: dict) -> list[dict]:
        if cmd["action"] != "reboot":
            raise APIError(f"{self.title}s do not support {cmd['action']}")
        try:
            self.client(dev).call("rebootDevice", {"system": {"reboot": "null"}})
        except TapoError as e:
            raise APIError(str(e)) from None
        self.store.event(dev["mac"], "command", "reboot")
        return []

    # -- adoption -------------------------------------------------------------------
    def adopt(self, dev, host, username, password, readopt: bool = False) -> dict:
        if not host:
            raise APIError("give the camera's address")
        if not password:
            raise APIError("give the camera's admin password (--password); a camera set up by "
                           "unicli camera onboard is adopted by it")
        c = self.connect(host, password)
        try:
            if not c.password_ok():
                raise APIError(f"{host}: that is not the camera's admin password (checked against its confirm "
                               "hash; nothing was sent, so no failed login)")
            raw = c.read()
        except TapoError as e:
            raise APIError(str(e)) from None
        bi = _find(raw.get("info"), "basic_info") or {}
        mac = _mac(bi.get("mac", ""))
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise APIError(f"{host} did not report its MAC address")
        model = bi.get("device_model") or "Tapo camera"
        with self.ctl.lock:
            cur = self.store.get_device(mac)
            if cur and cur["state"] == "adopted" and not (readopt and cur.get("driver") == self.name):
                raise APIError(f"{mac} is already adopted")
            name = (cur or {}).get("name") or bi.get("device_alias") or f"{model}-{mac[-5:].replace(':', '')}"
            self.store.upsert_device(mac, driver=self.name, state="adopted", ip=host, adopted_at=time.time(),
                                     model=model, model_display=f"Tapo {model}", version=bi.get("sw_version"),
                                     name=name, adopt_user="admin", adopt_pass=password,
                                     last_inform=json.dumps(raw), last_seen=time.time(), cfgversion=None,
                                     provision_error=None, desired_cfg=None)
            self.set_vault(mac, cert=c.cert)
            dev = self.store.get_device(mac)
            st = self.state(raw)
            cfg = {**self.default_config(dev), "rtsp": True}
            self.store.upsert_device(mac, desired_cfg=json.dumps(cfg))
            if st["rtsp_user"] and not self.vault(mac).get("rtsp_user"):
                self.set_vault(mac, rtsp_user=st["rtsp_user"])
            self.store.event(mac, "adopted", f"Tapo {model} at {host} (hardware {bi.get('hw_version')}, firmware "
                                             f"{bi.get('sw_version')}); certificate pinned")
            self.ctl.cond.notify_all()
        self.changed(mac)
        return {"mac": mac, "note": "its LED, privacy and motion settings were imported; the RTSP account is "
                                    "UniCLI's (unicli camera rtsp)"}

    # -- cloud-free setup over Wi-Fi ------------------------------------------------
    def _ns(self, ns: str, *cmd, check=True, timeout=30, input_=None) -> subprocess.CompletedProcess:
        r = subprocess.run(["ip", "netns", "exec", ns, *cmd], capture_output=True, text=True, timeout=timeout,
                           input=input_)
        if check and r.returncode:
            raise APIError(f"{' '.join(cmd[:2])}: {(r.stderr or r.stdout).strip()[:200]}")
        return r

    def _iface(self, ns: str, iface: str | None) -> str:
        out = self._ns(ns, "iw", "dev").stdout
        ifs = re.findall(r"Interface (\S+)", out)
        if iface:
            if iface not in ifs:
                raise APIError(f"no Wi-Fi interface {iface} in netns {ns} (there: {', '.join(ifs) or 'none'})")
            return iface
        if not ifs:
            raise APIError(f"netns {ns} has no Wi-Fi interface")
        return ifs[0]

    def setup_networks(self, ns: str, iface: str) -> list[str]:
        """Tapo setup networks (Tapo_Cam_XXXX) the namespace's card can hear."""
        self._ns(ns, "ip", "link", "set", iface, "up", check=False)
        out = ""
        for _ in range(3):
            r = self._ns(ns, "iw", "dev", iface, "scan", check=False, timeout=40)
            if r.returncode == 0:
                out = r.stdout
                break
            time.sleep(2)   # busy: try again
        return sorted(set(re.findall(r"SSID: (Tapo_Cam_\w+)", out)))

    def onboard(self, ns: str = "unicli-wifi", ssid: str | None = None, camera_ssid: str | None = None,
                iface: str | None = None, name: str | None = None, rtsp_user: str = "tapoadmin",
                wait: float = 240, progress=None) -> dict:
        say = progress or (lambda text: None)
        if not RTSP_USER_RE.match(rtsp_user):
            raise APIError("the RTSP user is 1-32 letters, digits, . _ -")
        target = None
        for vid, n in self.ctl.networks().items():
            for s in n.get("ssids") or []:
                if s["name"] == ssid:
                    target = (vid, s)
        if not target:
            raise APIError(f"no site network has the SSID {ssid!r} (unicli site list)")
        vid, s = target
        if not s.get("passphrase") or s.get("security", "wpa2") not in ("wpa2", "wpa2/wpa3"):
            raise APIError(f"{ssid}: the camera needs a WPA2-Personal SSID with a passphrase UniCLI knows")
        if "2g" not in (s.get("bands") or []):
            raise APIError(f"{ssid}: Tapo cameras use 2.4 GHz; the SSID is not on 2.4 GHz")
        iface = self._iface(ns, iface)
        found = self.setup_networks(ns, iface)
        if camera_ssid:
            if camera_ssid not in found:
                raise APIError(f"{camera_ssid} is not on the air (heard: {', '.join(found) or 'no Tapo setup network'})")
        elif len(found) != 1:
            raise APIError("no Tapo setup network on the air: reset the camera (hold its reset button ~5 s, "
                           "until it chimes) and try again" if not found else
                           f"several cameras in setup mode ({', '.join(found)}): pick one with --camera")
        else:
            camera_ssid = found[0]
        say(f"joining {camera_ssid} from netns {ns} ({iface})")
        admin_pw = secrets.token_urlsafe(18)
        rtsp_pw = secrets.token_urlsafe(12).replace("-", "x").replace("_", "y")
        ctrl = f"/run/unicli-tapo-{ns}"
        conf = f"/run/unicli-tapo-{ns}.conf"
        pid = f"/run/unicli-tapo-{ns}.pid"
        with open(os.open(conf, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            f.write(f'ctrl_interface={ctrl}\nnetwork={{\n  ssid="{camera_ssid}"\n  key_mgmt=NONE\n  scan_ssid=1\n}}\n')
        result = None
        try:
            self._ns(ns, "ip", "addr", "flush", "dev", iface, check=False)
            self._ns(ns, "wpa_supplicant", "-B", "-q", "-i", iface, "-c", conf, "-P", pid)
            for _ in range(30):
                time.sleep(1)
                st = self._ns(ns, "wpa_cli", "-p", ctrl, "-i", iface, "status", check=False).stdout
                if "wpa_state=COMPLETED" in st:
                    break
            else:
                raise APIError(f"could not join {camera_ssid}")
            self._ns(ns, "ip", "addr", "add", "192.168.191.100/24", "dev", iface)
            say(f"on {camera_ssid}; setting the camera up (cloud-free)")
            pkg = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
            plan = json.dumps({"host": SETUP_HOST, "admin_password": admin_pw, "rtsp_user": rtsp_user,
                               "rtsp_password": rtsp_pw, "ssid": ssid, "psk": s["passphrase"]})
            r = self._ns(ns, sys.executable, "-I", "-c",
                         f"import sys; sys.path.insert(0, {pkg!r}); from unicli.drivers.tapo.onboard import main; "
                         "main()", check=False, timeout=180, input_=plan)
            for line in r.stdout.splitlines():
                try:
                    m = json.loads(line)
                except ValueError:
                    continue
                if m.get("error"):
                    raise APIError(f"camera setup: {m['error']}")
                if m.get("step"):
                    say(f"  {m['step']}: {m.get('detail') or m.get('device')}")
                if m.get("done"):
                    result = m
            if not result:
                raise APIError(f"camera setup failed: {(r.stderr or r.stdout).strip()[-300:]}")
        finally:
            try:
                with open(pid) as f:
                    os.kill(int(f.read().strip()), 15)
            except (OSError, ValueError):
                pass
            for p in (conf, pid):
                try:
                    os.unlink(p)
                except OSError:
                    pass
            self._ns(ns, "ip", "addr", "flush", "dev", iface, check=False)
        mac = _mac(result["device"].get("mac", ""))
        # keep what was set before the camera is found: a failure below leaves it recoverable
        self.set_vault(mac, rtsp_user=rtsp_user, rtsp_password=rtsp_pw, admin_password=admin_pw)
        self.store.event(mac, "camera", f"cloud-free setup done over {camera_ssid}; joining {ssid}")
        say(f"the camera ({mac}) is joining {ssid}; looking for it on the network (up to {int(wait)} s)")
        end = time.time() + wait
        ip = None
        while time.time() < end and not ip:
            time.sleep(10)
            try:
                hosts = self.ctl.api_hosts(max_age=600)["hosts"]
            except Exception:  # noqa: BLE001
                hosts = []
            ip = next((h.get("ip") for h in hosts if h["mac"] == mac and h.get("ip")), None)
        if not ip:
            raise APIError(f"the camera {mac} was set up but has not shown up on {ssid} yet; when it has an "
                           f"address: unicli camera adopt-onboarded {mac}")
        self.set_vault(mac, rtsp_applied=self._cred_id(self.vault(mac)))   # set during setup
        r = self.adopt_onboarded(mac, ip)
        if name:
            self.ctl.api_rename(mac, name)
        say(f"adopted at {ip}")
        return {**r, "ip": ip, "device": result["device"]}

    def adopt_onboarded(self, mac: str, ip: str) -> dict:
        s = self.vault(mac)
        if not s.get("admin_password"):
            raise APIError(f"UniCLI did not set {mac} up (no admin password kept for it)")
        r = self.adopt(None, ip, "admin", s["admin_password"], readopt=True)   # set up again: same camera
        self.set_vault(mac, admin_password=None)   # now in the device record
        return r
