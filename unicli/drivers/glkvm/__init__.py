"""GL.iNet KVMs (Comet GL-RM1 and relatives) through their local API.

The firmware is PiKVM's kvmd with GL.iNet additions, served over HTTPS by
nginx. Every request carries the login in kvmd's X-KVMD-User/X-KVMD-Passwd
headers, so UniCLI never opens a session: someone using the KVM's own page
is not disturbed. The KVM's (self-signed) certificate is pinned at adoption.

Status: model and firmware, CPU, memory and temperature, the HDMI capture
(signal, resolution, viewers), the USB link to the computer (keyboard and
mouse), the ATX power board if one is fitted, and the virtual media images.
Actions: a screenshot of the computer's screen, ATX power (with the board),
reboot. Firmware: UniCLI asks the KVM whether GL.iNet has a newer one; the
upgrade itself is done on the KVM's page.
"""
from __future__ import annotations

import hashlib
import http.client
import json
import re
import ssl
import time
import urllib.parse

from ...errors import APIError
from ..base import PushDriver

SECRET_KEY = "glkvm:{}"           # setting: {"cert": sha256 of the pinned certificate}
MODELS = {"RM1": "Comet (GL-RM1)", "RM1PE": "Comet PoE (GL-RM1PE)", "RM10": "Comet Pro (GL-RM10)",
          "RM10RC": "Comet Pro (GL-RM10RC)"}
ATX_BUTTONS = {"on": "power", "off": "power", "force-off": "power_long", "reset": "reset"}


class KVMError(Exception):
    pass


class KVMAuthError(KVMError):
    pass


class KVMUnavailable(KVMError):
    """503: e.g. a screenshot with no HDMI signal."""


class KVM:
    """A GL.iNet KVM's HTTPS API (kvmd), authenticated per request."""

    def __init__(self, host: str, password: str, user: str = "admin", pin: str | None = None,
                 port: int = 443, timeout: float = 15):
        self.host, self.port, self.user, self.password = host, port, user, password
        self.pin, self.timeout = pin, timeout
        self.cert: str | None = None       # sha256 of the certificate seen last

    def _conn(self, timeout: float) -> http.client.HTTPSConnection:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE    # self-signed: pinned below instead
        c = http.client.HTTPSConnection(self.host, self.port, context=ctx, timeout=timeout)
        try:
            c.connect()
        except (OSError, ssl.SSLError) as e:
            c.close()
            raise KVMError(f"{self.host}: {e}") from None
        der = c.sock.getpeercert(binary_form=True) or b""
        self.cert = hashlib.sha256(der).hexdigest()
        if self.pin and self.cert != self.pin:
            c.close()
            raise KVMError(f"{self.host}: the KVM's certificate changed since adoption (another device, or the KVM "
                           "was reset); adopt it again if that is expected")
        return c

    def request(self, method: str, path: str, params: dict | None = None, timeout: float | None = None,
                binary: bool = False):
        if params:
            path += "?" + urllib.parse.urlencode(params)
        c = self._conn(timeout or self.timeout)
        try:
            c.request(method, path, headers={"X-KVMD-User": self.user, "X-KVMD-Passwd": self.password,
                                             "Accept": "application/json"})
            r = c.getresponse()
            body = r.read()
            ctype = r.getheader("Content-Type") or ""
        except (OSError, http.client.HTTPException) as e:
            raise KVMError(f"{self.host}: {e}") from None
        finally:
            c.close()
        if r.status in (401, 403):
            raise KVMAuthError(f"{self.host}: the KVM refused the login")
        if binary and r.status == 200 and "json" not in ctype:
            return body
        try:
            doc = json.loads(body)
        except ValueError:
            raise KVMError(f"{self.host}: {path.split('?')[0]}: HTTP {r.status}") from None
        if not doc.get("ok"):
            res = doc.get("result") or {}
            err = res.get("error_msg") or res.get("error") or f"HTTP {r.status}"
            raise KVMError(f"{path.split('?')[0]}: {err}") if r.status != 503 else KVMUnavailable(err)
        return doc.get("result")

    def get(self, path: str, **kw):
        return self.request("GET", path, **kw)

    def post(self, path: str, params: dict | None = None, **kw):
        return self.request("POST", path, params=params, **kw)

    def read(self) -> dict:
        """The status document UniCLI keeps (last_inform)."""
        out = {"info": self.get("/api/info"), "at": time.time()}
        for key, path in (("streamer", "/api/streamer"), ("hid", "/api/hid"), ("atx", "/api/atx"),
                          ("msd", "/api/msd"), ("network", "/api/system/get_network_config"),
                          ("hostname", "/api/system/get_hostname"),
                          ("version", "/api/upgrade/version")):
            try:
                out[key] = self.get(path)
            except KVMAuthError:
                raise
            except KVMError as e:
                out[key] = {"error": str(e)}
        return out


def _mac(s) -> str:
    return str(s or "").strip().lower().replace("-", ":")


class GLKVMDriver(PushDriver):
    name = "glkvm"
    title = "GL.iNet KVM"
    site_role = None            # a client of the site networks
    kind = "kvm"
    capabilities = frozenset({"reboot"})
    template_keys = ()
    poll_interval = 60
    default_login = ("admin", "")

    # -- connection ---------------------------------------------------------------
    def vault(self, mac: str) -> dict:
        return self.store.get_setting(SECRET_KEY.format(mac)) or {}

    def connect(self, host: str, password: str, user: str = "admin", pin: str | None = None) -> KVM:
        return KVM(host, password, user=user, pin=pin)

    def client(self, dev: dict) -> KVM:
        return self.connect(dev["ip"], dev.get("adopt_pass") or "", dev.get("adopt_user") or "admin",
                            self.vault(dev["mac"]).get("cert"))

    def _call(self, dev: dict, fn):
        try:
            return fn(self.client(dev))
        except KVMUnavailable as e:
            raise APIError(f"{dev.get('name') or dev['mac']}: {e}") from None
        except KVMError as e:
            raise APIError(str(e)) from None

    def local_login(self, dev: dict) -> dict:
        return {"username": dev.get("adopt_user") or "admin", "password": dev.get("adopt_pass") or "",
                "note": "the KVM's web login"}

    # -- status -------------------------------------------------------------------
    def poll(self, dev: dict) -> tuple[dict, dict]:
        try:
            raw = self.client(dev).read()
        except KVMError as e:
            raise APIError(str(e)) from None
        ver = raw.get("version") or {}
        fields = {"version": ver.get("version")}
        net = raw.get("network") or {}
        cfg = net.get("config") if isinstance(net.get("config"), dict) else {}
        if cfg.get("ip_address"):
            fields["ip"] = cfg["ip_address"]
        return raw, fields

    def identity(self, raw: dict) -> set[str] | None:
        cfg = ((raw.get("network") or {}).get("config")) or {}
        mac = _mac(cfg.get("mac_address"))
        serial = (((raw.get("info") or {}).get("system") or {}).get("platform") or {}).get("serial")
        out = {mac} if re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) else set()
        if serial:
            out.add("serial:" + str(serial).lower())
        return out or None

    @staticmethod
    def state(raw: dict) -> dict:
        """What the KVM reports, normalised."""
        info = raw.get("info") or {}
        health = info.get("health") or {}
        system = info.get("system") or {}
        doc = raw.get("streamer") or {}
        st = doc.get("streamer") or {}
        src = st.get("source") or {}
        hdmi = st.get("hdmi") or {}
        res = src.get("real_resolution")
        signal = hdmi.get("signal")
        if signal is None and res is not None:
            signal = res != "no_signal"
        sinks = st.get("sinks") or {}
        hid = raw.get("hid") or {}
        atx = raw.get("atx") or {}
        msd = raw.get("msd") or {}
        drive = msd.get("drive") or {}
        images = sorted(k for k, v in ((msd.get("storage") or {}).get("images") or {}).items()
                        if v.get("complete", True) and not k.startswith("System Volume Information"))
        return {
            "cpu": (health.get("cpu") or {}).get("percent"),
            "mem": (health.get("mem") or {}).get("percent"),
            "temperature": (health.get("temp") or {}).get("cpu"),
            "kvmd": (system.get("kvmd") or {}).get("version"),
            "hdmi": {"signal": signal, "resolution": res if signal else None,
                     "watched": any((s or {}).get("has_clients") for s in sinks.values()) if sinks else None,
                     "fps": src.get("captured_fps") if signal else None} if st else
                    # kvmd starts the capture for the first viewer: idle, the signal is unknown
                    {"signal": None, "resolution": None, "watched": False, "fps": None, "idle": True}
                    if "streamer" in doc else None,
            "usb": {"connected": hid.get("connected"), "keyboard": (hid.get("keyboard") or {}).get("online"),
                    "mouse": (hid.get("mouse") or {}).get("online"),
                    "jiggler": (hid.get("jiggler") or {}).get("active")} if "connected" in hid else None,
            "atx": {"power": atx.get("power") or ("on" if (atx.get("leds") or {}).get("power") else "off"),
                    "hdd": (atx.get("leds") or {}).get("hdd")} if atx.get("enabled") else None,
            "media": {"connected": drive.get("connected"), "image": (drive.get("image") or {}).get("name")
                      if isinstance(drive.get("image"), dict) else drive.get("image"),
                      "cdrom": drive.get("cdrom"), "images": images} if msd.get("enabled") else None,
        }

    def info(self, dev: dict) -> dict:
        raw = self.raw(dev)
        st = self.state(raw)
        model = (raw.get("version") or {}).get("model")
        net = ((raw.get("network") or {}).get("config")) or {}
        return {"hostname": dev.get("name"), "model": model, "cpu": st["cpu"], "mem": st["mem"],
                "temperature": st["temperature"], "kvmd": st["kvmd"], "hdmi": st["hdmi"], "usb": st["usb"],
                "atx": st["atx"], "media": st["media"], "dhcp": net.get("is_dhcp"), "uptime": None}

    def ports(self, dev: dict) -> list[dict]:
        return []

    def macs(self, dev: dict) -> dict:
        return {dev["mac"]: None}

    def backup(self, dev: dict) -> list[tuple[str, bytes]]:
        cfg = self._call(dev, lambda c: c.get("/api/system/get_config"))
        raw = self.raw(dev)
        doc = {"config": cfg, "network": raw.get("network"), "version": raw.get("version")}
        return [("settings.json", json.dumps(doc, indent=2, sort_keys=True).encode())]

    def firmware_check(self, dev: dict, fresh: bool = False) -> dict | None:
        r = self._call(dev, lambda c: c.get("/api/upgrade/compare", timeout=60))
        local, latest = r.get("local_version"), r.get("server_version")
        note = (r.get("release_note") or "").strip() or None
        if r.get("error"):
            note = f"GL.iNet's server: {r['error']}"
        return {"latest": latest, "available": bool(latest and local and latest != local), "url": None,
                "note": (note + "; " if note else "") + "upgrade it on the KVM's own page"}

    # -- configuration: nothing is pushed (the KVM's own settings stay its own) -----------
    def default_config(self, dev: dict) -> dict:
        return {"name": dev.get("name") or "kvm"}

    def validate(self, cfg: dict, dev: dict) -> dict:
        if not isinstance(cfg, dict):
            raise APIError("a KVM configuration is a JSON object")
        bad = set(cfg) - {"name"}
        if bad:
            raise APIError(f"a KVM has no settings UniCLI manages besides its name; not {', '.join(sorted(bad))}")
        return {**self.default_config(dev), **cfg}

    def desired_version(self, dev: dict) -> str | None:
        return None

    def apply(self, dev: dict) -> None:
        return None

    def drift(self, dev: dict) -> list[str] | None:
        return None

    # -- actions ------------------------------------------------------------------
    def _refresh(self, dev: dict) -> None:
        """Read the status again after an action, so it shows at once."""
        try:
            raw, fields = self.poll(self.store.get_device(dev["mac"]))
        except APIError:
            return          # the next poll catches up
        with self.ctl.lock:
            self.ctl.observe(dev["mac"], raw, **fields)
    def expand(self, dev: dict, cmd: dict) -> list[dict]:
        if cmd["action"] != "reboot":
            raise APIError(f"{self.title}s do not support {cmd['action']}")
        self._call(dev, lambda c: c.post("/api/upgrade/reboot"))
        self.store.event(dev["mac"], "command", "reboot")
        return []

    def snapshot(self, dev: dict) -> bytes:
        """A JPEG of the computer's screen as the KVM captures it."""
        try:
            data = self.client(dev).get("/api/streamer/snapshot", binary=True, timeout=30)
        except KVMUnavailable:
            raise APIError(f"{dev.get('name') or dev['mac']}: no picture: no HDMI signal (the computer is off, "
                           "asleep or not connected)") from None
        except KVMError as e:
            raise APIError(str(e)) from None
        if not isinstance(data, bytes) or not data.startswith(b"\xff\xd8"):
            raise APIError("the KVM sent no JPEG")
        return data

    def power(self, dev: dict, action: str) -> dict:
        """ATX power through the KVM's ATX board: on, off (a short press),
        force-off (a long press) or reset."""
        if action not in ATX_BUTTONS:
            raise APIError(f"power: {', '.join(ATX_BUTTONS)}")
        atx = self.state(self.raw(dev))["atx"]
        if atx is None:
            raise APIError(f"{dev.get('name') or dev['mac']} has no ATX power board (or it is off in the KVM)")
        if action == "on" and atx["power"] == "on":
            return {"power": "on", "note": "it is on already"}
        if action == "off" and atx["power"] == "off":
            return {"power": "off", "note": "it is off already"}
        self._call(dev, lambda c: c.post("/api/atx/click", {"button": ATX_BUTTONS[action]}))
        self.store.event(dev["mac"], "command", f"ATX power {action}")
        self._refresh(dev)
        return {"pressed": ATX_BUTTONS[action]}

    @staticmethod
    def _settle(c: KVM, connected: bool, wait: float = 8) -> None:
        """kvmd applies a media change a moment after answering: wait for it."""
        end = time.monotonic() + wait
        while time.monotonic() < end:
            if bool((c.get("/api/msd").get("drive") or {}).get("connected")) == connected:
                return
            time.sleep(0.3)

    def media(self, dev: dict, image: str | None, cdrom: bool = True) -> dict:
        """Virtual media: present IMAGE (one already on the KVM) to the computer
        as a USB CD-ROM (or a flash drive with cdrom False), or eject with
        image None."""
        cur = self.client(dev)
        try:
            msd = cur.get("/api/msd")
            if not msd.get("enabled"):
                raise APIError("virtual media is off in the KVM")
            drive = msd.get("drive") or {}
            if image is None:
                if not drive.get("connected"):
                    return {"connected": False, "note": "nothing is connected"}
                cur.post("/api/msd/set_connected", {"connected": 0})
                self._settle(cur, False)
                self.store.event(dev["mac"], "command", "virtual media ejected")
                self._refresh(dev)
                return {"connected": False}
            images = (msd.get("storage") or {}).get("images") or {}
            if image not in images:
                raise APIError(f"no image {image!r} on the KVM; it has: {', '.join(sorted(images)) or 'none'}")
            if drive.get("connected"):
                cur.post("/api/msd/set_connected", {"connected": 0})
                self._settle(cur, False)
            cur.post("/api/msd/set_params", {"image": image, "cdrom": int(bool(cdrom))})
            cur.post("/api/msd/set_connected", {"connected": 1})
            self._settle(cur, True)
        except KVMError as e:
            raise APIError(str(e)) from None
        self.store.event(dev["mac"], "command", f"virtual media: {image} as a {'CD-ROM' if cdrom else 'flash drive'}")
        self._refresh(dev)
        return {"connected": True, "image": image, "cdrom": bool(cdrom)}

    def jiggler(self, dev: dict, on: bool) -> dict:
        """The mouse jiggler: small mouse moves that keep the computer awake."""
        self._call(dev, lambda c: c.post("/api/hid/set_params", {"jiggler": "true" if on else "false"}))
        self.store.event(dev["mac"], "command", f"mouse jiggler {'on' if on else 'off'}")
        self._refresh(dev)
        return {"jiggler": bool(on)}

    # -- adoption -----------------------------------------------------------------
    def adopt(self, dev, host, username, password) -> dict:
        if not host:
            raise APIError("give the KVM's address")
        if not password:
            raise APIError("give the KVM's web password (--password)")
        user = username or "admin"
        c = self.connect(host, password, user=user)
        try:
            c.get("/api/auth/check")
            raw = c.read()
        except KVMAuthError:
            raise APIError(f"{host}: that is not the KVM's login") from None
        except KVMError as e:
            raise APIError(f"{host}: not a GL.iNet KVM, or not reachable ({e})") from None
        cfg = ((raw.get("network") or {}).get("config")) or {}
        mac = _mac(cfg.get("mac_address"))
        if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
            raise APIError(f"{host} did not report its MAC address")
        ver = raw.get("version") or {}
        model = ver.get("model") or "KVM"
        with self.ctl.lock:
            cur = self.store.get_device(mac)
            if cur and cur["state"] == "adopted":
                raise APIError(f"{mac} is already adopted")
            own = str((raw.get("hostname") or {}).get("hostname") or "").strip()
            taken = {d["name"] for d in self.store.devices() if d["mac"] != mac}
            name = (cur or {}).get("name") or (own if own and own not in taken else f"glkvm-{mac[-5:].replace(':', '')}")
            self.store.upsert_device(mac, driver=self.name, state="adopted", ip=host, adopted_at=time.time(),
                                     model=model, model_display=f"GL.iNet {MODELS.get(model, model)}",
                                     version=ver.get("version"), name=name, adopt_user=user, adopt_pass=password,
                                     last_inform=json.dumps(raw), last_seen=time.time(), cfgversion=None,
                                     provision_error=None, desired_cfg=json.dumps({"name": name}))
            self.store.set_setting(SECRET_KEY.format(mac), {"cert": c.cert})
            self.store.event(mac, "adopted", f"GL.iNet {model} at {host} (firmware {ver.get('version')}); "
                                             "certificate pinned")
            self.ctl.cond.notify_all()
        return {"mac": mac, "note": "status only: its own settings stay on the KVM's page"}


__all__ = ["GLKVMDriver", "KVM", "KVMError", "KVMAuthError", "KVMUnavailable"]