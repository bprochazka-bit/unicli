"""Client for the web API of TP-Link Omada access points in standalone mode
(tested: EAP670, firmware 1.0.9).

The web interface is a single page that calls /data/<name>.json:
  * log in: POST / with username and the upper-case MD5 of the password;
    a JSESSIONID cookie follows.
  * every call needs a Referer header from the device itself, or it is
    answered with a 404 page.
  * reads: GET or POST with operation=read (forms) or operation=load
    (lists); radio-specific data take radioID (0 = 2.4 GHz, 1 = 5 GHz).
  * list edits: operation=insert (key=add, index=0, old=add, new=<row JSON>,
    all values strings) / update (key, index, old=<row JSON>, new=<row
    JSON>) / remove (key, index), with radioID, form-encoded as the page
    sends them.
  * an expired session answers {"success": true, "timeout": true}.
"""

from __future__ import annotations

import hashlib
import http.cookiejar
import json
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request


class EAPError(Exception):
    pass


class EAPClient:
    # Endpoints that only answer GET.
    GET_ONLY = {"status.device", "status.client.user", "status.wireless.radio", "status.traffic.lan",
                "status.traffic.radio", "lan"}

    def __init__(self, host: str, username: str, password: str, timeout: float = 10):
        self.base = f"https://{host}"
        self.username, self.password, self.timeout = username, password, timeout
        self.lock = threading.Lock()
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # the device has a self-signed certificate
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                                  urllib.request.HTTPCookieProcessor(self.jar))
        self.logged_in = False

    # -- transport --------------------------------------------------------
    @staticmethod
    def _form(data: dict) -> dict:
        # as jQuery sends them: booleans as true/false, None as empty
        return {k: ("true" if v is True else "false" if v is False else "" if v is None else v)
                for k, v in data.items()}

    def _open(self, path: str, data: dict | None = None, method: str = "POST") -> bytes:
        url = self.base + path
        if data is not None:
            data = self._form(data)
        body = None
        if data is not None and method == "GET":
            url += "?" + urllib.parse.urlencode(data, doseq=True)
        elif data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode()
        req = urllib.request.Request(url, data=body, method=method, headers={
            "Referer": self.base + "/", "X-Requested-With": "XMLHttpRequest",
            "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"})
        try:
            with self.opener.open(req, timeout=self.timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            raise EAPError(f"{path}: HTTP {e.code}") from None
        except (urllib.error.URLError, OSError) as e:
            raise EAPError(f"{self.base}: {getattr(e, 'reason', e)}") from None

    def login(self) -> None:
        h = hashlib.md5(self.password.encode()).hexdigest().upper()
        self._open("/", {"username": self.username, "password": h})
        # the login answer is empty either way; check with a protected read
        self.logged_in = True
        try:
            self._call("status.device", {"operation": "read"}, retry=False)
        except EAPError:
            self.logged_in = False
            raise EAPError("login failed (wrong username or password?)") from None

    def logout(self) -> None:
        with self.lock:
            if self.logged_in:
                try:
                    self._open("/logout.html", method="GET")
                except EAPError:
                    pass
                self.logged_in = False

    def _call(self, name: str, data: dict, retry: bool = True):
        method = "GET" if name in self.GET_ONLY else "POST"
        raw = self._open(f"/data/{name}.json", data, method)
        try:
            res = json.loads(raw)
        except ValueError:
            raise EAPError(f"{name}: unexpected answer {raw[:80]!r}") from None
        if isinstance(res, dict) and res.get("timeout") in (True, "true"):
            if not retry:
                raise EAPError("session expired")
            self.login()
            return self._call(name, data, retry=False)
        if isinstance(res, dict) and res.get("success") is False:
            raise EAPError(f"{name}: device refused ({res.get('errCode', res.get('error', '?'))})")
        return res

    def call(self, name: str, **data):
        with self.lock:
            if not self.logged_in:
                self.login()
            return self._call(name, data)

    # -- reads -------------------------------------------------------------
    def read(self, name: str, **kw) -> dict:
        return self.call(name, operation="read", **kw).get("data") or {}

    def load(self, name: str, **kw) -> list:
        return self.call(name, operation="load", **kw).get("data") or []

    def device(self) -> dict:
        return self.read("status.device")

    def radios(self) -> dict[int, dict]:
        return {r: self.read("wireless.basic", radioID=r) for r in (0, 1)}

    def ssids(self, radio: int) -> list[dict]:
        return self.load("wireless.ssids", radioID=radio)

    def clients(self) -> list[dict]:
        return self.load("status.client.user")

    # -- writes ------------------------------------------------------------
    # List edits as the web interface's grid editor makes them (captured
    # from the EAP670's own page): the row goes as JSON in "new", built like
    # jQuery's serializeArray() -- only the form's live inputs, every value a
    # string, radioID included -- and the stored row in "old".  Numbers or
    # booleans in "new" crash the AP's web server.
    FORM = ("ssidname", "ssidbcast", "securityMode", "radioID", "psk_version", "psk_cipher", "psk_key",
            "psk_key_update", "wpa_version", "acct_enable", "guest", "limit", "limit_download_unit",
            "limit_upload_unit")
    # WPA-Enterprise (securityMode 2): the enterprise fieldset instead of the
    # personal one.  The accounting inputs are disabled -- and so not sent --
    # while accounting is off.  wpa_version: 1 WPA, 2 WPA2, 3 WPA/WPA2,
    # 4 WPA3; wpa_cipher 3 is AES.
    FORM_ENT = ("ssidname", "ssidbcast", "securityMode", "radioID", "psk_version", "wpa_version", "wpa_cipher",
                "server", "port", "wpa_key", "acct_enable", "acct_server", "acct_port", "acct_key",
                "acct_update_enable", "acct_update_interval", "wpa_key_update", "guest", "limit",
                "limit_download_unit", "limit_upload_unit")
    ACCT = ("acct_server", "acct_port", "acct_key", "acct_update_enable", "acct_update_interval")

    @staticmethod
    def _text(v) -> str:
        if v is True:
            return "1"
        if v is False or v is None:
            return ""
        return str(v)

    @classmethod
    def form_row(cls, radio: int, row: dict) -> str:
        """A WPA-Personal or WPA-Enterprise SSID as the add/edit form
        serialises it."""
        text = cls._text
        common = {"ssidname": text(row["ssidname"]), "ssidbcast": text(row.get("ssidbcast", 1)),
                  "radioID": str(radio), "guest": text(row.get("guest", 0)), "limit": text(row.get("limit") or False),
                  "limit_download_unit": text(row.get("limit_download_unit") or 1),
                  "limit_upload_unit": text(row.get("limit_upload_unit") or 1),
                  "psk_version": text(row.get("psk_version") or 2)}
        if int(row.get("securityMode") or 3) == 2:
            acct = int(row.get("acct_enable") or 0) == 1
            out = {**common, "securityMode": "2", "wpa_version": text(row.get("wpa_version") or 2),
                   "wpa_cipher": text(row.get("wpa_cipher") or 3), "server": text(row["server"]),
                   "port": text(row.get("port") or 1812), "wpa_key": text(row["wpa_key"]),
                   "acct_enable": "1" if acct else "0", "acct_server": text(row.get("acct_server") or "0.0.0.0"),
                   "acct_port": text(row.get("acct_port") or 1813), "acct_key": text(row.get("acct_key")),
                   "acct_update_enable": text(row.get("acct_update_enable", 0)),
                   "acct_update_interval": text(row.get("acct_update_interval") or 600),
                   "wpa_key_update": text(row.get("wpa_key_update", 0))}
            keys = [k for k in cls.FORM_ENT if acct or k not in cls.ACCT]
            if acct and out["acct_update_enable"] != "1":
                keys.remove("acct_update_interval")
            return json.dumps({k: out[k] for k in keys}, separators=(",", ":"))
        out = {**common, "securityMode": "3", "psk_cipher": text(row.get("psk_cipher", 3)),
               "psk_key": text(row["psk_key"]), "psk_key_update": text(row.get("psk_key_update", 0)),
               "wpa_version": text(row.get("wpa_version") or 3), "acct_enable": text(row.get("acct_enable", 0))}
        return json.dumps({k: out[k] for k in cls.FORM}, separators=(",", ":"))

    def ssid_update(self, radio: int, old: dict, new: dict, index: int) -> None:
        self.call("wireless.ssids", operation="update", key=old["key"], index=index, radioID=radio,
                  old=json.dumps(old, separators=(",", ":")), new=self.form_row(radio, new))

    def ssid_insert(self, radio: int, row: dict, index: int = 0) -> None:
        self.call("wireless.ssids", operation="insert", key="add", index=0, radioID=radio,
                  old="add", new=self.form_row(radio, row))

    def ssid_remove(self, radio: int, key, index: int) -> None:
        # captured: operation=remove&key=4&index=3&radioID=0
        self.call("wireless.ssids", operation="remove", key=key, index=index, radioID=radio)

    def reboot(self) -> None:
        # the web UI: GET ./data/configReboot.json (no parameters)
        with self.lock:
            if not self.logged_in:
                self.login()
            self._open("/data/configReboot.json", {"_": str(int(time.time() * 1000))}, "GET")
            self.logged_in = False

    # firmware.set.json errCode of operation=update
    UPGRADE_ERRORS = {"-1": "the firmware check failed", "50001": "not a valid firmware file for this device",
                      "50002": "the device already runs this version", "50003": "the file is an older version"}

    def firmware_upgrade(self, image: bytes, filename: str = "firmware.bin") -> None:
        """Upload a firmware image and start writing it, as the web UI's
        System > Firmware Upgrade does: a multipart POST of field "image" to
        ./data/firmware.set.json, then GET operation=update, which checks the
        file and starts flashing (errCode 0); the device then reboots by
        itself (about 3-5 minutes in all)."""
        boundary = "----unicli" + hashlib.md5(image[:4096] + filename.encode()).hexdigest()
        body = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"{filename}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + image + f"\r\n--{boundary}--\r\n".encode()
        with self.lock:
            # a fresh session: the AP resets an upload on a session it has
            # dropped, and refuses a login that still carries the old cookie
            self.jar.clear()
            self.logged_in = False
            self.login()
            req = urllib.request.Request(self.base + "/data/firmware.set.json", data=body, method="POST", headers={
                "Referer": self.base + "/", "Content-Type": f"multipart/form-data; boundary={boundary}"})
            try:
                with self.opener.open(req, timeout=max(self.timeout, 300)) as r:
                    r.read()
            except urllib.error.HTTPError as e:
                raise EAPError(f"firmware upload: HTTP {e.code}") from None
            except (urllib.error.URLError, OSError) as e:
                raise EAPError(f"firmware upload: {getattr(e, 'reason', e)}") from None
            raw = self._open("/data/firmware.set.json", {"operation": "update", "_": str(int(time.time() * 1000))},
                             "GET")
        try:
            res = json.loads(raw)
        except ValueError:
            raise EAPError(f"firmware check: unexpected answer {raw[:80]!r}") from None
        code = str(res.get("errCode", "0"))
        if res.get("timeout") in (True, "true"):
            raise EAPError("firmware upload: session expired")
        if code != "0":
            raise EAPError(f"firmware rejected: {self.UPGRADE_ERRORS.get(code, 'error ' + code)}")

    def locate(self, on: bool) -> None:
        self.call("led.locate", operation="write", locate="true" if on else "false")
