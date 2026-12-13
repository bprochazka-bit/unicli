"""Client for the web API of TP-Link Omada access points in standalone mode
(tested: EAP670, firmware 1.0.9).

The web interface is a single page that calls /data/<name>.json:
  * log in: POST / with username and the upper-case MD5 of the password;
    a JSESSIONID cookie follows.
  * every call needs a Referer header from the device itself, or it is
    answered with a 404 page.
  * reads: GET or POST with operation=read (forms) or operation=load
    (lists); radio-specific data take radioID (0 = 2.4 GHz, 1 = 5 GHz).
  * list edits: operation=insert (key=add) / update (key=<key>, index) /
    remove, with radioID, posted form-encoded with every field of the row.
  * an expired session answers {"success": true, "timeout": true}.
"""

from __future__ import annotations

import hashlib
import http.cookiejar
import json
import ssl
import threading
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
    def ssid_update(self, radio: int, row: dict, index: int) -> None:
        self.call("wireless.ssids", operation="update", index=index, radioID=radio, **row)

    def ssid_insert(self, radio: int, row: dict, index: int) -> None:
        self.call("wireless.ssids", operation="insert", index=index, radioID=radio, **{**row, "key": "add"})

    def ssid_remove(self, radio: int, key) -> None:
        self.call("wireless.ssids", operation="remove", key=key, radioID=radio)

    def locate(self, on: bool) -> None:
        self.call("led.locate", operation="write", locate="true" if on else "false")
