"""HTTP client for switches running the RTLPlayground firmware
(https://github.com/RTLPlayground/firmware).

The firmware has a JSON API for reading (/information.json, /ports.json,
...), runs console commands posted to /cmd (the same lines its startup
configuration is made of), and keeps that startup configuration as a text
file read with GET /config and written with a multipart POST /config.

Two ways to log in:

- Password: POST /login with pwd=..., answered by a redirect to index.html
  with a "session" cookie (a wrong password redirects to login.html).
  Requests without a valid session get 401. The password crosses the
  network in clear at every login, and the cookie with every request.
- API key (firmware with signed requests, httpd/apikey.c): every request
  carries "Authorization: RTLP <counter> <tag>", the tag a keyed BLAKE2s
  over the switch's epoch (GET /auth), a counter that only grows, the
  method, the target and the payload. The key never crosses the network
  after it was set, and a request seen on the wire cannot be used again.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
import secrets
import threading
import urllib.parse


class RTLPError(Exception):
    pass


class AuthError(RTLPError):
    pass


class RTLPlayground:
    def __init__(self, host: str, password: str, timeout: float = 10, key: str | None = None):
        self.host = host
        self.password = password
        self.timeout = timeout
        self.key = bytes.fromhex(key) if key else None
        self.cookie: str | None = None
        self.epoch: str | None = None
        self.counter = 0
        self.lock = threading.Lock()

    # -- transport -----------------------------------------------------------
    def _request(self, method: str, path: str, body: bytes | None = None,
                 headers: dict | None = None, timeout: float | None = None) -> tuple[int, dict, bytes]:
        h = dict(headers or {})
        if self.cookie and not self.key:
            h["Cookie"] = f"session={self.cookie}"
        conn = http.client.HTTPConnection(self.host, 80, timeout=timeout or self.timeout)
        try:
            conn.request(method, path, body=body, headers=h)
            r = conn.getresponse()
            data = r.read()
            return r.status, {k.lower(): v for k, v in r.getheaders()}, data
        except (OSError, http.client.HTTPException) as e:
            raise RTLPError(f"{self.host}: {e or e.__class__.__name__}") from None
        finally:
            conn.close()

    def auth_info(self) -> dict | None:
        """GET /auth: {"epoch", "counter", "key", "password"}, or None if the
        firmware has no signed requests."""
        status, _, data = self._request("GET", "/auth")
        if status != 200:
            return None
        try:
            info = json.loads(data.decode())
        except ValueError:
            return None
        return info if isinstance(info, dict) and "epoch" in info else None

    def login(self) -> None:
        if self.key:
            self._refresh()
            return
        self.cookie = None
        body = ("pwd=" + urllib.parse.quote(self.password, safe="")).encode()
        status, hdr, _ = self._request("POST", "/login", body,
                                       {"Content-Type": "application/x-www-form-urlencoded"})
        m = re.search(r"session=([0-9a-fA-F]+)", hdr.get("set-cookie", ""))
        if status != 302 or "login" in hdr.get("location", "") or not m:
            raise AuthError(f"{self.host}: login refused (wrong password?)")
        self.cookie = m.group(1)

    @property
    def logged_in(self) -> bool:
        return bool(self.epoch if self.key else self.cookie)

    def _refresh(self) -> None:
        info = self.auth_info()
        if not info:
            raise RTLPError(f"{self.host}: the firmware has no signed requests")
        if not info.get("key"):
            raise AuthError(f"{self.host}: the switch has no API key (reset?)")
        counter = int(info["counter"], 16)
        if info["epoch"] != self.epoch:  # restarted: counting starts again
            self.epoch, self.counter = info["epoch"], counter
        self.counter = max(self.counter, counter)

    def _signature(self, method: str, path: str, payload: bytes) -> str:
        self.counter += 1
        line = f"RTLP1 {self.epoch} {self.counter:08x} {method} {path}\n".encode()
        tag = hashlib.blake2s(line + payload, key=self.key, digest_size=16).hexdigest()
        return f"RTLP {self.counter:08x} {tag}"

    def _authed(self, method: str, path: str, body: bytes | None = None, headers: dict | None = None,
                timeout: float | None = None, payload: bytes = b"") -> tuple[int, bytes]:
        """payload: what the signature covers besides the request line (the
        body of /cmd, the file of /config and /upload)."""
        with self.lock:
            if not self.logged_in:
                self.login()
            for attempt in (0, 1):
                h = dict(headers or {})
                if self.key:
                    h["Authorization"] = self._signature(method, path, payload)
                status, _, data = self._request(method, path, body, h, timeout)
                if status not in (401, 302) or attempt:
                    break
                # signed: the switch restarted (new epoch); password: the session expired
                self.login()
            if status in (401, 302):
                raise AuthError(f"{self.host}: " + ("the switch refused UniCLI's API key" if self.key
                                                    else "not logged in"))
            return status, data

    # -- reading -------------------------------------------------------------
    def get(self, path: str):
        status, data = self._authed("GET", path)
        if status != 200:
            raise RTLPError(f"{path}: HTTP {status}")
        try:
            return json.loads(data.rstrip(b"\0").decode("utf-8", "replace"))
        except ValueError:
            raise RTLPError(f"{path}: not JSON: {data[:60]!r}") from None

    def config(self) -> str:
        """The startup configuration."""
        status, data = self._authed("GET", "/config")
        if status != 200:
            raise RTLPError(f"/config: HTTP {status}")
        return data.split(b"\0", 1)[0].decode("utf-8", "replace").replace("\r\n", "\n")

    # -- writing -------------------------------------------------------------
    def cmd(self, line: str) -> str:
        """Run one console command; raises RTLPError if the switch rejects it."""
        if "\n" in line or len(line) > 120:
            raise RTLPError(f"bad command {line!r}")
        body = line.encode()
        status, data = self._authed("POST", "/cmd", body, {"Content-Type": "text/plain"}, payload=body)
        text = data.decode("utf-8", "replace").strip()
        if status != 200:
            what = "apikey ..." if line.startswith("apikey ") else line
            raise RTLPError(f"the switch rejected {what!r}: {text.splitlines()[-1] if text else status}")
        return text

    def _multipart(self, field: str, filename: str, payload: bytes) -> tuple[bytes, dict]:
        b = "----unicli" + secrets.token_hex(12)
        body = (f"--{b}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n"
                f"Content-Type: application/octet-stream\r\n\r\n").encode() + payload + f"\r\n--{b}--\r\n".encode()
        return body, {"Content-Type": f"multipart/form-data; boundary={b}"}

    def put_config(self, text: str) -> None:
        """Replace the startup configuration (taking effect at the next boot)."""
        data = text.encode()
        if len(data) >= 0x1000:
            raise RTLPError(f"the configuration is {len(data)} bytes; the switch holds at most 4095")
        body, hdr = self._multipart("configuration", "config.txt", data)
        status, _ = self._authed("POST", "/config", body, hdr, timeout=30, payload=data)
        if status != 200:
            raise RTLPError(f"writing the startup configuration: HTTP {status}")

    def upload(self, image: bytes) -> None:
        """Send a firmware image; the switch writes it and restarts. Signed, the
        switch hashes the whole image as it writes it: minutes, not seconds."""
        body, hdr = self._multipart("uploadedfile", "rtlplayground.bin", image)
        try:
            status, _ = self._authed("POST", "/upload", body, hdr, timeout=600 if self.key else 120,
                                     payload=image)
        except AuthError:
            raise
        except RTLPError:
            return  # the switch may restart mid-answer
        if status not in (200, 302):
            raise RTLPError(f"firmware upload: HTTP {status}")

    def reboot(self) -> None:
        try:
            self.cmd("reset")
        except RTLPError:
            pass  # the switch restarts before it answers
        self.cookie = None
        self.epoch = None
