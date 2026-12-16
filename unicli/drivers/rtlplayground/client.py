"""HTTP client for switches running the RTLPlayground firmware
(https://github.com/RTLPlayground/firmware).

The firmware has a JSON API for reading (/information.json, /ports.json,
...), runs console commands posted to /cmd (the same lines its startup
configuration is made of), and keeps that startup configuration as a text
file read with GET /config and written with a multipart POST /config.

Login is a password only: POST /login with pwd=..., answered by a redirect
to index.html with a "session" cookie (a wrong password redirects to
login.html).  Requests without a valid session get 401.  The switch keeps
four sessions at once, so the client logs in once and reuses its cookie.
"""

from __future__ import annotations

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
    def __init__(self, host: str, password: str, timeout: float = 10):
        self.host = host
        self.password = password
        self.timeout = timeout
        self.cookie: str | None = None
        self.lock = threading.Lock()

    # -- transport -----------------------------------------------------------
    def _request(self, method: str, path: str, body: bytes | None = None,
                 headers: dict | None = None, timeout: float | None = None) -> tuple[int, dict, bytes]:
        h = dict(headers or {})
        if self.cookie:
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

    def login(self) -> None:
        self.cookie = None
        body = ("pwd=" + urllib.parse.quote(self.password, safe="")).encode()
        status, hdr, _ = self._request("POST", "/login", body,
                                       {"Content-Type": "application/x-www-form-urlencoded"})
        m = re.search(r"session=([0-9a-fA-F]+)", hdr.get("set-cookie", ""))
        if status != 302 or "login" in hdr.get("location", "") or not m:
            raise AuthError(f"{self.host}: login refused (wrong password?)")
        self.cookie = m.group(1)

    def _authed(self, method: str, path: str, body: bytes | None = None,
                headers: dict | None = None, timeout: float | None = None) -> tuple[int, bytes]:
        with self.lock:
            if not self.cookie:
                self.login()
            status, _, data = self._request(method, path, body, headers, timeout)
            if status in (401, 302):  # the session expired or was pushed out
                self.login()
                status, _, data = self._request(method, path, body, headers, timeout)
            if status == 401:
                raise AuthError(f"{self.host}: not logged in")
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
        status, data = self._authed("POST", "/cmd", line.encode(), {"Content-Type": "text/plain"})
        text = data.decode("utf-8", "replace").strip()
        if status != 200:
            raise RTLPError(f"the switch rejected {line!r}: {text.splitlines()[-1] if text else status}")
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
        status, _ = self._authed("POST", "/config", body, hdr, timeout=30)
        if status != 200:
            raise RTLPError(f"writing the startup configuration: HTTP {status}")

    def upload(self, image: bytes) -> None:
        """Send a firmware image; the switch writes it and restarts, usually
        closing the connection without an answer."""
        body, hdr = self._multipart("uploadedfile", "rtlplayground.bin", image)
        try:
            status, _ = self._authed("POST", "/upload", body, hdr, timeout=120)
        except AuthError:
            raise
        except RTLPError:
            return  # expected: the switch restarts mid-answer
        if status not in (200, 302):
            raise RTLPError(f"firmware upload: HTTP {status}")

    def reboot(self) -> None:
        try:
            self.cmd("reset")
        except RTLPError:
            pass  # the switch restarts before it answers
        self.cookie = None
