"""The HTTPS server an Omada AP downloads firmware from in controller mode.

TP-Link's controller offers an upgrade as a link the AP fetches itself:
https://<controller>:8044/upgrade/files/<random id>/<md5 of the image>,
without authentication, valid for a few hours. The server here serves
exactly the images UniCLI offered, under their random paths, with the
controller certificate the AP already accepts on the manage port.
"""
from __future__ import annotations

import hashlib
import http.server
import logging
import secrets
import threading
import time

from . import ecsp

log = logging.getLogger(__name__)

PORT = 8044
VALID = 4 * 3600   # as TP-Link's controller keeps a link


class FirmwareServer:
    def __init__(self, bind_ip: str, chain: str, key: str, port: int = PORT):
        self.bind_ip, self.chain, self.key, self.port = bind_ip, chain, key, port
        self._files: dict[str, tuple[bytes, float]] = {}   # path -> (image, expiry)
        self._lock = threading.Lock()
        self._httpd: http.server.ThreadingHTTPServer | None = None

    def offer(self, data: bytes, host: str) -> str:
        """Serve data under a new random path; the link for an AP that reaches us at host."""
        self._start()
        path = f"/upgrade/files/{secrets.token_hex(16)}/{hashlib.md5(data).hexdigest()}"
        now = time.time()
        with self._lock:
            self._files = {p: f for p, f in self._files.items() if f[1] > now}
            self._files[path] = (data, now + VALID)
        return f"https://{host}:{self._httpd.server_address[1]}{path}"

    def _get(self, path: str) -> bytes | None:
        with self._lock:
            f = self._files.get(path)
        return f[0] if f and f[1] > time.time() else None

    def _start(self) -> None:
        if self._httpd:
            return
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                data = server._get(self.path.split("?")[0])
                if data is None:
                    self.send_error(404)
                    return
                log.info("firmware download by %s (%d bytes)", self.client_address[0], len(data))
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError as e:
                    log.warning("firmware download by %s broke off: %s", self.client_address[0], e)

            def log_message(self, fmt, *args):
                log.debug("firmware server: " + fmt, *args)

        httpd = http.server.ThreadingHTTPServer((self.bind_ip, self.port), Handler)
        httpd.daemon_threads = True
        httpd.socket = ecsp.server_context(self.chain, self.key).wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True, name="omada-firmware").start()
        self._httpd = httpd
        log.info("Omada firmware server on %s:%d", self.bind_ip, self.port)

    def stop(self) -> None:
        if self._httpd:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
