"""Runtime shared by service and on-demand modes, the inform HTTP server,
the control socket, and the service daemon entry point (uniclid) of UniCLI."""

from __future__ import annotations

import argparse
import fcntl
import grp
import http.server
import json
import logging
import os
import signal
import socket
import socketserver
import struct
import sys
import threading
import time

from . import __version__, dhcp, radiusd, sitekey
from .drivers.unifi import inform
from .controller import APIError, Controller
from .settings import Settings, load
from .store import Store

log = logging.getLogger("unicli")


class Busy(Exception):
    pass


# ----------------------------------------------------------------------
# inform HTTP server
# ----------------------------------------------------------------------
class _InformHandler(http.server.BaseHTTPRequestHandler):
    server_version = "UniCLI/" + __version__
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # route to logging
        log.debug("http %s " + fmt, self.client_address[0], *args)

    def _reply(self, code: int, body: bytes = b"", ctype: str = "application/x-binary"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_POST(self):
        if self.path.split("?")[0] != "/inform":
            return self._reply(404)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= 4 * 1024 * 1024:
                return self._reply(400)
            raw = self.rfile.read(n)
            unifi = self.server.controller.drivers.get("unifi")
            if unifi is None:
                return self._reply(404)
            resp = unifi.handle_inform(raw, self.client_address[0])
        except inform.InformError as e:
            log.warning("bad inform from %s: %s", self.client_address[0], e)
            return self._reply(400)
        except Exception:
            log.exception("inform handling failed")
            return self._reply(500)
        if resp is None:
            return self._reply(404)
        self._reply(200, resp)

    def do_GET(self):
        # firmware files for "upgrade --file"
        if self.path.startswith("/firmware/"):
            name = os.path.basename(self.path[len("/firmware/"):])
            path = os.path.join(self.server.controller.s.firmware_dir, name)
            if name and os.path.isfile(path):
                size = os.path.getsize(path)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.end_headers()
                with open(path, "rb") as f:
                    while chunk := f.read(65536):
                        self.wfile.write(chunk)
                return
        self._reply(404)


class InformServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, controller: Controller):
        self.controller = controller
        super().__init__(addr, _InformHandler)

    def handle_error(self, request, client_address):
        # devices drop their connection while applying configuration
        if isinstance(sys.exc_info()[1], (ConnectionResetError, BrokenPipeError, TimeoutError)):
            log.debug("inform connection from %s dropped: %s", client_address[0], sys.exc_info()[1])
            return
        super().handle_error(request, client_address)


# ----------------------------------------------------------------------
# runtime: lock + store + controller + inform server + discovery
# ----------------------------------------------------------------------
class Runtime:
    def __init__(self, settings: Settings, service: bool):
        self.s = settings
        os.makedirs(settings.state_dir, mode=0o700, exist_ok=True)
        self._lockf = open(settings.lock_path, "a+")
        try:
            fcntl.flock(self._lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self._lockf.close()
            raise Busy("another controller instance owns " + settings.state_dir) from None
        self._lockf.seek(0)
        self._lockf.truncate()
        self._lockf.write(f"{os.getpid()} {'service' if service else 'on-demand'}\n")
        self._lockf.flush()
        self.store = Store(settings.db_path)
        try:
            self.controller = Controller(settings, self.store, service=service)
        except (sitekey.SiteKeyError, ValueError):
            self.store.close()
            self._lockf.close()
            raise
        try:
            self.http = InformServer((settings.listen, settings.inform_port), self.controller)
        except OSError as e:
            self.store.close()
            self._lockf.close()
            raise Busy(f"cannot listen on port {settings.inform_port}: {e.strerror}") from None
        self._http_thread = threading.Thread(target=self.http.serve_forever, name="inform", daemon=True)
        self._http_thread.start()
        for w in self.controller.start():
            log.warning("%s", w)

    def close(self) -> None:
        self.controller.stop()
        self.http.shutdown()
        self.http.server_close()
        self.store.close()
        self._lockf.close()


# ----------------------------------------------------------------------
# control socket
# ----------------------------------------------------------------------
# what the read-only socket serves: methods that change nothing, start no
# network activity beyond polling, and return no secrets (passphrases, keys,
# notifier addresses, device configs). Anything else needs the full socket.
READ_ONLY = frozenset({
    "status", "devices", "device", "ports", "stats", "events", "topology", "drivers",
    "clients", "hosts", "host_history", "hosts_new", "alerts", "network_status",
    "dhcp", "dhcp_leases", "dhcp_log", "drift_status", "firmware_status", "backup_list",
    "camera_clips", "mesh", "metrics", "kvm",
})


def dispatch(ctl: Controller, method: str, params: dict, readonly: bool = False):
    if readonly:
        name = method.replace("-", "_")
        if name not in READ_ONLY or (name == "mesh" and params.get("action", "status") != "status"):
            raise APIError(f"read-only access: {method} needs the full control socket "
                           "(root or the socket_group)")
    fn = getattr(ctl, "api_" + method.replace("-", "_"), None)
    if fn is None:
        raise APIError(f"unknown method {method}")
    return fn(**params)


class _ControlHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:   # who is asking: some settings (commands run as root) are for root only
            self.server.controller.caller.uid = struct.unpack(
                "3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))[1]
        except OSError:
            self.server.controller.caller.uid = -1
        for line in self.rfile:
            try:
                req = json.loads(line)
                result = dispatch(self.server.controller, req["method"], req.get("params") or {},
                                  readonly=self.server.readonly)
                resp = {"ok": True, "result": result}
            except (APIError, TypeError, ValueError, KeyError) as e:
                resp = {"ok": False, "error": str(e)}
            except Exception as e:  # noqa: BLE001
                log.exception("control request failed")
                resp = {"ok": False, "error": f"internal error: {e}"}
            self.wfile.write(json.dumps(resp, default=str).encode() + b"\n")
            self.wfile.flush()


class ControlServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def __init__(self, path: str, controller: Controller, group: str = "", readonly: bool = False):
        self.controller = controller
        self.readonly = readonly
        os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
        if os.path.exists(path):
            os.unlink(path)
        super().__init__(path, _ControlHandler)
        gid = None
        if group:
            try:
                gid = grp.getgrnam(group).gr_gid
            except KeyError:
                log.warning("%s %r does not exist: %s is for root only",
                            "readonly_group" if readonly else "socket_group", group, path)
        if gid is not None:
            os.chown(path, -1, gid)
            os.chmod(path, 0o660)
        else:
            os.chmod(path, 0o600)


# ----------------------------------------------------------------------
# service daemon
# ----------------------------------------------------------------------
def setup_logging(level: str) -> None:
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO),
                        format="%(asctime)s %(levelname)s %(message)s" if os.isatty(2)
                        else "%(levelname)s %(message)s")


def run_service(settings: Settings) -> int:
    try:
        rt = Runtime(settings, service=True)
    except (Busy, sitekey.SiteKeyError, ValueError) as e:
        log.error("%s", e)
        return 1
    ctl = rt.controller
    ctrl = ControlServer(settings.socket, ctl, settings.socket_group)
    threading.Thread(target=ctrl.serve_forever, name="control", daemon=True).start()
    ro = None
    if settings.readonly_group and settings.readonly_socket:
        ro = ControlServer(settings.readonly_socket, ctl, settings.readonly_group, readonly=True)
        threading.Thread(target=ro.serve_forever, name="control-ro", daemon=True).start()
    dnsmasq = dhcp.DnsmasqSupervisor(settings) if settings.dhcp.enabled else None
    if dnsmasq:
        dnsmasq.start()
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    log.info("UniCLI %s service started; inform URL %s, control socket %s",
             __version__, settings.inform_url(), settings.socket)
    ctl.store.event(None, "controller", "service started")
    last_probe = 0.0
    while not stop.wait(5):
        try:
            ctl.maintenance()
            if dnsmasq:
                dnsmasq.check()
            if time.time() - last_probe > 60:
                ctl.probe()  # keeps discovery data fresh
                last_probe = time.time()
        except Exception:
            log.exception("maintenance failed")
    log.info("stopping")
    ctl.store.event(None, "controller", "service stopped")
    if dnsmasq:
        dnsmasq.stop()
    for srv, path in ((ctrl, settings.socket), (ro, settings.readonly_socket)):
        if srv is None:
            continue
        srv.shutdown()
        srv.server_close()
        try:
            os.unlink(path)
        except OSError:
            pass
    rt.close()
    return 0


def site_key_cmd(a, settings) -> int:
    path = a.path or settings.site_key_file or sitekey.DEFAULT_PATH
    try:
        if a.action == "generate":
            k = sitekey.generate(path, force=a.force)
            print(f"wrote {path} (fingerprint {k.fingerprint})")
            if settings.site_key_file != path:
                print(f'enable it: add  site_key_file = "{path}"  to the config file, then restart uniclid')
            print("copy the same file (mode 600) to every controller that should share devices")
        else:
            print(sitekey.SiteKey.load(path).fingerprint)
    except sitekey.SiteKeyError as e:
        print(f"uniclid: {e}", file=sys.stderr)
        return 1
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="uniclid", description="UniCLI controller service")
    ap.add_argument("-c", "--config", help="config file (default /etc/unicli/config.toml)")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("run", help="run the controller service (default)")
    sub.add_parser("dhcp", help="run only the management-network DHCP/DNS server")
    sub.add_parser("radius", help="run the built-in RADIUS server (FreeRADIUS; see unicli radius server)")
    sub.add_parser("check-config", help="validate the config file and print effective settings")
    p = sub.add_parser("site-key", help="create or inspect the optional shared site key")
    p.add_argument("action", choices=["generate", "show"])
    p.add_argument("path", nargs="?", help="key file (default: site_key_file from the config, else "
                                            + sitekey.DEFAULT_PATH + ")")
    p.add_argument("--force", action="store_true", help="generate: replace an existing key")
    a = ap.parse_args(argv)
    settings = load(a.config)
    setup_logging("debug" if a.verbose else settings.log_level)
    if a.cmd == "check-config":
        from dataclasses import asdict
        print(json.dumps(asdict(settings), indent=2))
        print("inform URL:", settings.inform_url())
        if settings.site_key_file:
            try:
                print("site key:", sitekey.SiteKey.load(settings.site_key_file).fingerprint)
            except sitekey.SiteKeyError as e:
                print(f"uniclid: {e}", file=sys.stderr)
                return 1
        return 0
    if a.cmd == "site-key":
        return site_key_cmd(a, settings)
    if a.cmd == "dhcp":
        return dhcp.run_foreground(settings)
    if a.cmd == "radius":
        return radiusd.run_foreground(settings)
    return run_service(settings)


if __name__ == "__main__":
    raise SystemExit(main())
