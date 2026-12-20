"""unicli-web: UniCLI's web interface.

A small HTTPS server (Python's standard library only) that serves a
self-contained page and passes its requests to the UniCLI service's control
socket: an admin's to the full socket, a read-only user's to the read-only
one, so the service itself enforces what each may do. It needs the service
(uniclid run) to be running."""
from __future__ import annotations

import argparse
import datetime
import getpass
import http.server
import inspect
import ipaddress
import json
import logging
import mimetypes
import os
import re
import secrets
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

from . import __version__
from .auth import ROLES, Sessions, Throttle, Users, check_password
from unicli.server import READ_ONLY

log = logging.getLogger("unicli-web")
STATIC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")
COOKIE = "__Host-unicli_session"
MAX_BODY = 8 * 1024 * 1024
CALL_TIMEOUT = 1800            # upgrades and mesh adoption take minutes
SECRET_PARAM = re.compile(r"pass|secret|key|token|psk|cert", re.I)


@dataclass
class Config:
    listen: str = "127.0.0.1:8443"
    cert: str = ""                    # PEM files; empty: a self-signed pair in state_dir
    key: str = ""
    users_file: str = "/etc/unicli/web-users.json"
    state_dir: str = "/var/lib/unicli-web"
    unicli_config: str = "/etc/unicli/config.toml"
    session_idle: int = 1800
    session_max: int = 12 * 3600
    password_min_length: int = 0      # 0: no rule (any non-empty password)
    password_min_classes: int = 0     # how many of lower, upper, digits, symbols; 0: no rule
    control_socket: str = ""          # empty: from UniCLI's configuration
    readonly_socket: str = ""
    extra: dict = field(default_factory=dict)


def load_config(path: str) -> Config:
    import tomllib
    c = Config()
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError:
        data = {}
    for k, v in data.items():
        if k in Config.__dataclass_fields__ and k != "extra":
            setattr(c, k, v)
        else:
            raise ValueError(f"{path}: unknown setting {k}")
    for k, hi in (("password_min_length", 1024), ("password_min_classes", 4)):
        v = getattr(c, k)
        if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= hi:
            raise ValueError(f"{path}: {k} is a number from 0 to {hi}")
    if not (c.control_socket and c.readonly_socket):
        try:
            from unicli.settings import load as load_unicli
            s = load_unicli(c.unicli_config)
            c.control_socket = c.control_socket or s.socket
            c.readonly_socket = c.readonly_socket or s.readonly_socket
        except Exception as e:  # noqa: BLE001
            log.warning("UniCLI configuration %s: %s (using the default sockets)", c.unicli_config, e)
            c.control_socket = c.control_socket or "/run/unicli/control.sock"
            c.readonly_socket = c.readonly_socket or "/run/unicli/readonly.sock"
    return c


# ----------------------------------------------------------------------
# the UniCLI service
# ----------------------------------------------------------------------
class ServiceError(Exception):
    pass


def service_call(path: str, method: str, params: dict, timeout: float = CALL_TIMEOUT):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(path)
    except OSError as e:
        s.close()
        if isinstance(e, FileNotFoundError):
            raise ServiceError("the UniCLI service is not running (systemctl start unicli)") from None
        if isinstance(e, ConnectionRefusedError):
            raise ServiceError("the UniCLI service is not running (stale socket)") from None
        if isinstance(e, PermissionError):
            raise ServiceError(f"unicli-web may not use {path} (is it in the unicli and unicli-ro groups?)") from None
        raise
    try:
        with s.makefile("rwb") as f:
            f.write(json.dumps({"method": method, "params": params}).encode() + b"\n")
            f.flush()
            line = f.readline()
    finally:
        s.close()
    if not line:
        raise ServiceError("the UniCLI service closed the connection")
    r = json.loads(line)
    if not r.get("ok"):
        raise ServiceError(r.get("error") or "failed")
    return r["result"]


_methods_cache: list | None = None


def methods() -> list[dict]:
    """Every API method with its parameters and description (for forms)."""
    global _methods_cache
    if _methods_cache is None:
        from unicli.controller import Controller
        out = []
        for name, fn in sorted(inspect.getmembers(Controller, inspect.isfunction)):
            if not name.startswith("api_"):
                continue
            params = []
            for p in list(inspect.signature(fn).parameters.values())[1:]:
                if p.kind == p.VAR_POSITIONAL:
                    continue
                d = p.default
                entry = {"name": p.name, "type": str(p.annotation) if p.annotation is not p.empty else "",
                         "required": d is p.empty and p.kind != p.VAR_KEYWORD, "any": p.kind == p.VAR_KEYWORD}
                if d is not p.empty:
                    try:
                        json.dumps(d)
                        entry["default"] = d
                    except TypeError:
                        entry["default"] = None
                        entry["keep"] = True        # a sentinel: leave it out to keep the current value
                params.append(entry)
            out.append({"name": name[4:], "params": params, "doc": inspect.getdoc(fn) or "",
                        "readonly": name[4:] in READ_ONLY})
        _methods_cache = out
    return _methods_cache


def redact(params):
    if isinstance(params, dict):
        return {k: "***" if SECRET_PARAM.search(str(k)) else redact(v) for k, v in params.items()}
    if isinstance(params, list):
        return [redact(v) for v in params]
    return params


# ----------------------------------------------------------------------
# TLS
# ----------------------------------------------------------------------
def self_signed(state_dir: str) -> tuple[str, str]:
    """A self-signed certificate for this host, made once."""
    cert, key = os.path.join(state_dir, "cert.pem"), os.path.join(state_dir, "key.pem")
    if os.path.exists(cert) and os.path.exists(key):
        return cert, key
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    k = ec.generate_private_key(ec.SECP256R1())
    host = socket.gethostname()
    names = [x509.DNSName(host), x509.DNSName("localhost")]
    try:
        out = subprocess.run(["ip", "-j", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
        for link in json.loads(out or "[]"):
            for a in link.get("addr_info", []):
                ip = ipaddress.ip_address(a["local"])
                if not ip.is_link_local:
                    names.append(x509.IPAddress(ip))
    except Exception:  # noqa: BLE001
        names.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"UniCLI web {host}")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
         .not_valid_after(now + datetime.timedelta(days=825))
         .add_extension(x509.SubjectAlternativeName(names), critical=False)
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .sign(k, hashes.SHA256()))
    os.makedirs(state_dir, mode=0o700, exist_ok=True)
    fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()))
    with open(cert, "wb") as f:
        f.write(c.public_bytes(serialization.Encoding.PEM))
    return cert, key


def fingerprint(cert: str) -> str:
    import hashlib
    with open(cert) as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


# ----------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------
HEADERS = {
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; "
                               "media-src 'self' blob:; connect-src 'self'; font-src 'self'; object-src 'none'; "
                               "base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Strict-Transport-Security": "max-age=31536000",
    "Cache-Control": "no-store",
}


class HTTPError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "unicli-web"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    timeout = 120                     # an idle or slow client

    # -- plumbing ----------------------------------------------------------
    def log_message(self, fmt, *args):   # access log: debug only
        log.debug("%s %s", self.client_address[0], fmt % args)

    def send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(code)
        for k, v in {**HEADERS, **(extra or {})}.items():
            self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def json(self, code: int, data, extra: dict | None = None) -> None:
        self.send(code, json.dumps(data, default=str).encode(), "application/json; charset=utf-8", extra)

    def body(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        if n > MAX_BODY:
            raise HTTPError(413, "request too large")
        if not (self.headers.get("Content-Type") or "").startswith("application/json"):
            raise HTTPError(415, "send JSON")
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise HTTPError(400, "bad JSON") from None
        if not isinstance(data, dict):
            raise HTTPError(400, "send a JSON object")
        return data

    def token(self) -> str | None:
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE:
                return v
        return None

    def session(self, write: bool = False) -> dict:
        s = self.server.sessions.get(self.token(), self.server.users)
        if s is None:
            raise HTTPError(401, "log in")
        if write:
            sent = self.headers.get("X-CSRF-Token") or ""
            if not secrets.compare_digest(sent.encode(), s["csrf"].encode()):
                raise HTTPError(403, "missing or wrong CSRF token (reload the page)")
        return s

    def same_origin(self) -> None:
        """A state-changing request must come from this site's own pages."""
        origin = self.headers.get("Origin")
        if origin is None:
            return
        host = self.headers.get("Host") or ""
        if urllib.parse.urlsplit(origin).netloc != host:
            raise HTTPError(403, "cross-site request refused")

    def socket_for(self, s: dict) -> str:
        return self.server.cfg.control_socket if s["role"] == "admin" else self.server.cfg.readonly_socket

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (ssl.SSLError, ConnectionError, TimeoutError):
            self.close_connection = True

    def dispatch(self, routes: dict):
        path = urllib.parse.urlsplit(self.path).path
        try:
            fn = routes.get(path)
            if fn is None:
                if self.command in ("GET", "HEAD") and path.startswith("/static/"):
                    return self.static(path[len("/static/"):])
                raise HTTPError(404, "not found")
            fn()
        except HTTPError as e:
            self.json(e.code, {"error": str(e)})
        except ServiceError as e:
            self.json(502, {"error": str(e)})
        except (ConnectionError, ssl.SSLError, TimeoutError):
            self.close_connection = True
        except Exception as e:  # noqa: BLE001
            log.exception("request %s failed", path)
            self.json(500, {"error": f"internal error: {type(e).__name__}"})

    def do_GET(self):
        self.dispatch({"/": self.index, "/index.html": self.index, "/api/session": self.get_session,
                       "/api/methods": self.get_methods, "/api/camera/picture": self.camera_picture,
                       "/api/camera/clip": self.camera_clip})

    do_HEAD = do_GET

    def do_POST(self):
        self.dispatch({"/api/login": self.login, "/api/logout": self.logout, "/api/call": self.call})

    # -- pages -------------------------------------------------------------
    def index(self):
        with open(os.path.join(STATIC, "index.html"), "rb") as f:
            self.send(200, f.read(), "text/html; charset=utf-8")

    def static(self, rel: str):
        if not re.fullmatch(r"[A-Za-z0-9_\-]+(/[A-Za-z0-9_\-]+)*\.(js|css|svg|png|ico|woff2)", rel):
            raise HTTPError(404, "not found")
        p = os.path.join(STATIC, rel)
        if not os.path.isfile(p):
            raise HTTPError(404, "not found")
        ctype = {"js": "text/javascript; charset=utf-8", "css": "text/css; charset=utf-8"}.get(
            rel.rsplit(".", 1)[1]) or mimetypes.guess_type(p)[0] or "application/octet-stream"
        with open(p, "rb") as f:
            self.send(200, f.read(), ctype, {"Cache-Control": "no-cache"})

    # -- session -----------------------------------------------------------
    def get_session(self):
        s = self.session()
        self.json(200, {"user": s["user"], "role": s["role"], "csrf": s["csrf"], "version": __version__,
                        "idle": self.server.sessions.idle})

    def login(self):
        self.same_origin()
        d = self.body()
        user, password = str(d.get("user") or ""), str(d.get("password") or "")
        ip = self.client_address[0]
        keys = (f"ip:{ip}", f"user:{user.lower()}")
        wait = self.server.throttle.wait(*keys)
        if wait > 0:
            raise HTTPError(429, f"too many failed logins: wait {int(wait) + 1} s")
        u = self.server.users.get(user) if user else None
        if not check_password(password, u["password"] if u else None) or not password:
            self.server.throttle.failed(*keys)
            log.warning("audit: failed login for %r from %s", user[:64], ip)
            raise HTTPError(401, "wrong user name or password")
        self.server.throttle.ok(*keys)
        self.server.sessions.drop(self.token())
        token, s = self.server.sessions.new(user, u["role"], u["password"])
        log.info("audit: %s (%s) logged in from %s", user, u["role"], ip)
        self.json(200, {"user": user, "role": s["role"], "csrf": s["csrf"], "version": __version__,
                        "idle": self.server.sessions.idle},
                  {"Set-Cookie": f"{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict"})

    def logout(self):
        self.same_origin()
        s = self.server.sessions.get(self.token())
        self.server.sessions.drop(self.token())
        if s:
            log.info("audit: %s logged out", s["user"])
        self.json(200, {"ok": True}, {"Set-Cookie": f"{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0"})

    # -- the API -----------------------------------------------------------
    def get_methods(self):
        s = self.session()
        self.json(200, [m for m in methods() if s["role"] == "admin" or m["readonly"]])

    def call(self):
        self.same_origin()
        s = self.session(write=True)
        d = self.body()
        method, params = d.get("method"), d.get("params") or {}
        if not isinstance(method, str) or not re.fullmatch(r"[a-z][a-z0-9_]*", method) or not isinstance(params, dict):
            raise HTTPError(400, "give a method and its params")
        if s["role"] != "admin" and method not in READ_ONLY:
            raise HTTPError(403, f"{method} changes things or shows secrets: your account is read-only")
        if s["role"] == "admin" and method not in self.server.READS:
            log.info("audit: %s: %s %s", s["user"], method, json.dumps(redact(params), default=str)[:500])
        try:
            r = service_call(self.socket_for(s), method, params)
        except ServiceError as e:
            if s["role"] == "admin" and method not in self.server.READS:
                log.info("audit: %s: %s failed: %s", s["user"], method, e)
            raise HTTPError(400, str(e)) from None
        self.json(200, {"result": r})

    def query(self) -> dict:
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        return {k: v[0] for k, v in q.items()}

    def camera_picture(self):
        s = self.session()
        if s["role"] != "admin":
            raise HTTPError(403, "pictures from recordings are for admins")
        q = self.query()
        try:
            r = service_call(self.socket_for(s), "camera_picture",
                             {"device": q["device"], "start": float(q["start"]), "end": float(q["end"])})
        except (KeyError, ValueError):
            raise HTTPError(400, "give device, start and end") from None
        except ServiceError as e:
            raise HTTPError(400, str(e)) from None
        import base64
        self.send(200, base64.b64decode(r["jpeg"]), "image/jpeg", {"Cache-Control": "private, max-age=3600"})

    def camera_clip(self):
        """A recording: as MP4 for the browser's player (with ffmpeg), else the camera's MPEG-TS."""
        s = self.session()
        if s["role"] != "admin":
            raise HTTPError(403, "recordings are for admins")
        q = self.query()
        try:
            device, start, end = q["device"], int(float(q["start"])), int(float(q["end"]))
        except (KeyError, ValueError):
            raise HTTPError(400, "give device, start and end") from None
        top = os.path.join(self.server.cfg.state_dir, "clips")
        os.makedirs(top, mode=0o700, exist_ok=True)
        work = tempfile.mkdtemp(dir=top)          # ours (the controller saves only into what we own)
        try:
            log.info("audit: %s: recording %s %s", s["user"], device, start)
            try:
                r = service_call(self.socket_for(s), "camera_download",
                                 {"device": device, "start": start, "end": end, "dir": work, "track": False})
            except ServiceError as e:
                raise HTTPError(400, str(e)) from None
            path, ctype, name = r["file"], "video/mp2t", os.path.basename(r["file"])
            if q.get("format") == "mp4" and shutil.which("ffmpeg"):
                mp4 = os.path.join(work, "clip.mp4")
                cmd = ["ffmpeg", "-nostdin", "-loglevel", "error", "-i", path]
                if r.get("audio"):
                    cmd += ["-i", r["audio"], "-map", "0:v:0", "-map", "1:a:0", "-c:a", "aac"]
                else:
                    cmd += ["-map", "0:v:0"]
                cmd += ["-c:v", "copy", "-movflags", "+faststart", mp4]
                if subprocess.run(cmd, capture_output=True, timeout=300).returncode == 0:
                    path, ctype, name = mp4, "video/mp4", name[:-3] + ".mp4"
            size = os.path.getsize(path)
            self.send_response(200)
            for k, v in HEADERS.items():
                self.send_header(k, v)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(size))
            disp = "inline" if q.get("format") == "mp4" else "attachment"
            self.send_header("Content-Disposition", f'{disp}; filename="{re.sub(r"[^A-Za-z0-9._-]", "_", name)}"')
            self.end_headers()
            with open(path, "rb") as f:
                shutil.copyfileobj(f, self.wfile, 1 << 20)
        finally:
            shutil.rmtree(work, ignore_errors=True)


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    READS: frozenset = frozenset()

    def __init__(self, addr, cfg: Config, ctx: ssl.SSLContext | None):
        host = addr[0]
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.cfg = cfg
        self.users = Users(cfg.users_file)
        self.sessions = Sessions(cfg.session_idle, cfg.session_max)
        self.throttle = Throttle()
        self.READS = frozenset(READ_ONLY | {"wait", "get_config", "get_section", "networks", "templates",
                                            "template_get", "alert_config", "radius_list", "radius_user_list",
                                            "radius_mac_list", "radius_cert_list", "radius_ca", "backup_show",
                                            "firmware_cache", "raw", "camera_clips", "camera_archive"})
        super().__init__(addr, Handler)
        if ctx is not None:
            self.socket = ctx.wrap_socket(self.socket, server_side=True, do_handshake_on_connect=False)

    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(Handler.timeout)
        return sock, addr


def parse_listen(s: str) -> tuple[str, int]:
    m = re.fullmatch(r"\[?([0-9A-Za-z.:\-]*?)\]?:(\d+)", s)
    if not m:
        raise ValueError(f"listen: give HOST:PORT, not {s!r}")
    return m.group(1) or "0.0.0.0", int(m.group(2))


def make_server(cfg: Config) -> Server:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    cert, key = (cfg.cert, cfg.key) if cfg.cert else self_signed(cfg.state_dir)
    ctx.load_cert_chain(cert, key)
    srv = Server(parse_listen(cfg.listen), cfg, ctx)
    srv.cert_file = cert
    return srv


# ----------------------------------------------------------------------
# command line
# ----------------------------------------------------------------------
def cmd_run(cfg: Config, a) -> int:
    srv = make_server(cfg)
    host, port = srv.server_address[:2]
    log.info("unicli-web %s on https://%s:%s/ (certificate SHA-256 %s)", __version__,
             f"[{host}]" if ":" in host else host, port, fingerprint(srv.cert_file))
    if not srv.users.all():
        log.warning("no users yet: add one with  sudo unicli-web user add NAME --role admin")
    srv.serve_forever()
    return 0


def _read_password(a) -> str:
    if a.password_stdin:
        return sys.stdin.readline().rstrip("\n")
    p = getpass.getpass("password: ")
    if p != getpass.getpass("again: "):
        raise ValueError("the passwords differ")
    return p


def cmd_user(cfg: Config, a) -> int:
    users = Users(cfg.users_file)
    if a.action == "list":
        for name, u in sorted(users.all().items()):
            print(f"{name:24} {u['role']}")
        return 0
    if not a.name:
        raise ValueError("give a user name")
    if a.action == "remove":
        if not users.remove(a.name):
            raise ValueError(f"no user {a.name}")
        print(f"removed {a.name} (logged out at their next request)")
        return 0
    exists = users.get(a.name) is not None
    if a.action == "add" and exists:
        raise ValueError(f"{a.name} exists (use: passwd, or role)")
    if a.action in ("passwd", "role") and not exists:
        raise ValueError(f"no user {a.name}")
    if a.action == "role":
        users.set(a.name, role=a.role or "admin")
    else:
        users.set(a.name, password=_read_password(a), role=a.role or (None if exists else "admin"),
                  min_length=cfg.password_min_length, min_classes=cfg.password_min_classes)
    print(f"{a.action}: {a.name} ({users.get(a.name)['role']})")
    return 0


def cmd_cert(cfg: Config, a) -> int:
    cert = cfg.cert or os.path.join(cfg.state_dir, "cert.pem")
    print(f"{cert}\nSHA-256 {fingerprint(cert)}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="unicli-web", description=__doc__.split("\n\n")[0])
    ap.add_argument("-c", "--config", default="/etc/unicli/web.toml")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="serve the web interface")
    u = sub.add_parser("user", help="web users: list, add, passwd, role, remove")
    u.add_argument("action", choices=("list", "add", "passwd", "role", "remove"))
    u.add_argument("name", nargs="?")
    u.add_argument("--role", choices=ROLES, help="admin (everything an admin of UniCLI may do) or readonly")
    u.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    sub.add_parser("cert", help="show the certificate's fingerprint (to check the browser's warning)")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s" if os.isatty(2) else "%(levelname)s %(message)s")
    try:
        cfg = load_config(a.config)
        return {"run": cmd_run, "user": cmd_user, "cert": cmd_cert}[a.cmd](cfg, a)
    except (ValueError, OSError) as e:
        print(f"unicli-web: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
