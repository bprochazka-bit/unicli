"""Web users, their passwords and their sessions.

Users live in a JSON file (users_file; root writes it with `unicli-web user`,
the service only reads it): {"NAME": {"role": "admin"|"readonly",
"password": "scrypt$N$r$p$SALT$HASH"}}. Sessions live in memory: a restart
logs everyone out."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

ROLES = ("admin", "readonly")
SCRYPT = (2 ** 15, 8, 1)          # N, r, p: ~0.1 s and 32 MiB per check
CLASSES = (("lower-case letters", str.islower), ("upper-case letters", str.isupper),
           ("digits", str.isdigit), ("symbols", lambda c: not c.isalnum()))


def check_policy(password: str, min_length: int = 0, min_classes: int = 0) -> None:
    """The password rules of web.toml; both 0 (the default): any non-empty password."""
    if not password:
        raise ValueError("give a password")
    if len(password) < min_length:
        raise ValueError(f"a password has at least {min_length} characters")
    have = [name for name, test in CLASSES if any(test(c) for c in password)]
    if len(have) < min_classes:
        raise ValueError(f"a password mixes at least {min_classes} of: {', '.join(n for n, _ in CLASSES)}"
                         f" (this one has {len(have)})")


def hash_password(password: str) -> str:
    n, r, p = SCRYPT
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=64 * 1024 * 1024, dklen=32)
    b = base64.b64encode
    return f"scrypt${n}${r}${p}${b(salt).decode()}${b(dk).decode()}"


def check_password(password: str, stored: str | None) -> bool:
    """Constant work whether or not the user exists (stored None)."""
    try:
        kind, n, r, p, salt, dk = (stored or "").split("$")
        n, r, p = int(n), int(r), int(p)
        if kind != "scrypt" or n > 2 ** 20:
            raise ValueError
        salt, dk = base64.b64decode(salt), base64.b64decode(dk)
    except ValueError:
        (n, r, p), salt, dk = SCRYPT, b"\0" * 16, b"\1" * 32
        stored = None
    got = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=128 * 1024 * 1024, dklen=len(dk))
    return hmac.compare_digest(got, dk) and stored is not None


class Users:
    """The users file, re-read when it changes."""

    def __init__(self, path: str):
        self.path = path
        self._stamp = None
        self._users: dict = {}
        self._lock = threading.Lock()

    def all(self) -> dict:
        with self._lock:
            try:
                st = os.stat(self.path)
                stamp = (st.st_mtime_ns, st.st_size, st.st_ino)
            except FileNotFoundError:
                self._users, self._stamp = {}, None
                return {}
            if stamp != self._stamp:
                with open(self.path) as f:
                    data = json.load(f)
                self._users = {k: v for k, v in data.items()
                               if isinstance(v, dict) and v.get("role") in ROLES and v.get("password")}
                self._stamp = stamp
            return dict(self._users)

    def get(self, name: str) -> dict | None:
        return self.all().get(name)

    # --- changes (root, from the command line) ---------------------------
    def _write(self, users: dict) -> None:
        d = os.path.dirname(self.path) or "."
        tmp = os.path.join(d, f".{os.path.basename(self.path)}.{os.getpid()}")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(users, f, indent=2, sort_keys=True)
                f.write("\n")
            try:
                import grp
                os.chown(tmp, 0, grp.getgrnam("unicli-web").gr_gid)   # the service reads it
            except (KeyError, OSError):
                pass
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _raw(self) -> dict:
        try:
            with open(self.path) as f:
                return json.load(f)
        except FileNotFoundError:
            return {}

    def set(self, name: str, password: str | None = None, role: str | None = None,
            min_length: int = 0, min_classes: int = 0) -> None:
        if not name or not all(c.isalnum() or c in "._-" for c in name) or len(name) > 64:
            raise ValueError("a user name is letters, digits, '.', '_' and '-'")
        users = self._raw()
        cur = users.get(name, {})
        if role is not None:
            if role not in ROLES:
                raise ValueError(f"role is {' or '.join(ROLES)}")
            cur["role"] = role
        if password is not None:
            check_policy(password, min_length, min_classes)
            cur["password"] = hash_password(password)
        if not cur.get("password") or not cur.get("role"):
            raise ValueError("a new user needs a password and a role")
        users[name] = cur
        self._write(users)

    def remove(self, name: str) -> bool:
        users = self._raw()
        if users.pop(name, None) is None:
            return False
        self._write(users)
        return True


class Throttle:
    """Failed logins: after FREE failures from one address (or for one user
    name), each further attempt waits twice as long, up to MAX seconds."""
    FREE, MAX, FORGET = 5, 900, 3600

    def __init__(self):
        self._fails: dict[str, tuple[int, float]] = {}
        self._lock = threading.Lock()

    def wait(self, *keys: str) -> float:
        now = time.time()
        with self._lock:
            out = 0.0
            for k in keys:
                n, last = self._fails.get(k, (0, 0))
                if n > self.FREE:
                    out = max(out, last + min(2 ** (n - self.FREE), self.MAX) - now)
            return max(out, 0.0)

    def failed(self, *keys: str) -> None:
        now = time.time()
        with self._lock:
            for k in keys:
                n, last = self._fails.get(k, (0, 0))
                self._fails[k] = (0 if now - last > self.FORGET else n) + 1, now
            if len(self._fails) > 10000:      # forget the oldest
                for k, _ in sorted(self._fails.items(), key=lambda kv: kv[1][1])[:5000]:
                    self._fails.pop(k, None)

    def ok(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fails.pop(k, None)


class Sessions:
    def __init__(self, idle: float = 1800, absolute: float = 12 * 3600):
        self.idle, self.absolute = idle, absolute
        self._s: dict[str, dict] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _key(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()   # the store never holds a usable token

    @staticmethod
    def _tag(stored: str | None) -> str:
        return hashlib.sha256((stored or "").encode()).hexdigest()[:16]

    def new(self, user: str, role: str, stored: str | None = None) -> tuple[str, dict]:
        token = secrets.token_urlsafe(32)
        now = time.time()
        s = {"user": user, "role": role, "csrf": secrets.token_urlsafe(32), "created": now, "seen": now,
             "pw": self._tag(stored)}
        with self._lock:
            self._s = {k: v for k, v in self._s.items() if self._alive(v, now)}
            self._s[self._key(token)] = s
        return token, s

    def _alive(self, s: dict, now: float) -> bool:
        return now - s["seen"] < self.idle and now - s["created"] < self.absolute

    def get(self, token: str | None, users: Users | None = None) -> dict | None:
        if not token:
            return None
        now = time.time()
        with self._lock:
            k = self._key(token)
            s = self._s.get(k)
            if s is None:
                return None
            u = users.get(s["user"]) if users is not None else None
            gone = users is not None and (u is None or u["role"] != s["role"] or self._tag(u["password"]) != s["pw"])
            if not self._alive(s, now) or gone:
                self._s.pop(k, None)          # expired, or the user was removed, or changed role or password
                return None
            s["seen"] = now
            return s

    def drop(self, token: str | None) -> None:
        if token:
            with self._lock:
                self._s.pop(self._key(token), None)
