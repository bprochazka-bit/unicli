"""Optional shared site key.

By default every controller makes its own secrets: a random inform key
(authkey) per device at adoption, and a random SSH login for its devices.
A device adopted by one controller can then only be managed by that
controller (or after a factory reset).

With `site_key_file` set, those secrets are derived from one shared
secret instead:

    authkey(mac)  = HMAC-SHA256(key, "unicli-authkey:" + mac)[:16]
    SSH password  = HMAC-SHA256(key, "unicli-ssh-password"), base64url
    SSH hash salt = HMAC-SHA256(key, "unicli-ssh-salt")

so every controller holding the same key file can talk to, and take over,
any device adopted by any of them: e.g. identical, self-contained pods
whose switches get swapped around. Whoever has the key file controls all
of those devices, so keep it mode 0600, root-owned.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import stat

from . import sshutil

MIN_BYTES = 16
DEFAULT_PATH = "/etc/unicli/site.key"


class SiteKeyError(Exception):
    pass


class SiteKey:
    def __init__(self, secret: bytes):
        if len(secret) < MIN_BYTES:
            raise SiteKeyError(f"site key is too short ({len(secret)} bytes; need at least {MIN_BYTES})")
        self._k = secret
        self._creds: dict | None = None

    @classmethod
    def load(cls, path: str) -> "SiteKey":
        try:
            st = os.stat(path)
            with open(path) as f:
                text = f.read().strip()
        except OSError as e:
            raise SiteKeyError(f"site key {path}: {e.strerror}") from None
        if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
            raise SiteKeyError(f"site key {path} is readable by other users; run: chmod 600 {path}")
        try:
            secret = bytes.fromhex(text)
        except ValueError:
            raise SiteKeyError(f"site key {path}: expected hex (create one with: uniclid site-key generate)") \
                from None
        return cls(secret)

    def _mac(self, label: str) -> bytes:
        return hmac.new(self._k, label.encode(), hashlib.sha256).digest()

    @property
    def fingerprint(self) -> str:
        """Safe to show: lets you check that two controllers share a key."""
        h = self._mac("unicli-fingerprint").hex()
        return f"{h[0:4]}-{h[4:8]}-{h[8:12]}-{h[12:16]}"

    def authkey(self, mac: str) -> str:
        return self._mac("unicli-authkey:" + mac.lower()).hex()[:32]

    def ssh_creds(self) -> dict:
        if self._creds is None:
            pw = base64.urlsafe_b64encode(self._mac("unicli-ssh-password")[:15]).decode()
            salt = "".join(sshutil._ITOA64[b % 64] for b in self._mac("unicli-ssh-salt")[:16])
            self._creds = {"username": "admin", "password": pw, "hash": sshutil.sha512_crypt(pw, salt)}
        return self._creds


def generate(path: str = DEFAULT_PATH, force: bool = False) -> SiteKey:
    """Write a new random key (32 bytes, hex) readable only by its owner."""
    secret = secrets.token_bytes(32)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise SiteKeyError(f"{path} already exists (use --force to replace it; devices keyed with the old "
                           "key are re-keyed automatically while they stay connected)") from None
    with os.fdopen(fd, "w") as f:
        f.write(secret.hex() + "\n")
    os.chmod(path, 0o600)
    return SiteKey(secret)
