"""SSH access to devices (adoption bootstrap, fast-path reads) and
SHA-512 crypt for the device user database."""

from __future__ import annotations

import hashlib
import logging
import secrets
import shlex

log = logging.getLogger(__name__)

_ITOA64 = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_PERM = [(0, 21, 42), (22, 43, 1), (44, 2, 23), (3, 24, 45), (25, 46, 4),
         (47, 5, 26), (6, 27, 48), (28, 49, 7), (50, 8, 29), (9, 30, 51),
         (31, 52, 10), (53, 11, 32), (12, 33, 54), (34, 55, 13), (56, 14, 35),
         (15, 36, 57), (37, 58, 16), (59, 17, 38), (18, 39, 60), (40, 61, 19),
         (62, 20, 41)]


def sha512_crypt(password: str, salt: str | None = None, rounds: int = 5000) -> str:
    """glibc-compatible $6$ password hash."""
    if salt is None:
        salt = "".join(secrets.choice(_ITOA64) for _ in range(16))
    p = password.encode()
    s = salt.encode()[:16]
    sha = hashlib.sha512
    b = sha(p + s + p).digest()
    a = sha(p + s)
    a.update((b * (len(p) // 64 + 1))[:len(p)])
    i = len(p)
    while i > 0:
        a.update(b if i & 1 else p)
        i >>= 1
    a = a.digest()
    dp = sha(p * len(p)).digest()
    pseq = (dp * (len(p) // 64 + 1))[:len(p)]
    ds = sha(s * (16 + a[0])).digest()
    sseq = (ds * (len(s) // 64 + 1))[:len(s)]
    c = a
    for r in range(rounds):
        h = sha()
        h.update(pseq if r & 1 else c)
        if r % 3:
            h.update(sseq)
        if r % 7:
            h.update(pseq)
        h.update(c if r & 1 else pseq)
        c = h.digest()

    def b64(w: int, n: int) -> str:
        out = ""
        for _ in range(n):
            out += _ITOA64[w & 0x3F]
            w >>= 6
        return out

    enc = "".join(b64((c[x] << 16) | (c[y] << 8) | c[z], 4) for x, y, z in _PERM)
    enc += b64(c[63], 2)
    prefix = "$6$" if rounds == 5000 else "$6$rounds=%d$" % rounds
    return prefix + s.decode() + "$" + enc


class SSHError(Exception):
    pass


class DeviceSSH:
    """Thin paramiko wrapper. Use as a context manager."""

    def __init__(self, host: str, username: str, password: str, port: int = 22, timeout: float = 10):
        self.host, self.username, self.password, self.port, self.timeout = host, username, password, port, timeout
        self.client = None

    def __enter__(self):
        import paramiko
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)
        c = paramiko.SSHClient()
        # Devices regenerate host keys on factory reset; pinning would make
        # adoption of reset devices fail.  Trust is established by authkey.
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            c.connect(self.host, port=self.port, username=self.username, password=self.password,
                      look_for_keys=False, allow_agent=False, timeout=self.timeout,
                      banner_timeout=self.timeout, auth_timeout=self.timeout)
        except Exception as e:
            raise SSHError(f"ssh {self.username}@{self.host}: {e}") from None
        self.client = c
        return self

    def run(self, cmd: str, timeout: float = 30) -> tuple[int, str]:
        # Group the command so stdin redirection applies to all of it (a bare
        # trailing "</dev/null" would only feed the last stage of a pipeline).
        _, out, err = self.client.exec_command("{ " + cmd + "\n} </dev/null", timeout=timeout)
        data = out.read().decode(errors="replace") + err.read().decode(errors="replace")
        return out.channel.recv_exit_status(), data

    def __exit__(self, *exc):
        if self.client:
            self.client.close()


def set_inform(host: str, username: str, password: str, url: str) -> str:
    with DeviceSSH(host, username, password) as s:
        rc, out = s.run("mca-cli-op set-inform " + shlex.quote(url))
        if rc != 0:
            raise SSHError(out.strip() or f"set-inform exited {rc}")
        return out.strip()


def request_inform(host: str, username: str, password: str) -> None:
    """Ask the device to inform right now (used by on-demand mode)."""
    with DeviceSSH(host, username, password, timeout=5) as s:
        s.run("mca-ctrl -t req-inform -r unifi-native", timeout=10)


def mca_dump(host: str, username: str, password: str) -> str:
    with DeviceSSH(host, username, password) as s:
        rc, out = s.run("mca-dump", timeout=30)
        if rc != 0:
            raise SSHError(out.strip())
        return out


def read_default_cfg(host: str, username: str, password: str) -> str | None:
    """The device's factory system.cfg, used as the provisioning baseline."""
    with DeviceSSH(host, username, password) as s:
        rc, out = s.run("cat /tmp/default.cfg 2>/dev/null || cat /etc/default.cfg 2>/dev/null")
        return out if rc == 0 and "=" in out else None


# Firmware 7.x fast-apply bug: switching the management address from static
# back to DHCP restores /etc/sysinit/dhcpc.conf but never re-adds udhcpc to
# /etc/inittab (the static change removed it), so the device is left with no
# IPv4 address and cannot reach the controller again.  This guard, started on
# the device before the change is sent, waits for the new config to be
# running and then performs the non-fast dhcpc plugin start (which writes the
# inittab entry) and reloads init.  It exits after 15 minutes regardless.
DHCP_GUARD_SCRIPT = r"""
i=0
while [ $i -lt 180 ]; do
  sleep 5; i=$((i+1))
  grep -q '^dhcpc.1.status=enabled' /tmp/running.cfg 2>/dev/null || continue
  if ! grep -q '/sbin/udhcpc -i' /etc/inittab; then
    IS_UBNTCONF_FAST_APPLY= ; . /etc/sysinit/dhcpc.conf && plugin_start && init -q
    logger -t unifi-native 'restored the DHCP client after a static->dhcp change'
  fi
  break
done
rm -f /tmp/unifi-native-dhcp-guard.sh
"""


def arm_dhcp_guard(host: str, username: str, password: str) -> None:
    with DeviceSSH(host, username, password, timeout=8) as s:
        ch = s.client.get_transport().open_session()
        ch.exec_command("cat > /tmp/unifi-native-dhcp-guard.sh")
        ch.sendall(DHCP_GUARD_SCRIPT.encode())
        ch.shutdown_write()
        ch.recv_exit_status()
        rc, out = s.run("(setsid sh /tmp/unifi-native-dhcp-guard.sh </dev/null >/dev/null 2>&1 &); "
                        "sleep 1; test -f /tmp/unifi-native-dhcp-guard.sh && echo armed")
        if "armed" not in out:
            raise SSHError(f"could not start the DHCP guard on {host}: {out.strip()}")
