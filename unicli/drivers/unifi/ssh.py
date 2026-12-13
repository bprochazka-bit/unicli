"""UniFi-specific SSH helpers: adoption bootstrap, inform requests and
the static->DHCP workaround."""

from __future__ import annotations

import shlex

from ...sshutil import DeviceSSH, SSHError


def set_inform(host: str, username: str, password: str, url: str) -> str:
    with DeviceSSH(host, username, password) as s:
        rc, out = s.run("mca-cli-op set-inform " + shlex.quote(url))
        if rc != 0:
            raise SSHError(out.strip() or f"set-inform exited {rc}")
        return out.strip()


def request_inform(host: str, username: str, password: str) -> None:
    """Ask the device to inform right now (used by on-demand mode)."""
    with DeviceSSH(host, username, password, timeout=5) as s:
        s.run("mca-ctrl -t req-inform -r unicli", timeout=10)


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
    logger -t unicli 'restored the DHCP client after a static->dhcp change'
  fi
  break
done
rm -f /tmp/unicli-dhcp-guard.sh
"""


def arm_dhcp_guard(host: str, username: str, password: str) -> None:
    with DeviceSSH(host, username, password, timeout=8) as s:
        ch = s.client.get_transport().open_session()
        ch.exec_command("cat > /tmp/unicli-dhcp-guard.sh")
        ch.sendall(DHCP_GUARD_SCRIPT.encode())
        ch.shutdown_write()
        ch.recv_exit_status()
        rc, out = s.run("(setsid sh /tmp/unicli-dhcp-guard.sh </dev/null >/dev/null 2>&1 &); "
                        "sleep 1; test -f /tmp/unicli-dhcp-guard.sh && echo armed")
        if "armed" not in out:
            raise SSHError(f"could not start the DHCP guard on {host}: {out.strip()}")
