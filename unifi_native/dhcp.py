"""Optional DHCP/DNS for a dedicated management network, via dnsmasq.

Besides leasing addresses it tells factory-default devices where the
controller is, in the two ways UniFi firmware looks for it:
  * DHCP option 43 (vendor class "ubnt", sub-option 1 = controller IPv4)
  * DNS name "unifi" -> controller (default inform URL http://unifi:8080/inform)
"""

from __future__ import annotations

import ipaddress
import logging
import os
import shutil
import signal
import subprocess
import time

from .settings import Settings, interface_addresses

log = logging.getLogger("unifi_native")


def dnsmasq_args(s: Settings) -> list[str]:
    exe = shutil.which("dnsmasq") or "/usr/sbin/dnsmasq"
    if not os.path.exists(exe):
        raise RuntimeError("dnsmasq is not installed (apt install dnsmasq-base)")
    if not s.interface:
        raise RuntimeError("dhcp needs 'interface' set in the config")
    ctl_ip = s.resolved_inform_host()
    if ctl_ip not in interface_addresses(s.interface):
        raise RuntimeError(f"{ctl_ip} is not an address of {s.interface}")
    start, end = s.dhcp.range_start, s.dhcp.range_end
    if not (start and end):
        net = None
        import json
        out = subprocess.run(["ip", "-j", "-4", "addr", "show", "dev", s.interface],
                             capture_output=True, text=True).stdout
        for link in json.loads(out or "[]"):
            for a in link.get("addr_info", []):
                if a["local"] == ctl_ip:
                    net = ipaddress.IPv4Network(f"{a['local']}/{a['prefixlen']}", strict=False)
        hosts = list(net.hosts()) if net else []
        if len(hosts) < 20:
            raise RuntimeError("set dhcp.range_start/range_end for this small network")
        start, end = str(hosts[len(hosts) // 3]), str(hosts[-2])
    leases = os.path.join(s.state_dir, "dnsmasq.leases")
    args = [
        exe, "--keep-in-foreground", "--log-facility=-", "--conf-file=/dev/null",
        f"--interface={s.interface}", "--bind-interfaces", "--except-interface=lo",
        f"--dhcp-range={start},{end},{s.dhcp.lease_time}",
        f"--dhcp-leasefile={leases}", "--dhcp-authoritative",
        # Gateway = controller. UniFi firmware treats a device whose gateway
        # does not answer as "isolated" and then refuses to apply configs.
        # (Nothing is routed: the controller host need not forward packets.)
        f"--dhcp-option=3,{ctl_ip}",
        f"--dhcp-option=vendor:ubnt,1,{ctl_ip}",           # option 43: controller
        "--pid-file=",
    ]
    if s.dhcp.dns:
        args += ["--port=53", f"--address=/unifi/{ctl_ip}", f"--dhcp-option=6,{ctl_ip}",
                 "--no-hosts", "--domain-needed", "--bogus-priv"]
    else:
        args += ["--port=0", "--dhcp-option=6"]
    return args


class DnsmasqSupervisor:
    def __init__(self, s: Settings):
        self.s = s
        self.proc: subprocess.Popen | None = None
        self.next_start = 0.0

    def start(self) -> None:
        try:
            args = dnsmasq_args(self.s)
        except RuntimeError as e:
            log.error("dhcp disabled: %s", e)
            self.next_start = float("inf")
            return
        log.info("starting dnsmasq on %s", self.s.interface)
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def check(self) -> None:
        if self.proc and self.proc.poll() is not None:
            log.warning("dnsmasq exited with %s; restarting soon", self.proc.returncode)
            self.proc = None
            self.next_start = time.time() + 10
        if self.proc is None and time.time() >= self.next_start:
            self.start()

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def run_foreground(s: Settings) -> int:
    try:
        args = dnsmasq_args(s)
    except RuntimeError as e:
        log.error("%s", e)
        return 1
    os.makedirs(s.state_dir, mode=0o700, exist_ok=True)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    os.execv(args[0], args)
