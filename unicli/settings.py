"""Controller settings (/etc/unicli/config.toml)."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field, fields

DEFAULT_CONFIG = "/etc/unicli/config.toml"


@dataclass
class DHCPSettings:
    enabled: bool = False
    range_start: str = ""
    range_end: str = ""
    lease_time: str = "infinite"  # devices keep their IP while the controller is off
    dns: bool = True               # answer "unifi" -> controller, forward the rest


@dataclass
class Settings:
    # Address devices use to reach the controller. Empty: the address of
    # `interface`, else the first non-loopback IPv4 address.
    inform_host: str = ""
    inform_port: int = 8080
    listen: str = "0.0.0.0"
    # Interface the devices live on (discovery probes, DHCP).
    interface: str = ""
    state_dir: str = "/var/lib/unicli"
    socket: str = "/run/unicli/control.sock"
    socket_group: str = "unicli"    # group allowed to use the control socket ("" = root only)
    readonly_socket: str = "/run/unicli/readonly.sock"
    readonly_group: str = "unicli-ro"   # group allowed to look but not change anything ("" = no such socket)
    inform_interval: int = 10       # seconds between device informs
    stats_interval: int = 60        # seconds between stored stat samples
    stats_retention_days: int = 30
    history_retention_days: int = 365   # client history (unicli clients history)
    offline_after: int = 60         # seconds without inform => offline
    log_level: str = "info"
    # Optional shared site key (see unicli/sitekey.py). Empty: every
    # controller makes its own random device keys and SSH login.
    site_key_file: str = ""
    # With a site key: take over devices that inform with it (adopted by
    # another controller sharing the key). False: list them as pending.
    site_adopt: bool = True
    # Vendor drivers to run (see unicli/drivers).
    drivers: list = field(default_factory=lambda: ["unifi"])
    # OPNsense driver: API key file as OPNsense downloads it, and the SSH
    # key used to assign interfaces (the API cannot).
    opnsense_api_file: str = "/etc/unicli/opnsense-api.txt"
    opnsense_ssh_key: str = "/etc/unicli/opnsense_ssh"
    opnsense_ssh_user: str = "root"
    # Omada access points in controller mode (unicli/drivers/omada_eap/
    # controlled.py): listen for them, with TP-Link's controller certificate
    # chain and key from this directory (kept off the repository).
    omada_controller: bool = False
    omada_cert_dir: str = "/etc/unicli/omada"
    dhcp: DHCPSettings = field(default_factory=DHCPSettings)

    @property
    def db_path(self) -> str:
        return os.path.join(self.state_dir, "state.db")

    @property
    def lock_path(self) -> str:
        return os.path.join(self.state_dir, "controller.lock")

    @property
    def firmware_dir(self) -> str:
        return os.path.join(self.state_dir, "firmware")

    def resolved_inform_host(self) -> str:
        if self.inform_host:
            return self.inform_host
        addrs = interface_addresses(self.interface or None)
        if not addrs:
            raise RuntimeError("cannot determine inform_host (no IPv4 address"
                               + (f" on {self.interface}" if self.interface else "") + "); set it in the config file")
        return addrs[0]

    def inform_url(self) -> str:
        return f"http://{self.resolved_inform_host()}:{self.inform_port}/inform"


def interface_addresses(interface: str | None) -> list[str]:
    import json
    import subprocess
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr", "show"] + (["dev", interface] if interface else []),
                             capture_output=True, text=True, timeout=5).stdout
        return [a["local"] for link in json.loads(out or "[]") if link.get("ifname") != "lo"
                for a in link.get("addr_info", [])]
    except Exception:
        return []


def load(path: str | None = None) -> Settings:
    path = path or os.environ.get("UNICLI_CONFIG", DEFAULT_CONFIG)
    data: dict = {}
    if os.path.exists(path):
        with open(path, "rb") as f:
            data = tomllib.load(f)
    s = Settings()
    known = {f.name for f in fields(Settings)}
    for k, v in data.items():
        if k == "dhcp" and isinstance(v, dict):
            s.dhcp = DHCPSettings(**{dk: dv for dk, dv in v.items() if dk in {f.name for f in fields(DHCPSettings)}})
        elif k in known:
            setattr(s, k, v)
        else:
            raise ValueError(f"{path}: unknown setting {k!r}")
    if not isinstance(s.drivers, list) or not s.drivers or not all(isinstance(d, str) for d in s.drivers):
        raise ValueError(f"{path}: drivers must be a non-empty list of driver names")
    if os.environ.get("UNICLI_STATE_DIR"):
        s.state_dir = os.environ["UNICLI_STATE_DIR"]
    if os.environ.get("UNICLI_SOCKET"):
        s.socket = os.environ["UNICLI_SOCKET"]
    return s
