"""The interface between the controller core and a vendor driver.

The core (unicli/controller.py) owns everything that is the same for every
vendor: the device list, the device-neutral desired configuration
(unicli/devcfg.py), the command queue, events, statistics, clients and the
management API.  A driver owns everything that depends on how a family of
devices is reached and managed: discovery, adoption, the management
protocol, translating the configuration into what the device understands,
and reading the device's status.

Two delivery models fit this interface:

* device-initiated (UniFi): devices contact the controller periodically;
  the driver answers with configuration and queued commands.  `changed` can
  be a no-op, `kick` asks the device to check in now.
* controller-initiated (SSH/SNMP managed switches): the driver connects to
  the device.  `changed` and `kick` start a sync, `tick` polls status.

The raw status a driver reads from a device is stored as JSON in the
device's `last_inform` column; `info` and `ports` turn it into the
normalised form the core and the clients use.
"""

from __future__ import annotations

import json
import threading
from typing import TYPE_CHECKING

from .. import devcfg
from ..errors import APIError

if TYPE_CHECKING:
    from ..controller import Controller

# Everything a driver may support.  The core checks these before queuing a
# command or accepting a configuration, so clients get a clear error.
CAPABILITIES = {
    "locate": "flash the device LED to find it",
    "reboot": "reboot the device",
    "reset": "factory reset the device when forgetting it",
    "upgrade": "firmware upgrade",
    "power_cycle": "power-cycle a PoE port",
    "clear_counters": "clear port counters",
    "poe": "PoE port settings",
    "vlans": "802.1Q VLANs",
    "lags": "link aggregation",
    "mirror": "port mirroring",
    "dot1x": "802.1X port authentication",
    "acl": "access control lists",
    "static_ip": "static management address",
    "ssh_login": "controller-managed SSH login on the device",
}

# Neutral commands -> the capability they need.
ACTIONS = {
    "locate": "locate", "reboot": "reboot", "reset": "reset", "upgrade": "upgrade",
    "power_cycle": "power_cycle", "clear_counters": "clear_counters",
}

# Keys of the normalised port status (Driver.ports).  Drivers fill what they
# know and leave the rest None.
PORT_FIELDS = (
    "port", "name", "enabled", "up", "speed", "full_duplex", "media", "uplink", "stp_state",
    "poe_capable", "poe_mode", "poe_enable", "poe_power", "poe_class",
    "rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors",
    "rx_dropped", "tx_dropped", "mac_count", "macs", "lacp_active", "dot1x_status",
)


def port_status(**kw) -> dict:
    """A normalised port status record; unknown fields are None."""
    bad = set(kw) - set(PORT_FIELDS)
    if bad:
        raise ValueError(f"unknown port fields {sorted(bad)}")
    rec = dict.fromkeys(PORT_FIELDS)
    rec.update(kw)
    if rec["macs"] is None:
        rec["macs"] = []
    if rec["mac_count"] is None:
        rec["mac_count"] = len(rec["macs"])
    return rec


def describe(cmd: dict) -> str:
    """Short text for a neutral command, for events and logs."""
    a = cmd.get("action")
    if a is None:  # queued by an older version
        return cmd.get("cmd") or cmd.get("_type") or "?"
    text = a.replace("_", "-")
    if a == "locate":
        text += " on" if cmd.get("on", True) else " off"
    if cmd.get("port") is not None:
        text += f" port {cmd['port']}"
    if a == "upgrade":
        text += f" from {cmd.get('url')}"
    return text


class Driver:
    name = ""            # stored in devices.driver
    title = ""           # shown to people
    capabilities: frozenset[str] = frozenset()
    poe_modes: tuple[str, ...] = devcfg.POE_MODES
    max_lags = devcfg.MAX_LAGS
    max_mirrors = 1
    default_login = ("", "")  # factory SSH login, for adoption

    def __init__(self, ctl: Controller):
        self.ctl = ctl
        self.s = ctl.s
        self.store = ctl.store
        self.discovering = False  # passive discovery running

    # -- lifecycle ------------------------------------------------------
    def start(self) -> list[str]:
        """Start listeners. Returns warnings to log."""
        return []

    def stop(self) -> None:
        pass

    def tick(self) -> None:
        """Called every few seconds in service mode, without the core lock."""

    def probe(self) -> None:
        """Refresh discovery data (service mode, about once a minute)."""

    def quiet(self, dev: dict) -> bool:
        """True while the device is expected not to answer (e.g. writing
        configuration to flash): the core does not report it offline."""
        return False

    # -- discovery and adoption ------------------------------------------
    def discover(self, timeout: float) -> None:
        """Look for devices; report each with ctl.on_discovery(info, self.name)."""

    def adopt(self, dev: dict | None, host: str | None, username: str | None,
              password: str | None) -> dict:
        raise APIError(f"{self.title} devices cannot be adopted yet")

    # -- status ---------------------------------------------------------
    @staticmethod
    def raw(dev: dict) -> dict:
        return json.loads(dev["last_inform"]) if dev.get("last_inform") else {}

    def info(self, dev: dict) -> dict:
        """Normalised device status: uptime, cpu, mem, temperature, hostname,
        netmask, lldp, plus driver-specific extras.  Values may be None."""
        return {}

    def ports(self, dev: dict) -> list[dict]:
        """Normalised port status, a list of port_status() records."""
        return []

    # -- configuration --------------------------------------------------
    def default_config(self, dev: dict) -> dict:
        inf = self.info(dev)
        return devcfg.default_config(inf.get("hostname") or dev.get("model_display") or dev.get("model") or "",
                                     self.ports(dev))

    def validate(self, cfg: dict, dev: dict) -> dict:
        """Check a configuration against the model and this driver's limits."""
        cfg = devcfg.validate(cfg)
        caps = self.capabilities
        need = []
        if cfg.get("lags") and "lags" not in caps:
            need.append("lags")
        if cfg.get("mirror") and "mirror" not in caps:
            need.append("mirror")
        if (cfg.get("dot1x") or {}).get("enabled") and "dot1x" not in caps:
            need.append("dot1x")
        acl = cfg.get("acl") or {}
        if (acl.get("ip") or acl.get("mac")) and "acl" not in caps:
            need.append("acl")
        if (cfg.get("network") or {}).get("mode") == "static" and "static_ip" not in caps:
            need.append("static_ip")
        if len(cfg.get("vlans", {})) > 1 and "vlans" not in caps:
            need.append("vlans")
        for pidx, p in cfg["ports"].items():
            poe = p.get("poe")
            if poe is not None and poe not in self.poe_modes:
                raise APIError(f"port {pidx}: {self.title} supports PoE modes {', '.join(self.poe_modes)}")
        if len(cfg.get("lags") or {}) > self.max_lags:
            raise APIError(f"{self.title} devices support at most {self.max_lags} LAGs")
        if need:
            raise APIError(f"{self.title} devices do not support: "
                           + ", ".join(CAPABILITIES[n] for n in need))
        return cfg

    def config_changed(self, dev: dict, old: dict | None, new: dict) -> None:
        """The desired configuration changed (core lock held)."""

    def desired_version(self, dev: dict) -> str | None:
        """Identifier of the configuration the device should run, compared
        with devices.cfgversion to tell whether it is in sync."""
        return None

    def sync_status(self, dev: dict) -> tuple[bool, str]:
        """(in sync, reason) for an adopted device without pending commands."""
        want = self.desired_version(dev)
        if want and dev.get("cfgversion") != want:
            return False, "provisioning"
        return True, "in sync"

    def provision(self, dev: dict) -> None:
        """Send the whole configuration again, even if it looks in sync."""

    # -- commands -------------------------------------------------------
    def expand(self, dev: dict, cmd: dict) -> list[dict]:
        """Turn one neutral command into the commands to queue."""
        return [cmd]

    def changed(self, mac: str) -> None:
        """Configuration or commands for the device changed (core lock not
        required).  Controller-initiated drivers start a sync here."""

    def kick(self, dev: dict) -> bool:
        """Ask the device to catch up now. Returns whether that was possible."""
        return False

    def ssh_candidates(self, dev: dict) -> list[tuple[str, str]]:
        c = self.ctl.device_creds()
        cands = [(c["username"], c["password"])]
        if dev.get("adopt_user"):
            cands.append((dev["adopt_user"], dev["adopt_pass"]))
        if self.default_login[0]:
            cands.append(self.default_login)
        return list(dict.fromkeys(cands))


def run_in_thread(fn, *args) -> threading.Thread:
    t = threading.Thread(target=fn, args=args, daemon=True)
    t.start()
    return t
