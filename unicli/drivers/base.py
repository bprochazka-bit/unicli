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
    # The configuration settings this driver applies, for templates saved
    # from its devices (None: all of them; see unicli/templates.py).
    template_keys: tuple[str, ...] | None = None
    template_port_keys: tuple[str, ...] | None = None
    site_role: str | None = None  # "router", "switch" or "ap": its part of the site networks
    kind: str | None = None       # what to call a device without a site role (e.g. "camera")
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

    def role(self, dev: dict) -> str | None:
        """The device's part of the site networks (drivers covering several
        kinds of device decide per device)."""
        return self.site_role

    def device_kind(self, dev: dict) -> str | None:
        """What the device is, for people: its site role, or the driver's kind."""
        return self.role(dev) or self.kind

    def caps(self, dev: dict) -> frozenset[str]:
        """What the device supports (see capabilities)."""
        return self.capabilities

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
    def local_login(self, dev: dict) -> dict:
        """The device's own login as UniCLI keeps it: {username, password, note}."""
        if not dev.get("adopt_pass"):
            raise APIError("UniCLI keeps no login for this device")
        return {"username": dev.get("adopt_user") or "", "password": dev["adopt_pass"], "note": "its web login"}

    def default_config(self, dev: dict) -> dict:
        inf = self.info(dev)
        return devcfg.default_config(inf.get("hostname") or dev.get("model_display") or dev.get("model") or "",
                                     self.ports(dev))

    def validate(self, cfg: dict, dev: dict) -> dict:
        """Check a configuration against the model and this driver's limits."""
        cfg = devcfg.validate(cfg)
        caps = self.caps(dev)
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

    def firmware_check(self, dev: dict, fresh: bool = False) -> dict | None:
        """Is newer firmware out?  {"latest", "available" (True/False/None:
        unknown), "url" (for unicli upgrade --url), "note"}; None: no online
        source for this kind of device."""
        return None

    def drift(self, dev: dict) -> list[str] | None:
        """What the device runs that differs from UniCLI's configuration of
        it, read back from the device (someone changed it there): [] when
        nothing differs, None when this driver cannot tell. Only asked for a
        device that is in sync (UniCLI's last configuration was applied)."""
        return None

    def backup(self, dev: dict) -> list[tuple[str, bytes]]:
        """Files of the device's own configuration for a backup:
        [(file name, content)].  UniCLI's configuration of the device is
        always saved besides; drivers add what the device itself holds."""
        return []

    def end_session(self, dev: dict, station: str, port: str | None) -> str | None:
        """End a RADIUS-authorized session (802.1X / MAC authentication)
        of station on this device, so it has to log in again.  Returns
        None when ended, "none" when the device had no such session; raises
        on failure; NotImplementedError when the device cannot do it."""
        raise NotImplementedError

    def clients(self, dev: dict, ports: list[dict]) -> list[dict]:
        """Learned clients: dicts with mac, port, vlan, ip; access points
        add ssid, band (2g, 5g, 6g), signal (dBm) and hostname where they
        know them; vendor: the manufacturer, where the device names it."""
        return [{**c, "port": p["port"]} for p in ports for c in p["macs"]]

    # -- site networks (unicli/networks.py) --------------------------------
    def network_state(self, dev: dict, nets: dict) -> dict[str, tuple[str, str]]:
        """VLAN id -> (state, detail) for this device's part of each site
        network; state is ok, pending, missing or error."""
        return {}

    # -- which site networks an access point serves (unicli serve) ---------
    def site_networks(self, dev: dict) -> bool | list[int]:
        """True (all), False (none) or the VLAN ids (0 untagged) of the site
        networks whose SSIDs this device broadcasts. Access points start
        with none: they serve a network only when told to."""
        return True

    def set_site_networks(self, dev: dict, value: bool | list[int]) -> None:
        raise APIError(f"{self.title} devices broadcast no site SSIDs")

    def serves(self, dev: dict, vid) -> bool:
        sn = self.site_networks(dev)
        return sn if isinstance(sn, bool) else int(vid) in sn

    def served_networks(self, dev: dict) -> dict:
        return {vid: n for vid, n in self.ctl.networks().items() if self.serves(dev, vid)}

    # -- physical topology (unicli/topology.py) ----------------------------
    def leases_seen(self, dev: dict) -> list[dict]:
        """DHCP leases ({mac, ip}) in the device's last status (routers)."""
        return []

    def stable_mac(self, dev: dict) -> str | None:
        """The MAC this device should be kept under, when the one it was
        adopted with is not its own hardware's (None: it is fine)."""
        return None

    def identity(self, raw: dict) -> set[str] | None:
        """Stable identifiers the device's own status names (lower-case MACs
        of its hardware, serials as "kind:value"); None: it names none. Every
        poll must share one with what the device named before (or name the
        MAC UniCLI keeps it under), or the answer is another device's."""
        return None

    def macs(self, dev: dict) -> dict[str, int | None]:
        """The device's own MAC addresses -> the port each belongs to (None:
        the device as a whole).  Used to recognise the device in other
        devices' MAC tables and LLDP data."""
        return {dev["mac"]: None}

    def fdb(self, dev: dict) -> dict[int, set[str]] | None:
        """Forwarding table: port -> MACs learned there.  None when the
        device has none; ports absent from the dict are unknown."""
        return None

    def dhcp_scopes(self, dev: dict) -> list[dict]:
        """DHCP scopes the device serves, UniCLI's or not: [{vid (site network
        key or None), backend, interface, start, end, ours, active, why,
        uuid, router_subnet, reservations: [{mac, ip, name, ours, extra,
        uuid, backend}]}]."""
        return []

    def dhcp_leases(self, dev: dict) -> list[dict]:
        """The device's DHCP leases now: [{backend, ip, mac, hostname, expire
        (epoch), interface, vid, fixed, active}]."""
        return []

    def dhcp_log(self, dev: dict, query: str = "", limit: int = 200) -> list[dict]:
        """Recent DHCP activity: [{ts (epoch), event, ip, mac, hostname,
        interface, vid, backend, detail}], oldest first."""
        return []

    def wireless_uplink(self, dev: dict) -> str | None:
        """The MAC of the device this one reaches the network through over
        the air (a mesh parent), or None (wired, or not known)."""
        return None

    def fdb_partial(self, dev: dict) -> set:
        """Ports whose fdb() entries are layer-3 neighbours only (ARP), not
        a full forwarding table."""
        return set()

    def lldp(self, dev: dict) -> list[dict]:
        """LLDP neighbours: [{"port": local port, "chassis": MAC or id,
        "port_id": remote port id, "name": remote system name}]."""
        return []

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


class PushDriver(Driver):
    """A driver that connects to its devices: status is polled every
    poll_interval seconds (service mode) or on kick, and configuration is
    applied in a background job whenever it changes.

    Subclasses implement poll(dev) -> (raw, fields) and apply(dev), and
    a desired_version that covers everything apply() pushes."""

    poll_interval = 30
    retry_interval = 120

    def __init__(self, ctl):
        super().__init__(ctl)
        self._jobs: set[str] = set()
        self._again: dict[str, bool] = {}
        self._last_poll: dict[str, float] = {}
        self._last_try: dict[str, float] = {}
        self._jlock = threading.Lock()
        self._queued: set[str] = set()  # sync requested, job not started yet

    def poll(self, dev: dict) -> tuple[dict, dict]:
        raise NotImplementedError

    def apply(self, dev: dict) -> None:
        raise NotImplementedError

    def _job(self, mac: str, sync: bool) -> None:
        with self._jlock:
            if mac in self._jobs:
                self._again[mac] = self._again.get(mac, False) or sync
                return
            self._jobs.add(mac)
        try:
            while True:
                self._run(mac, sync)
                with self._jlock:
                    if mac not in self._again:
                        self._jobs.discard(mac)
                        break
                    sync = self._again.pop(mac)
        except BaseException:
            with self._jlock:
                self._jobs.discard(mac)
                self._again.pop(mac, None)
            raise
        finally:
            with self.ctl.lock:
                self.ctl.cond.notify_all()

    def _run(self, mac: str, sync: bool) -> None:
        import logging
        import time
        log = logging.getLogger("unicli")
        ctl, store = self.ctl, self.store
        self._queued.discard(mac)
        dev = store.get_device(mac)
        if not dev or dev["state"] != "adopted":
            return
        if sync:
            want = self.desired_version(dev)
            if want and dev.get("cfgversion") != want:
                self._last_try[mac] = time.time()
                try:
                    self.apply(dev)
                except Exception as e:  # noqa: BLE001
                    msg = str(e) or e.__class__.__name__
                    log.warning("%s: applying configuration failed: %s", mac, msg)
                    with ctl.lock:
                        if dev.get("provision_error") != msg:
                            store.event(mac, "provision_failed", msg)
                        # a failed apply may have changed part of the device: its
                        # state is unknown, so any configuration is applied next
                        store.upsert_device(mac, provision_error=msg, cfgversion=None)
                else:
                    with ctl.lock:
                        store.upsert_device(mac, cfgversion=want, provisioned_at=time.time(), provision_error=None)
                        store.event(mac, "provisioned", f"configuration {want} in place")
        self._last_poll[mac] = time.time()
        dev = store.get_device(mac)
        try:
            raw, fields = self.poll(dev)
        except Exception as e:  # noqa: BLE001
            log.warning("%s: status poll failed: %s", mac, e)
            return
        if not self.same_device(dev, raw, dev["ip"]):
            return
        with ctl.lock:
            now = store.get_device(mac)
            if now and now.get("ip") != dev.get("ip") and fields.get("ip") != now.get("ip"):
                return       # it was followed to another address while this poll ran: this answer is stale
            ctl.observe(mac, raw, **fields)

    IDENTITY_NOTE = 3600     # seconds between two "another device answers there" events per device

    def same_device(self, dev: dict, raw: dict, ip: str | None, anchor: bool = True) -> bool:
        """Is the answer at ip the device UniCLI keeps as dev? (identity()) What a
        device names the first time is remembered (anchor: only at the address
        UniCLI already knows it at; a new address must prove it)."""
        import time
        ids = self.identity(raw)
        if not ids:
            return True
        ids = {str(i).lower() for i in ids}
        mac = dev["mac"]
        key = f"identity:{mac}"
        known = set(self.store.get_setting(key) or [])
        if mac in ids or (anchor and not known) or known & ids:
            if not ids <= known:
                self.store.set_setting(key, sorted(known | ids)[-64:])
            return True
        notes = self.__dict__.setdefault("_identity_notes", {})
        if time.time() - notes.get(mac, 0) >= self.IDENTITY_NOTE:
            notes[mac] = time.time()
            with self.ctl.lock:
                self.store.event(mac, "identity", f"another device answers at {ip} (it names "
                                 f"{', '.join(sorted(ids)[:3])}); its status is not taken as {dev.get('name') or mac}'s")
        return False

    def try_address(self, dev: dict, ip: str) -> bool:
        """The device's MAC was seen at another address while it is missing:
        poll it there, and if it answers (naming the same MAC, for drivers
        whose status says), record the address and its status."""
        import logging
        mac = dev["mac"]
        try:
            raw, fields = self.poll({**dev, "ip": ip})
        except Exception:  # noqa: BLE001
            return False
        if not self.same_device(dev, raw, ip, anchor=False):
            return False
        with self.ctl.lock:
            self.store.upsert_device(mac, ip=ip)
            self.store.event(mac, "moved", f"found at {ip} by its MAC (was {dev.get('ip')})")
            self.ctl.observe(mac, raw, **{**fields, "ip": ip})
        logging.getLogger("unicli").warning("%s: found at %s (was %s)", mac, ip, dev.get("ip"))
        return True

    def changed(self, mac: str) -> None:
        self._queued.add(mac)
        run_in_thread(self._job, mac, True)

    def kick(self, dev: dict) -> bool:
        run_in_thread(self._job, dev["mac"], True)
        return True

    def provision(self, dev: dict) -> None:
        self.store.upsert_device(dev["mac"], cfgversion=None)

    def tick(self) -> None:
        import time
        now = time.time()
        for dev in self.store.devices():
            if dev.get("driver") != self.name or dev["state"] != "adopted":
                continue
            mac = dev["mac"]
            if now - self._last_poll.get(mac, 0) < self.poll_interval:
                continue
            want = self.desired_version(dev)
            sync = bool(want and dev.get("cfgversion") != want
                        and now - self._last_try.get(mac, 0) >= self.retry_interval)
            self._last_poll[mac] = now
            run_in_thread(self._job, mac, sync)

    def sync_status(self, dev: dict) -> tuple[bool, str]:
        want = self.desired_version(dev)
        if dev["mac"] in self._jobs or dev["mac"] in self._queued:
            return False, "applying"
        if want and dev.get("cfgversion") != want:
            if dev.get("provision_error"):
                return False, "rejected: " + dev["provision_error"]
            return False, "provisioning"
        return True, "in sync"
