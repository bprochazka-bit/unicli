"""Device configuration model and rendering to the firmware's system.cfg.

A device's desired configuration is a JSON document::

    {
      "name": "core-switch",
      "led": true,
      "management_vlan": 1,
      "ntp": ["0.ubnt.pool.ntp.org"],
      "syslog": {"host": "", "port": 514},
      "stp": {"enabled": true, "version": "rstp", "priority": 32768},
      "lldp": true,
      "jumbo": false,
      "snmp": {"enabled": false, "community": "public", "location": "", "contact": ""},
      "vlans": {"1": {"name": "default"}, "20": {"name": "iot"}},
      "ports": {
        "1": {"name": "Port 1", "enabled": true, "poe": "auto",
              "native_vlan": 1, "tagged": "all", "isolation": false, "speed": "auto"}
      }
    }

"tagged" is "all" (every defined VLAN except the native one), "none", or a
list of VLAN ids.  Speed is "auto" or "<10|100|1000|2500|10000>-<full|half>".
"""

from __future__ import annotations

import copy
import hashlib
import re

BUILTIN_BASELINE = """\
mgmt.flavor=ace
httpd.status=disabled
radio.status=disabled
bridge.status=disabled
netconf.status=enabled
netconf.1.status=enabled
netconf.1.devname=eth0
netconf.1.ip=0.0.0.0
netconf.1.autoip.status=disabled
netconf.1.up=enabled
dhcpd.status=disabled
dhcpd.1.status=disabled
dhcpc.status=enabled
dhcpc.1.status=enabled
dhcpc.1.devname=eth0
route.status=enabled
ebtables.status=disabled
stamgr.status=disabled
syslog.status=enabled
syslog.level=8
syslog.file=/var/log/messages
syslog.size=200
syslog.rotate=1
"""

# Keys from the factory config that we always manage ourselves.
_MANAGED_PREFIXES = ("mgmt.is_default", "users.", "switch.", "ntpclient.", "syslog.remote.",
                     "resolv.host.", "snmp.", "sshd.")

POE_MODES = ("auto", "off", "pasv24", "passthrough")
# firmware spellings; anything unrecognised silently means "auto"
_POE_CFG = {"auto": "auto", "off": "shutdown", "pasv24": "passive24v", "passthrough": "passthrough"}
SPEED_RE = re.compile(r"^(auto|(10|100|1000|2500|5000|10000)-(full|half))$")


class ConfigError(ValueError):
    pass


def default_config(inform: dict | None) -> dict:
    """Factory-equivalent configuration for a device, built from its inform."""
    inform = inform or {}
    ports = {}
    for p in inform.get("port_table", []):
        idx = p.get("port_idx")
        if idx is None:
            continue
        ports[str(idx)] = {
            "name": p.get("name") or f"Port {idx}",
            "enabled": True,
            "poe": "auto" if p.get("port_poe") else None,
            "native_vlan": 1,
            "tagged": "all",
            "isolation": False,
            "speed": "auto",
        }
    return {
        "name": inform.get("hostname") or inform.get("model_display") or inform.get("model") or "device",
        "led": True,
        "management_vlan": 1,
        "ntp": ["0.ubnt.pool.ntp.org"],
        "syslog": {"host": "", "port": 514},
        "stp": {"enabled": True, "version": "rstp", "priority": 32768},
        "lldp": True,
        "jumbo": False,
        "snmp": {"enabled": False, "community": "public", "location": "", "contact": ""},
        "vlans": {"1": {"name": "default"}},
        "ports": ports,
    }


def validate(cfg: dict) -> dict:
    """Normalise and check a configuration; returns a cleaned deep copy."""
    cfg = copy.deepcopy(cfg)
    vlans = cfg.setdefault("vlans", {"1": {"name": "default"}})
    norm_vlans = {}
    for vid, v in vlans.items():
        try:
            n = int(vid)
        except ValueError:
            raise ConfigError(f"VLAN id {vid!r} is not a number") from None
        if not 1 <= n <= 4094:
            raise ConfigError(f"VLAN id {n} out of range 1-4094")
        norm_vlans[str(n)] = v or {}
    cfg["vlans"] = norm_vlans
    mvlan = int(cfg.get("management_vlan", 1))
    if str(mvlan) not in norm_vlans:
        raise ConfigError(f"management VLAN {mvlan} is not defined")
    for pidx, p in cfg.get("ports", {}).items():
        if p.get("poe") is not None and p["poe"] not in POE_MODES:
            raise ConfigError(f"port {pidx}: poe must be one of {', '.join(POE_MODES)}")
        nv = p.get("native_vlan", 1)
        if nv is not None and str(int(nv)) not in norm_vlans:
            raise ConfigError(f"port {pidx}: native VLAN {nv} is not defined")
        t = p.get("tagged", "all")
        if isinstance(t, list):
            for vid in t:
                if str(int(vid)) not in norm_vlans:
                    raise ConfigError(f"port {pidx}: tagged VLAN {vid} is not defined")
            p["tagged"] = sorted({int(v) for v in t})
        elif t not in ("all", "none"):
            raise ConfigError(f"port {pidx}: tagged must be 'all', 'none' or a list")
        if not SPEED_RE.match(p.get("speed", "auto")):
            raise ConfigError(f"port {pidx}: bad speed {p.get('speed')!r}")
    name = cfg.get("name", "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", name or "x"):
        raise ConfigError("name may contain letters, digits, '.', '_' and '-' only")
    return cfg


def _onoff(v) -> str:
    return "enabled" if v else "disabled"


def port_vlan_membership(cfg: dict, pidx: str) -> dict[int, str]:
    """VLAN id -> 'untagged' | 'tagged' for one port."""
    p = cfg["ports"][pidx]
    all_vlans = sorted(int(v) for v in cfg["vlans"])
    native = p.get("native_vlan", 1)
    res: dict[int, str] = {}
    t = p.get("tagged", "all")
    tagged = all_vlans if t == "all" else [] if t == "none" else t
    for vid in tagged:
        res[int(vid)] = "tagged"
    if native is not None:
        res[int(native)] = "untagged"
    return res


def render_system_cfg(cfg: dict, baseline: str | None, ssh_user: str, ssh_hash: str) -> str:
    cfg = validate(cfg)
    lines: list[str] = []
    for line in (baseline or BUILTIN_BASELINE).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith(_MANAGED_PREFIXES):
            continue
        lines.append(line)

    out = lines + [
        "users.status=enabled",
        "users.1.status=enabled",
        f"users.1.name={ssh_user}",
        f"users.1.password={ssh_hash}",
        # mcad refuses any system_cfg lacking users.1.status, netconf.1.status
        # or sshd.status ("Unable to write system.cfg or its contents are invalid").
        "sshd.status=enabled",
        "sshd.auth.passwd=enabled",
        "resolv.host.1.status=enabled",
        f"resolv.host.1.name={cfg['name']}",
    ]
    ntp = [s for s in cfg.get("ntp", []) if s]
    out.append(f"ntpclient.status={_onoff(ntp)}")
    for i, server in enumerate(ntp, 1):
        out += [f"ntpclient.{i}.status=enabled", f"ntpclient.{i}.server={server}"]

    sl = cfg.get("syslog") or {}
    if sl.get("host"):
        out += ["syslog.remote.status=enabled", f"syslog.remote.ip={sl['host']}",
                f"syslog.remote.port={int(sl.get('port', 514))}"]
    else:
        out.append("syslog.remote.status=disabled")

    stp = cfg.get("stp", {})
    out += [
        "switch.status=enabled",
        f"switch.managementvlan={int(cfg.get('management_vlan', 1))}",
        f"switch.jumboframes={_onoff(cfg.get('jumbo'))}",
        f"switch.stp.status={_onoff(stp.get('enabled', True))}",
        f"switch.stp.version={stp.get('version', 'rstp')}",
        f"switch.stp.priority={int(stp.get('priority', 32768))}",
        f"switch.lldp.status={_onoff(cfg.get('lldp', True))}",
    ]
    snmp = cfg.get("snmp") or {}
    out.append(f"switch.snmp.status={_onoff(snmp.get('enabled'))}")
    if snmp.get("enabled"):
        out += ["switch.snmp.version=v2c",
                f"switch.snmp.community.public.name={snmp.get('community', 'public')}",
                f"switch.snmp.location={snmp.get('location', '')}",
                f"switch.snmp.contact={snmp.get('contact', '')}"]

    ports = sorted(cfg.get("ports", {}), key=int)
    membership = {p: port_vlan_membership(cfg, p) for p in ports}
    # switch.vlan.<n> is a list index; the VLAN id is switch.vlan.<n>.id.
    # Entries without .id are ignored by the firmware.
    out.append("switch.vlan.status=enabled")
    for n, vid in enumerate(sorted(int(v) for v in cfg["vlans"]), 1):
        out += [f"switch.vlan.{n}.id={vid}", f"switch.vlan.{n}.status=enabled", f"switch.vlan.{n}.mode=exclude"]
        for p in ports:
            mode = membership[p].get(vid)
            if mode:
                out.append(f"switch.vlan.{n}.port.{p}.mode={mode}")

    for p in ports:
        pc = cfg["ports"][p]
        native = pc.get("native_vlan")
        out += [
            f"switch.port.{p}.status={_onoff(pc.get('enabled', True))}",
            f"switch.port.{p}.name={pc.get('name') or 'Port ' + p}",
            f"switch.port.{p}.opmode=switch",
            f"switch.port.{p}.pvid={int(native) if native is not None else 1}",
            f"switch.port.{p}.isolation={_onoff(pc.get('isolation'))}",
            f"switch.port.{p}.flowctrl=disabled",
        ]
        speed = pc.get("speed", "auto")
        if speed == "auto":
            out.append(f"switch.port.{p}.autoneg=enabled")
        else:
            sp, dup = speed.split("-")
            out += [f"switch.port.{p}.autoneg=disabled", f"switch.port.{p}.speed={sp}",
                    f"switch.port.{p}.duplex={dup}"]
        if pc.get("poe") is not None:
            out.append(f"switch.port.{p}.poe={_POE_CFG[pc['poe']]}")
    return "\n".join(out) + "\n"


def render_mgmt_cfg(cfg: dict | None, authkey: str, cfgversion: str, inform_url: str) -> str:
    led = True if cfg is None else bool(cfg.get("led", True))
    return "\n".join([
        "capability=notif",
        f"cfgversion={cfgversion}",
        "selfrun_guest_mode=pass",
        f"led_enabled={'true' if led else 'false'}",
        f"authkey={authkey}",
        "use_aes_gcm=true",
        "report_crash=false",
        f"servers.1.url={inform_url}",
    ]) + "\n"


def cfg_version(system_cfg: str, cfg: dict) -> str:
    h = hashlib.sha256(system_cfg.encode())
    h.update(b"led=%d" % bool(cfg.get("led", True)))
    return h.hexdigest()[:16]
