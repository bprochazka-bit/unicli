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
              "native_vlan": 1, "tagged": "all", "isolation": false, "speed": "auto",
              "dot1x": "force_authorized"}
      },
      "network": {"mode": "dhcp"},
      "lags": {},
      "mirror": null,
      "dot1x": {"enabled": false},
      "acl": {"ip": [], "mac": []}
    }

"tagged" is "all" (every defined VLAN except the native one), "none", or a
list of VLAN ids.  Speed is "auto" or "<10|100|1000|2500|10000>-<full|half>".

Optional sections (absent means off / DHCP):

network   {"mode": "static", "ip": "10.0.0.5/24", "gateway": "10.0.0.1",
           "dns": ["10.0.0.1"]}  -- management address; default {"mode": "dhcp"}
lags      {"1": {"ports": [2, 3]}}  -- link aggregation groups 1-4; the
           firmware always runs LACP in active mode.  Member ports take the
           LAG's VLAN settings from the lowest-numbered member.
mirror    {"source": 2, "destination": 6}  -- one mirror session, both
           directions of the source port copied to the destination port.
dot1x     {"enabled": true, "radius": [{"ip": "10.0.0.2", "secret": "s",
           "auth_port": 1812, "acct_port": 1813}], "guest_vlan": 30,
           "dynamic_vlan": true}
           Port modes (port "dot1x"): force_authorized (default; no
           authentication), auto (802.1X, multiple hosts after one
           authenticates), multi_host (802.1X), mac_based (802.1X then MAC
           authentication bypass), force_unauthorized (port blocked).
acl       Global access lists, evaluated in order on every port; traffic
          not matched is permitted.
           ip:  [{"action": "deny", "proto": "ip|tcp|udp", "src": "any|a.b.c.d[/len]",
                  "dst": "...", "src_port": "any|N|N-M", "dst_port": "..."}]
           mac: [{"action": "deny", "src": "any|aa:bb:..", "src_mask": "ff:ff:..",
                  "dst": "...", "dst_mask": "...", "ethertype": "0x86dd", "vlan": 20}]
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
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
                     "resolv.host.", "snmp.", "sshd.", "netconf.1.ip", "netconf.1.netmask",
                     "dhcpc.", "route.", "resolv.nameserver.")

POE_MODES = ("auto", "off", "pasv24", "passthrough")
# firmware spellings; anything unrecognised silently means "auto"
_POE_CFG = {"auto": "auto", "off": "shutdown", "pasv24": "passive24v", "passthrough": "passthrough"}
SPEED_RE = re.compile(r"^(auto|(10|100|1000|2500|5000|10000)-(full|half))$")
DOT1X_MODES = ("force_authorized", "auto", "multi_host", "mac_based", "force_unauthorized")
MAX_LAGS = 4
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_PORTSPEC_RE = re.compile(r"^(any|\d{1,5}(-\d{1,5})?)$")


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
    _validate_network(cfg)
    _validate_lags_mirror(cfg)
    _validate_dot1x(cfg, norm_vlans)
    _validate_acl(cfg)
    name = cfg.get("name", "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", name or "x"):
        raise ConfigError("name may contain letters, digits, '.', '_' and '-' only")
    return cfg


def _safe_text(v, what: str) -> str:
    v = str(v)
    if any(c in v for c in "\n\r\0="):
        raise ConfigError(f"{what} may not contain newlines or '='")
    return v


def _validate_network(cfg: dict) -> None:
    net = cfg.get("network") or {"mode": "dhcp"}
    mode = net.get("mode", "dhcp")
    if mode == "dhcp":
        cfg["network"] = {"mode": "dhcp"}
        return
    if mode != "static":
        raise ConfigError("network.mode must be 'dhcp' or 'static'")
    try:
        iface = ipaddress.IPv4Interface(str(net.get("ip", "")))
    except ValueError:
        raise ConfigError("network.ip must be an IPv4 address with prefix, e.g. 10.0.0.5/24") from None
    if iface.network.prefixlen == 32 or iface.ip in (iface.network.network_address,
                                                      iface.network.broadcast_address):
        raise ConfigError(f"network.ip {iface} is not a usable host address")
    out = {"mode": "static", "ip": str(iface)}
    if net.get("gateway"):
        try:
            gw = ipaddress.IPv4Address(str(net["gateway"]))
        except ValueError:
            raise ConfigError("network.gateway is not an IPv4 address") from None
        if gw not in iface.network or gw == iface.ip:
            raise ConfigError(f"network.gateway {gw} is not another host on {iface.network}")
        out["gateway"] = str(gw)
    else:
        # UniFi devices with no reachable gateway go "isolated" and refuse config.
        raise ConfigError("network.gateway is required for a static address")
    dns = net.get("dns") or []
    if isinstance(dns, str):
        dns = [d for d in dns.split(",") if d]
    if len(dns) > 2:
        raise ConfigError("at most 2 DNS servers")
    try:
        out["dns"] = [str(ipaddress.IPv4Address(d.strip())) for d in dns]
    except ValueError:
        raise ConfigError("network.dns must be IPv4 addresses") from None
    cfg["network"] = out


def _port_ref(cfg: dict, v, what: str) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ConfigError(f"{what}: {v!r} is not a port number") from None
    if str(n) not in cfg.get("ports", {}):
        raise ConfigError(f"{what}: device has no port {n}")
    return n


def _validate_lags_mirror(cfg: dict) -> None:
    lags = cfg.get("lags") or {}
    used: dict[int, str] = {}
    norm = {}
    for lid, lag in lags.items():
        try:
            n = int(lid)
        except ValueError:
            raise ConfigError(f"LAG id {lid!r} is not a number") from None
        if not 1 <= n <= MAX_LAGS:
            raise ConfigError(f"LAG id {n} out of range 1-{MAX_LAGS}")
        members = sorted({_port_ref(cfg, p, f"lag {n}") for p in (lag or {}).get("ports", [])})
        if len(members) < 2:
            raise ConfigError(f"lag {n} needs at least 2 ports")
        for p in members:
            if p in used:
                raise ConfigError(f"port {p} is in lag {used[p]} and lag {n}")
            used[p] = str(n)
        vl = {(str(cfg["ports"][str(p)].get("native_vlan")), str(cfg["ports"][str(p)].get("tagged", "all")))
              for p in members}
        if len(vl) > 1:
            raise ConfigError(f"lag {n}: member ports must have the same native and tagged VLANs")
        norm[str(n)] = {"ports": members}
    cfg["lags"] = norm

    m = cfg.get("mirror")
    if m:
        src = _port_ref(cfg, m.get("source"), "mirror source")
        dst = _port_ref(cfg, m.get("destination"), "mirror destination")
        if src == dst:
            raise ConfigError("mirror source and destination must differ")
        for p in (src, dst):
            if p in used:
                raise ConfigError(f"port {p} is in lag {used[p]} and cannot be mirrored")
        cfg["mirror"] = {"source": src, "destination": dst}
    else:
        cfg["mirror"] = None


def _validate_dot1x(cfg: dict, vlans: dict) -> None:
    d = cfg.get("dot1x") or {}
    out = {"enabled": bool(d.get("enabled"))}
    servers = []
    for i, r in enumerate(d.get("radius") or [], 1):
        try:
            ip = str(ipaddress.IPv4Address(str(r.get("ip", ""))))
        except ValueError:
            raise ConfigError(f"dot1x.radius[{i}]: ip is not an IPv4 address") from None
        if not r.get("secret"):
            raise ConfigError(f"dot1x.radius[{i}]: secret is required")
        srv = {"ip": ip, "secret": _safe_text(r["secret"], "RADIUS secret"),
               "auth_port": int(r.get("auth_port", 1812)), "acct_port": int(r.get("acct_port", 1813))}
        for k in ("auth_port", "acct_port"):
            if not 1 <= srv[k] <= 65535:
                raise ConfigError(f"dot1x.radius[{i}]: {k} out of range")
        servers.append(srv)
    if len(servers) > 2:
        raise ConfigError("at most 2 RADIUS servers")
    out["radius"] = servers
    if out["enabled"] and not servers:
        raise ConfigError("802.1X needs at least one RADIUS server (dot1x.radius)")
    if d.get("guest_vlan") not in (None, "", 0):
        gv = int(d["guest_vlan"])
        if str(gv) not in vlans:
            raise ConfigError(f"dot1x.guest_vlan {gv} is not defined")
        out["guest_vlan"] = gv
    out["dynamic_vlan"] = bool(d.get("dynamic_vlan"))
    out["auth_timeout"] = int(d.get("auth_timeout", 5))
    cfg["dot1x"] = out
    for pidx, p in cfg.get("ports", {}).items():
        mode = p.get("dot1x") or "force_authorized"
        if mode not in DOT1X_MODES:
            raise ConfigError(f"port {pidx}: dot1x must be one of {', '.join(DOT1X_MODES)}")
        p["dot1x"] = mode


def _acl_ip(v, what: str) -> str:
    if v in (None, "", "any"):
        return "any"
    try:
        return str(ipaddress.IPv4Network(str(v), strict=False))
    except ValueError:
        raise ConfigError(f"{what}: {v!r} is not 'any' or an IPv4 address/prefix") from None


def _acl_port(v, what: str) -> str:
    v = "any" if v in (None, "") else str(v)
    if not _PORTSPEC_RE.match(v):
        raise ConfigError(f"{what}: port must be 'any', N or N-M")
    if v != "any":
        lo, _, hi = v.partition("-")
        lo_i, hi_i = int(lo), int(hi or lo)
        if not 1 <= lo_i <= hi_i <= 65535:
            raise ConfigError(f"{what}: port range {v} invalid")
    return v


def _acl_mac(v, what: str) -> str:
    if v in (None, "", "any"):
        return "any"
    v = str(v).lower().replace("-", ":")
    if not _MAC_RE.match(v):
        raise ConfigError(f"{what}: {v!r} is not a MAC address")
    return v


def _validate_acl(cfg: dict) -> None:
    acl = cfg.get("acl") or {}
    ip_rules, mac_rules = [], []
    for i, r in enumerate(acl.get("ip") or [], 1):
        w = f"acl.ip[{i}]"
        if r.get("action") not in ("permit", "deny"):
            raise ConfigError(f"{w}: action must be permit or deny")
        proto = r.get("proto", "ip")
        if proto not in ("ip", "tcp", "udp"):
            raise ConfigError(f"{w}: proto must be ip, tcp or udp")
        rule = {"action": r["action"], "proto": proto,
                "src": _acl_ip(r.get("src"), w), "dst": _acl_ip(r.get("dst"), w)}
        if proto == "ip":
            if r.get("src_port") not in (None, "", "any") or r.get("dst_port") not in (None, "", "any"):
                raise ConfigError(f"{w}: ports need proto tcp or udp")
        else:
            rule["src_port"] = _acl_port(r.get("src_port"), w)
            rule["dst_port"] = _acl_port(r.get("dst_port"), w)
        ip_rules.append(rule)
    for i, r in enumerate(acl.get("mac") or [], 1):
        w = f"acl.mac[{i}]"
        if r.get("action") not in ("permit", "deny"):
            raise ConfigError(f"{w}: action must be permit or deny")
        rule = {"action": r["action"], "src": _acl_mac(r.get("src"), w), "dst": _acl_mac(r.get("dst"), w)}
        for side in ("src", "dst"):
            if rule[side] != "any":
                rule[side + "_mask"] = _acl_mac(r.get(side + "_mask") or "ff:ff:ff:ff:ff:ff", w)
        if r.get("ethertype") not in (None, ""):
            et = int(str(r["ethertype"]), 0)
            if not 0x600 <= et <= 0xFFFF:
                raise ConfigError(f"{w}: ethertype out of range")
            rule["ethertype"] = f"0x{et:04x}"
        if r.get("vlan") not in (None, ""):
            rule["vlan"] = int(r["vlan"])
            if not 1 <= rule["vlan"] <= 4094:
                raise ConfigError(f"{w}: vlan out of range")
        mac_rules.append(rule)
    if len(ip_rules) > 64 or len(mac_rules) > 64:
        raise ConfigError("at most 64 rules per ACL")
    cfg["acl"] = {"ip": ip_rules, "mac": mac_rules}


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
    out += _render_network(cfg["network"])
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

    lag_of = {str(m): lid for lid, lag in cfg["lags"].items() for m in lag["ports"]}
    mirror = cfg.get("mirror")
    for lid in sorted(cfg["lags"], key=int):
        out.append(f"switch.lag.{lid}.lacp=active")  # the firmware only emits active mode
    dx = cfg["dot1x"]
    if dx["enabled"]:
        out += ["switch.dot1x.status=enabled",
                f"switch.dot1x.dynvlan={_onoff(dx.get('dynamic_vlan'))}",
                f"switch.radius.auth_timeout={dx.get('auth_timeout', 5)}"]
        if dx.get("guest_vlan"):
            out.append(f"switch.dot1x.guest_vlan={dx['guest_vlan']}")
        for i, r in enumerate(dx["radius"], 1):
            out += [f"switch.radius.auth.{i}.ip={r['ip']}", f"switch.radius.auth.{i}.port={r['auth_port']}",
                    f"switch.radius.auth.{i}.secret={r['secret']}",
                    f"switch.radius.acct.{i}.ip={r['ip']}", f"switch.radius.acct.{i}.port={r['acct_port']}",
                    f"switch.radius.acct.{i}.secret={r['secret']}"]
    else:
        out.append("switch.dot1x.status=disabled")
    out += _render_acl(cfg["acl"])

    for p in ports:
        pc = cfg["ports"][p]
        native = pc.get("native_vlan")
        if p in lag_of:
            opmode = "aggregate"
        elif mirror and int(p) == mirror["destination"]:
            opmode = "mirror"
        else:
            opmode = "switch"
        out += [
            f"switch.port.{p}.status={_onoff(pc.get('enabled', True))}",
            f"switch.port.{p}.name={pc.get('name') or 'Port ' + p}",
            f"switch.port.{p}.opmode={opmode}",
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
        if p in lag_of:
            out.append(f"switch.port.{p}.lag={lag_of[p]}")
        if opmode == "mirror":
            out.append(f"switch.port.{p}.mirror_port={mirror['source']}")
        if dx["enabled"]:
            # Unset ports default to "auto" in the firmware, which would
            # demand 802.1X on the uplink too; always write the mode.
            out.append(f"switch.port.{p}.dot1x.mode={pc['dot1x']}")
    return "\n".join(out) + "\n"


def _render_network(net: dict) -> list[str]:
    if net.get("mode") != "static":
        return ["netconf.1.ip=0.0.0.0", "dhcpc.status=enabled", "dhcpc.1.status=enabled",
                "dhcpc.1.devname=eth0", "route.status=enabled"]
    iface = ipaddress.IPv4Interface(net["ip"])
    out = [f"netconf.1.ip={iface.ip}", f"netconf.1.netmask={iface.netmask}",
           "dhcpc.status=disabled", "dhcpc.1.status=disabled", "dhcpc.1.devname=eth0",
           "route.status=enabled", "route.1.status=enabled", "route.1.devname=eth0",
           "route.1.ip=0.0.0.0", "route.1.netmask=0", f"route.1.gateway={net['gateway']}"]
    for i, d in enumerate(net.get("dns", []), 1):
        out += [f"resolv.nameserver.{i}.status=enabled", f"resolv.nameserver.{i}.ip={d}"]
    return out


def _render_acl(acl: dict) -> list[str]:
    """ACL rules; the firmware puts them, in index order, into one global list
    applied to every port, ending in an implicit permit."""
    out = []
    for i, r in enumerate(acl["ip"], 1):
        k = f"switch.acl.ip.{i}"
        out += [f"{k}.name=rule{i}", f"{k}.action={r['action']}", f"{k}.type={r['proto']}",
                f"{k}.src.ip={r['src']}", f"{k}.dst.ip={r['dst']}"]
        if r["proto"] != "ip":
            # tcp/udp rules need both ports; a range covering every port means "any"
            for side in ("src", "dst"):
                v = r[side + "_port"]
                if v == "any":
                    out.append(f"{k}.{side}.port_range=1-65535")
                elif "-" in v:
                    out.append(f"{k}.{side}.port_range={v}")
                else:
                    out.append(f"{k}.{side}.port={v}")
    for i, r in enumerate(acl["mac"], 1):
        k = f"switch.acl.mac.{i}"
        out += [f"{k}.name=rule{i}", f"{k}.action={r['action']}"]
        for side in ("src", "dst"):
            out.append(f"{k}.{side}.mac={r[side]}")
            if r[side] != "any":
                out.append(f"{k}.{side}.mask={r[side + '_mask']}")
        if r.get("ethertype"):
            out.append(f"{k}.ethertype={r['ethertype']}")
        if r.get("vlan"):
            out.append(f"{k}.vlan={r['vlan']}")
    return out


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
