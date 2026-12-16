"""The device-neutral configuration model.

A device's desired configuration is a JSON document, the same for every
vendor (drivers in unicli/drivers render it into what the device needs)::

    {
      "name": "core-switch",
      "led": true,
      "management_vlan": 1,
      "ntp": ["0.pool.ntp.org"],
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
           or, instead of "radius", "profile": "<name>": a RADIUS profile
           (unicli radius; "local" is the built-in server), resolved to
           its first two authentication servers when rendered.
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
import ipaddress
import re

POE_MODES = ("auto", "off", "pasv24", "passthrough")
SPEED_RE = re.compile(r"^(auto|(10|100|1000|2500|5000|10000)-(full|half))$")
DOT1X_MODES = ("force_authorized", "auto", "multi_host", "mac_based", "force_unauthorized")
MAX_LAGS = 4
_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
_PORTSPEC_RE = re.compile(r"^(any|\d{1,5}(-\d{1,5})?)$")


class ConfigError(ValueError):
    pass


def default_config(name: str, ports: list[dict]) -> dict:
    """Factory-equivalent configuration for a device.

    ports: the device's ports as drivers report them; uses "port", "name"
    and "poe_capable"."""
    cfg_ports = {}
    for p in ports:
        idx = p.get("port")
        if idx is None:
            continue
        cfg_ports[str(idx)] = {
            "name": p.get("name") or f"Port {idx}",
            "enabled": True,
            "poe": "auto" if p.get("poe_capable") else None,
            "native_vlan": 1,
            "tagged": "all",
            "isolation": False,
            "speed": "auto",
        }
    return {
        "name": name or "device",
        "led": True,
        "management_vlan": 1,
        "ntp": ["0.pool.ntp.org"],
        "syslog": {"host": "", "port": 514},
        "stp": {"enabled": True, "version": "rstp", "priority": 32768},
        "lldp": True,
        "jumbo": False,
        "snmp": {"enabled": False, "community": "public", "location": "", "contact": ""},
        "vlans": {"1": {"name": "default"}},
        "ports": cfg_ports,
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
        if r.get("acct_ip"):  # accounting on another server (from a RADIUS profile)
            try:
                srv["acct_ip"] = str(ipaddress.IPv4Address(str(r["acct_ip"])))
            except ValueError:
                raise ConfigError(f"dot1x.radius[{i}]: acct_ip is not an IPv4 address") from None
            srv["acct_secret"] = _safe_text(r.get("acct_secret") or r["secret"], "RADIUS secret")
        servers.append(srv)
    if len(servers) > 2:
        raise ConfigError("at most 2 RADIUS servers")
    out["radius"] = servers
    profile = d.get("profile") or None
    if profile is not None:
        if not isinstance(profile, str) or not re.match(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$", profile):
            raise ConfigError(f"dot1x.profile {profile!r} is not a RADIUS profile name")
        if servers:
            raise ConfigError("dot1x: give either RADIUS servers or a profile, not both")
        out["profile"] = profile
    if out["enabled"] and not servers and not profile:
        raise ConfigError("802.1X needs a RADIUS profile (dot1x.profile) or server (dot1x.radius)")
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
