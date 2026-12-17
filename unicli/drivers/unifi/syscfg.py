"""Rendering of the device-neutral configuration (see unicli/devcfg.py)
into UniFi switch firmware files: system.cfg and mgmt_cfg."""

from __future__ import annotations

import hashlib
import ipaddress

from ...devcfg import port_vlan_membership, validate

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


# firmware spellings; anything unrecognised silently means "auto"
_POE_CFG = {"auto": "auto", "off": "shutdown", "pasv24": "passive24v", "passthrough": "passthrough"}


def _onoff(v) -> str:
    return "enabled" if v else "disabled"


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
                    f"switch.radius.acct.{i}.ip={r.get('acct_ip') or r['ip']}",
                    f"switch.radius.acct.{i}.port={r['acct_port']}",
                    f"switch.radius.acct.{i}.secret={r.get('acct_secret') or r['secret']}"]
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
        "capability=notif,fastapply-bg",   # apply in the background: mcad keeps answering (else ~60 s)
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
