"""Site networks: VLANs defined once for the whole site.

Each network is pushed to every adopted device in the form that device
needs (see Driver.site_role):

  router  a VLAN interface on its trunk port with the gateway address,
          a DHCP range and a firewall rule letting the VLAN out
  switch  the VLAN in the device configuration; it is carried on every
          port whose "tagged" setting is "all" (the default)
  ap      the SSIDs listed for the network, on that VLAN

Stored as the "networks" setting::

    {"99": {"name": "test",
            "subnet": "10.99.0.1/24",            # router address/prefix; null: no router part
            "dhcp": {"start": "10.99.0.100", "end": "10.99.0.199"},   # null: no DHCP
            "reservations": [{"mac": "02:00:00:00:00:01", "ip": "10.99.0.20",
                              "name": "printer"}],    # fixed addresses (DHCP)
            "ssids": [{"name": "unicli-test", "passphrase": "...",
                       "bands": ["2g", "5g"], "hidden": false},
                      {"name": "unicli-corp", "security": "wpa2-enterprise",
                       "radius": "office", "radius_vlan": "optional"}],
            "guest": false}}

A guest network reaches the internet only: the router lets its clients
use its DNS and DHCP and blocks the router itself and every private
network (the LAN and the other VLANs); access points isolate its
clients from each other.

An enterprise SSID (security wpa2-enterprise, wpa2/wpa3-enterprise or
wpa3-enterprise) has no passphrase: the access points ask the servers of
its RADIUS profile (unicli/radius.py).  radius_vlan lets the server put a
client on another VLAN (Tunnel-Private-Group-Id): off (default),
optional, or required (no VLAN from the server: rejected).  Those VLANs
must reach the access point, e.g. as site networks.

Key "0" (UNTAGGED) is the untagged network: frames without an 802.1Q
tag, whatever VLAN the switch ports carry them in natively.  Its SSIDs go
out of the access points untagged; on the router it is the interface that
gets the trunk port's untagged traffic (the port's own interface, or the
bridge it is a member of): subnet is that interface's address, which
UniCLI checks but does not change, and dhcp a range UniCLI serves there.
The switches are not involved, and it cannot be a guest network.
An SSID without a passphrase must already exist on the access points; it
keeps its own security settings and is only moved onto the VLAN.
"""

from __future__ import annotations

import copy
import ipaddress
import re

from . import radius
from .errors import APIError

BANDS = ("2g", "5g")
UNTAGGED = 0  # the key of the untagged network


def label(vid) -> str:
    return "untagged" if int(vid) == UNTAGGED else f"VLAN {vid}"


def parse_vid(v) -> int:
    """A network key as people give it: a VLAN id or "untagged"."""
    if isinstance(v, str) and v.strip().lower() == "untagged":
        return UNTAGGED
    try:
        return int(v)
    except (TypeError, ValueError):
        raise APIError(f"{v!r} is not a VLAN id or 'untagged'") from None
PSK = ("wpa2", "wpa2/wpa3", "wpa3")  # wpa2/wpa3: transition mode
SECURITY = PSK + radius.ENTERPRISE
SSID_KEYS = {"name", "passphrase", "bands", "hidden", "security", "isolation", "radius", "radius_vlan", "mac_auth"}
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}$")


def validate(nets: dict, profiles: dict | None = None) -> dict:
    """Check and normalise the whole set of site networks; profiles: the
    RADIUS profiles enterprise SSIDs may name (None: not checked)."""
    if not isinstance(nets, dict):
        raise APIError("networks must be an object keyed by VLAN id")
    out: dict = {}
    ssid_names: dict[str, int] = {}
    subnets: list[tuple[int, ipaddress.IPv4Network]] = []
    for key, net in nets.items():
        try:
            vid = int(key)
        except (TypeError, ValueError):
            raise APIError(f"bad VLAN id {key!r}") from None
        if vid != UNTAGGED and not 2 <= vid <= 4094:
            raise APIError(f"VLAN id {vid} out of range 2-4094 (or untagged)")
        if not isinstance(net, dict):
            raise APIError(f"{label(vid)}: expected an object")
        if vid == UNTAGGED and net.get("guest"):
            raise APIError("the untagged network cannot be a guest network")
        unknown = set(net) - {"name", "subnet", "dhcp", "ssids", "guest", "reservations"}
        if unknown:
            raise APIError(f"{label(vid)}: unknown settings {', '.join(sorted(unknown))}")
        name = str(net.get("name") or ("untagged" if vid == UNTAGGED else f"vlan{vid}"))
        if not _NAME_RE.match(name):
            raise APIError(f"{label(vid)}: name may use letters, digits, space, _ . - (max 32)")
        n: dict = {"name": name, "subnet": None, "dhcp": None, "ssids": [], "guest": bool(net.get("guest")),
                   "reservations": []}
        if n["guest"] and not net.get("subnet"):
            raise APIError(f"{label(vid)}: a guest network needs a subnet (the router enforces it)")
        if net.get("subnet"):
            try:
                iface = ipaddress.IPv4Interface(net["subnet"])
            except ValueError:
                raise APIError(f"{label(vid)}: subnet must be the router address and prefix, "
                               "e.g. 10.20.0.1/24") from None
            if iface.ip in (iface.network.network_address, iface.network.broadcast_address) \
                    or iface.network.prefixlen > 30:
                raise APIError(f"{label(vid)}: {iface} is not a usable router address")
            for other, onet in subnets:
                if onet.overlaps(iface.network):
                    raise APIError(f"{label(vid)}: {iface.network} overlaps VLAN {other}")
            subnets.append((vid, iface.network))
            n["subnet"] = str(iface)
            d = net.get("dhcp", True)
            if d is True or d == {}:
                d = default_dhcp(iface)
            if d:
                if not isinstance(d, dict) or set(d) - {"start", "end"}:
                    raise APIError(f"{label(vid)}: dhcp must be true, false or {{start, end}}")
                try:
                    lo, hi = ipaddress.IPv4Address(d["start"]), ipaddress.IPv4Address(d["end"])
                except (KeyError, ValueError):
                    raise APIError(f"{label(vid)}: dhcp needs start and end addresses") from None
                if not (lo in iface.network and hi in iface.network and lo <= hi) or iface.ip in (lo, hi) \
                        or lo <= iface.ip <= hi:
                    raise APIError(f"{label(vid)}: DHCP range must be inside {iface.network} "
                                   f"and exclude the router address")
                n["dhcp"] = {"start": str(lo), "end": str(hi)}
            n["reservations"] = _reservations(vid, net.get("reservations") or [], iface)
        elif net.get("dhcp"):
            raise APIError(f"{label(vid)}: DHCP needs a subnet")
        elif net.get("reservations"):
            raise APIError(f"{label(vid)}: DHCP reservations need a subnet")
        for s in net.get("ssids") or []:
            if not isinstance(s, dict) or set(s) - SSID_KEYS:
                raise APIError(f"{label(vid)}: an SSID is {{{', '.join(sorted(SSID_KEYS))}}}")
            sec = s.get("security") or "wpa2"
            if sec not in SECURITY:
                raise APIError(f"SSID {s.get('name')}: security is one of {', '.join(SECURITY)}")
            sname = str(s.get("name") or "")
            if not 1 <= len(sname.encode()) <= 32 or any(c in sname for c in "\n\r\t\"\\"):
                raise APIError(f"{label(vid)}: SSID name must be 1-32 bytes")
            if sname in ssid_names:
                raise APIError(f"SSID {sname!r} is on {label(ssid_names[sname])} already")
            ssid_names[sname] = vid
            prof, rv = radius.check_ssid(s, sname, profiles)
            pw = s.get("passphrase")
            if pw is not None and (not 8 <= len(pw) <= 63 or not pw.isprintable()):
                raise APIError(f"SSID {sname}: passphrase must be 8-63 printable characters")
            bands = s.get("bands") or list(BANDS)
            if isinstance(bands, str):
                bands = [b.strip() for b in bands.split(",") if b.strip()]
            if not bands or any(b not in BANDS for b in bands):
                raise APIError(f"SSID {sname}: bands are {', '.join(BANDS)}")
            e = {"name": sname, "passphrase": pw, "bands": sorted(set(bands)),
                 "hidden": bool(s.get("hidden")), "security": sec, "isolation": bool(s.get("isolation"))}
            if prof:
                e.update(radius=prof, radius_vlan=rv)
            if s.get("mac_auth"):
                e["mac_auth"] = True
            n["ssids"].append(e)
        out[str(vid)] = n
    return dict(sorted(out.items(), key=lambda kv: int(kv[0])))


_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")
# DHCP host names as devices send them (underscores are common)
_HOST_RE = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,61}[A-Za-z0-9_])?$")


def norm_mac(m) -> str | None:
    """A MAC address as aa:bb:cc:dd:ee:ff (from :, - or bare hex), else None."""
    h = re.sub(r"[^0-9a-f]", "", str(m or "").lower())
    if len(h) != 12 or len(re.sub(r"[0-9a-fA-F:.-]", "", str(m))) or not str(m).strip():
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def valid_host_name(name: str) -> bool:
    return bool(_HOST_RE.match(name))


def _reservations(vid: int, rs, iface: ipaddress.IPv4Interface) -> list[dict]:
    """Fixed DHCP addresses: {mac, ip, name}; inside the subnet, not the
    router address, one per MAC and per address (in or out of the range)."""
    if not isinstance(rs, list):
        raise APIError(f"{label(vid)}: reservations must be a list")
    out, macs, ips = [], set(), set()
    for r in rs:
        if not isinstance(r, dict) or set(r) - {"mac", "ip", "name", "internet"}:
            raise APIError(f"{label(vid)}: a reservation is {{mac, ip, name[, internet]}}")
        if r.get("internet", True) not in (True, False):
            raise APIError(f"{label(vid)}: reservation internet is true or false")
        mac = norm_mac(r.get("mac"))
        if not mac:
            raise APIError(f"{label(vid)}: reservation MAC {r.get('mac')!r} is not a MAC address")
        try:
            ip = ipaddress.IPv4Address(r.get("ip"))
        except ValueError:
            raise APIError(f"{label(vid)}: reservation {mac}: {r.get('ip')!r} is not an IPv4 address") from None
        if ip not in iface.network or ip in (iface.ip, iface.network.network_address,
                                             iface.network.broadcast_address):
            raise APIError(f"{label(vid)}: reservation {mac}: {ip} is not a host address in {iface.network} "
                           f"other than the router's")
        name = str(r.get("name") or "")
        if name and not _HOST_RE.match(name):
            raise APIError(f"{label(vid)}: reservation {mac}: name {name!r} must be a host name "
                           f"(letters, digits, - _ .)")
        if mac in macs:
            raise APIError(f"{label(vid)}: {mac} has two reservations")
        if ip in ips:
            raise APIError(f"{label(vid)}: {ip} is reserved twice")
        macs.add(mac)
        ips.add(ip)
        out.append({"mac": mac, "ip": str(ip), "name": name, **({"internet": False} if r.get("internet") is False
                                                                 else {})})
    return sorted(out, key=lambda r: ipaddress.IPv4Address(r["ip"]))


def default_dhcp(iface: ipaddress.IPv4Interface) -> dict | None:
    """The middle of the subnet, away from the router address: .100-.199 in a /24."""
    net = iface.network
    hosts = net.num_addresses - 2
    if hosts < 4:
        return None
    if net.prefixlen == 24:
        lo, hi = net.network_address + 100, net.network_address + 199
    else:
        lo, hi = net.network_address + max(2, hosts // 4), net.network_address + max(3, hosts * 3 // 4)
    if lo <= iface.ip <= hi:  # keep the router address outside the pool
        lo = iface.ip + 1
    return {"start": str(lo), "end": str(hi)}


def public(nets: dict) -> dict:
    """Networks without passphrases, for listing."""
    out = copy.deepcopy(nets)
    for n in out.values():
        for s in n["ssids"]:
            s["passphrase"] = "(set)" if s.get("passphrase") else None
    return out
