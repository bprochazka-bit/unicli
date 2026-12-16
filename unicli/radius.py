"""RADIUS server profiles, for WPA-Enterprise SSIDs.

Stored as the "radius" setting, keyed by profile name::

    {"office": {"auth": [{"ip": "10.0.0.5", "port": 1812, "secret": "..."}],
                "acct": [{"ip": "10.0.0.5", "port": 1813, "secret": "..."}]}}

auth lists the authentication servers in the order they are tried; acct
(optional) the accounting servers.  An SSID uses a profile by name
("radius": "office") with a security of wpa2-enterprise,
wpa2/wpa3-enterprise or wpa3-enterprise.  The access points talk to the
servers themselves, from their own management address: each server must
know every AP (or the AP subnet) as a client with the same secret.
"""

from __future__ import annotations

import copy
import ipaddress
import re

from .errors import APIError

ENTERPRISE = ("wpa2-enterprise", "wpa2/wpa3-enterprise", "wpa3-enterprise")
RADIUS_VLAN = ("off", "optional", "required")  # RADIUS-assigned VLAN (Tunnel-Private-Group-Id)
MAX_SERVERS = 4
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")


def _server(s, where: str, default_port: int) -> dict:
    if isinstance(s, str):  # "IP[:PORT]"
        ip, _, port = s.partition(":")
        s = {"ip": ip, "port": port or default_port}
    if not isinstance(s, dict) or set(s) - {"ip", "port", "secret"}:
        raise APIError(f"{where}: a server is {{ip, port, secret}}")
    try:
        ip = ipaddress.IPv4Address(str(s.get("ip") or ""))
    except ValueError:
        raise APIError(f"{where}: {s.get('ip')!r} is not an IPv4 address") from None
    try:
        port = int(s.get("port") or default_port)
    except (TypeError, ValueError):
        raise APIError(f"{where}: port must be a number") from None
    if not 1 <= port <= 65535:
        raise APIError(f"{where}: port {port} out of range")
    sec = s.get("secret")
    if not isinstance(sec, str) or not 1 <= len(sec) <= 128 or not sec.isprintable() or not sec.isascii():
        raise APIError(f"{where}: the secret must be 1-128 printable ASCII characters")
    return {"ip": str(ip), "port": port, "secret": sec}


def validate(profiles: dict) -> dict:
    if not isinstance(profiles, dict):
        raise APIError("RADIUS profiles must be an object keyed by name")
    out = {}
    for name, p in profiles.items():
        if not _NAME_RE.match(str(name)):
            raise APIError(f"RADIUS profile name {name!r}: letters, digits, _ . - (max 32)")
        if not isinstance(p, dict) or set(p) - {"auth", "acct"}:
            raise APIError(f"RADIUS profile {name}: expected {{auth, acct}}")
        auth = [_server(s, f"RADIUS profile {name} auth", 1812) for s in p.get("auth") or []]
        acct = [_server(s, f"RADIUS profile {name} acct", 1813) for s in p.get("acct") or []]
        if not auth:
            raise APIError(f"RADIUS profile {name}: at least one authentication server")
        if len(auth) > MAX_SERVERS or len(acct) > MAX_SERVERS:
            raise APIError(f"RADIUS profile {name}: at most {MAX_SERVERS} servers of each kind")
        out[str(name)] = {"auth": auth, "acct": acct}
    return dict(sorted(out.items()))


def public(profiles: dict) -> dict:
    """Profiles without their secrets, for listing."""
    out = copy.deepcopy(profiles)
    for p in out.values():
        for s in p["auth"] + p["acct"]:
            s["secret"] = "(set)"
    return out


def check_ssid(s: dict, name: str, profiles: dict | None, err=APIError) -> tuple[str | None, str]:
    """The radius profile and radius_vlan of an SSID with the given
    security (already checked); profiles None skips the existence check."""
    sec = s.get("security") or "wpa2"
    prof, rv = s.get("radius"), s.get("radius_vlan") or "off"
    if s.get("mac_auth") and not prof:
        raise err(f"SSID {name}: mac_auth needs a RADIUS profile (radius: NAME; 'local' is the built-in server)")
    if sec not in ENTERPRISE:
        if not s.get("mac_auth"):
            if prof or rv != "off":
                raise err(f"SSID {name}: radius and radius_vlan go with an enterprise security "
                          f"({', '.join(ENTERPRISE)}) or with mac_auth")
            return None, "off"
        # WPA-Personal with RADIUS MAC authentication: the profile checks the MAC
        if profiles is not None and prof not in profiles:
            raise err(f"SSID {name}: no RADIUS profile {prof!r}")
        if rv not in RADIUS_VLAN:
            raise err(f"SSID {name}: radius_vlan is one of {', '.join(RADIUS_VLAN)}")
        return str(prof), rv
    if s.get("passphrase"):
        raise err(f"SSID {name}: an enterprise SSID has no passphrase (the RADIUS server authenticates)")
    if not prof:
        raise err(f"SSID {name}: {sec} needs a RADIUS profile (radius: NAME; see unicli radius)")
    if profiles is not None and prof not in profiles:
        raise err(f"SSID {name}: no RADIUS profile {prof!r}")
    if rv not in RADIUS_VLAN:
        raise err(f"SSID {name}: radius_vlan is one of {', '.join(RADIUS_VLAN)}")
    return str(prof), rv
