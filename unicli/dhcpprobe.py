"""Find the DHCP servers that answer on a network: send one DHCPDISCOVER
from a made-up, locally administered MAC and collect every OFFER.

No REQUEST is ever sent, so no lease is taken (a server may hold the
offered address for a few seconds)."""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import struct
import subprocess
import time

COOKIE = b"\x63\x82\x53\x63"


def probe_mac() -> str:
    """A random unicast, locally administered MAC (02-xx-...)."""
    b = bytearray(os.urandom(6))
    b[0] = (b[0] & 0xFC) | 0x02
    return ":".join(f"{x:02x}" for x in b)


def discover_packet(mac: str, xid: bytes) -> bytes:
    hw = bytes.fromhex(mac.replace(":", ""))
    pkt = struct.pack("!BBBB4sHH4s4s4s4s16s64s128s", 1, 1, 6, 0, xid, 0, 0x8000,  # broadcast flag
                      bytes(4), bytes(4), bytes(4), bytes(4), hw + bytes(10), bytes(64), bytes(128))
    return pkt + COOKIE + b"\x35\x01\x01" + b"\x0c\x0cunicli-probe" + b"\x37\x04\x01\x03\x06\x33" + b"\xff"


def parse_offer(data: bytes, xid: bytes) -> dict | None:
    """An OFFER for our transaction -> {ip, server, router, dns, mask, lease}; else None."""
    if len(data) < 240 or data[0] != 2 or data[4:8] != xid or data[236:240] != COOKIE:
        return None
    opts, i = {}, 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            break
        n = data[i + 1]
        opts[code] = data[i + 2:i + 2 + n]
        i += 2 + n
    if opts.get(53) != b"\x02":
        return None

    def ips(v):
        return [str(ipaddress.IPv4Address(v[j:j + 4])) for j in range(0, len(v) - 3, 4)] if v else []
    return {"ip": str(ipaddress.IPv4Address(data[16:20])),
            "server": (ips(opts.get(54)) or [None])[0],
            "router": (ips(opts.get(3)) or [None])[0],
            "dns": ips(opts.get(6)),
            "mask": (ips(opts.get(1)) or [None])[0],
            "lease": struct.unpack("!I", opts[51])[0] if len(opts.get(51, b"")) == 4 else None}


def local_interfaces() -> list[tuple[str, ipaddress.IPv4Interface]]:
    """This host's IPv4 addresses: [(interface, address/prefix)]."""
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr", "show"], capture_output=True, text=True, timeout=5).stdout
        return [(link["ifname"], ipaddress.IPv4Interface(f"{a['local']}/{a['prefixlen']}"))
                for link in json.loads(out or "[]") if link.get("ifname") != "lo"
                for a in link.get("addr_info", []) if a.get("local")]
    except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
        return []


def neighbour_mac(ip: str, iface: str) -> str | None:
    try:
        out = subprocess.run(["ip", "-j", "neigh", "show", ip, "dev", iface], capture_output=True, text=True,
                             timeout=5).stdout
        for n in json.loads(out or "[]"):
            if n.get("lladdr"):
                return n["lladdr"].lower()
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    return None


def probe(iface: str, timeout: float = 5.0, mac: str | None = None) -> dict:
    """{"interface", "mac", "offers": [{ip, server, from, from_mac, router, dns, mask, lease}]}.
    Needs root (port 68, SO_BINDTODEVICE)."""
    mac = mac or probe_mac()
    xid = os.urandom(4)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode())
        s.bind(("0.0.0.0", 68))
        s.sendto(discover_packet(mac, xid), ("255.255.255.255", 67))
        offers, seen = [], set()
        end = time.time() + timeout
        while (left := end - time.time()) > 0:
            s.settimeout(left)
            try:
                data, (src, _) = s.recvfrom(4096)
            except socket.timeout:
                break
            o = parse_offer(data, xid)
            if not o or (o["server"], src, o["ip"]) in seen:
                continue
            seen.add((o["server"], src, o["ip"]))
            offers.append({**o, "from": src})
    finally:
        s.close()
    mine = {str(a.ip) for _, a in local_interfaces()}
    for o in offers:
        o["from_mac"] = "this host" if o["from"] in mine else neighbour_mac(o["from"], iface)
        if o["lease"] == 0xFFFFFFFF:
            o["lease"] = "infinite"
    return {"interface": iface, "mac": mac, "offers": offers}
