"""Ubiquiti layer-3 discovery protocol (UDP 10001).

Devices answer a 4-byte probe (01 00 00 00) and, while unmanaged, also
broadcast announcements on their own.  Both use the same TLV layout:
version(1) command(1) length(2) then [type(1) length(2) value].
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time
from typing import Callable

PORT = 10001
PROBE = b"\x01\x00\x00\x00"

_TLV_NAMES = {
    0x01: "hwaddr", 0x02: "ipinfo", 0x03: "firmware", 0x0A: "uptime",
    0x0B: "hostname", 0x0C: "platform", 0x0D: "essid", 0x0E: "wmode",
    0x10: "system_id", 0x12: "seq", 0x13: "serial", 0x14: "model",
    0x15: "model_short", 0x16: "version", 0x17: "is_default", 0x18: "locating",
    0x19: "dhcp_client", 0x1A: "dhcp_bound", 0x1B: "required_fw",
    0x1C: "ssh_port",
}


def parse(data: bytes, src_ip: str | None = None) -> dict | None:
    if len(data) < 4:
        return None
    ver, cmd, length = data[0], data[1], struct.unpack(">H", data[2:4])[0]
    if ver not in (1, 2) or length == 0 or length + 4 > len(data):
        return None  # includes our own probe
    info: dict = {"proto_version": ver, "cmd": cmd, "ips": []}
    pos, end = 4, 4 + length
    while pos + 3 <= end:
        t = data[pos]
        ln = struct.unpack(">H", data[pos + 1:pos + 3])[0]
        v = data[pos + 3:pos + 3 + ln]
        pos += 3 + ln
        name = _TLV_NAMES.get(t)
        if t == 0x01 and len(v) == 6:
            info["mac"] = v.hex(":")
        elif t == 0x02 and len(v) == 10:
            info.setdefault("mac", v[:6].hex(":"))
            ip = str(ipaddress.IPv4Address(v[6:]))
            if ip not in info["ips"]:
                info["ips"].append(ip)
        elif t in (0x03, 0x0B, 0x0C, 0x0D, 0x14, 0x15, 0x16, 0x1B):
            info[name] = v.decode(errors="replace")
        elif t == 0x0A and len(v) == 4:
            info["uptime"] = struct.unpack(">I", v)[0]
        elif t in (0x17, 0x18, 0x19, 0x1A) and len(v) == 1:
            info[name] = bool(v[0])
        elif t == 0x13:
            info["serial"] = v.hex()
        elif t == 0x1C and len(v) == 2:
            info["ssh_port"] = struct.unpack(">H", v)[0]
    if "mac" not in info:
        return None
    info["ips"] = [i for i in info["ips"] if i != "0.0.0.0"]
    if src_ip and ":" not in src_ip and src_ip not in info["ips"]:
        info["ips"].insert(0, src_ip)
    info["ip"] = info["ips"][0] if info["ips"] else None
    return info


def _iface_broadcasts(interface: str | None) -> list[str]:
    """IPv4 broadcast addresses for an interface (or all, if None)."""
    import json
    import subprocess
    try:
        out = subprocess.run(["ip", "-j", "-4", "addr", "show"] + (["dev", interface] if interface else []),
                             capture_output=True, text=True, timeout=5).stdout
        res = []
        for link in json.loads(out or "[]"):
            if link.get("ifname") == "lo":
                continue
            for a in link.get("addr_info", []):
                net = ipaddress.IPv4Network(f"{a['local']}/{a['prefixlen']}", strict=False)
                res.append(str(net.broadcast_address))
        return res
    except Exception:
        return []


class Listener:
    """Background listener for discovery announcements and probe replies."""

    def __init__(self, callback: Callable[[dict], None], interface: str | None = None):
        self.callback = callback
        self.interface = interface
        self.sock: socket.socket | None = None
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self) -> bool:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if self.interface:
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, self.interface.encode())
            except PermissionError:
                pass  # needs CAP_NET_RAW; fall back to all interfaces
        try:
            s.bind(("", PORT))
        except OSError:
            s.close()
            return False
        s.settimeout(0.5)
        self.sock = s
        self.thread = threading.Thread(target=self._run, name="discovery", daemon=True)
        self.thread.start()
        return True

    def probe(self) -> None:
        if not self.sock:
            return
        targets = _iface_broadcasts(self.interface) or ["255.255.255.255"]
        if "255.255.255.255" not in targets:
            targets.append("255.255.255.255")
        for t in targets:
            try:
                self.sock.sendto(PROBE, (t, PORT))
            except OSError:
                pass

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            info = parse(data, addr[0])
            if info:
                info["seen"] = time.time()
                try:
                    self.callback(info)
                except Exception:
                    pass

    def stop(self) -> None:
        self._stop.set()
        if self.sock:
            self.sock.close()
        if self.thread:
            self.thread.join(timeout=2)


def scan(timeout: float = 4.0, interface: str | None = None) -> list[dict]:
    """One-shot scan: probe, collect answers for `timeout` seconds."""
    found: dict[str, dict] = {}
    lis = Listener(lambda i: found.__setitem__(i["mac"], {**found.get(i["mac"], {}), **i}), interface)
    if not lis.start():
        raise OSError("UDP port %d is busy (is the controller service running?)" % PORT)
    try:
        end = time.time() + timeout
        while time.time() < end:
            lis.probe()
            time.sleep(min(1.0, max(0.0, end - time.time())))
    finally:
        lis.stop()
    return sorted(found.values(), key=lambda d: d.get("ip") or "")
