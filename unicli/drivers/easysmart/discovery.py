"""Easy Smart discovery (the protocol of TP-Link's Easy Smart Configuration
Utility): a broadcast from UDP 29809 to 255.255.255.255:29808; switches
answer, whatever their IP address, with their model, MAC, IP, firmware and
DHCP setting.  Works even when the switch's address is in another subnet.

Datagrams are a 32-byte header, TLV items and ff ff 00 00, XORed with an
RC4 keystream whose initial state is the fixed table below (obfuscation,
not secrecy).
"""

from __future__ import annotations

import ipaddress
import os
import secrets
import socket
import struct
import time

_STATE = bytes([
    191, 155, 227, 202, 99, 162, 79, 104, 49, 18, 190, 164, 30, 76, 189, 131, 23, 52, 86, 106, 207, 125, 126, 169,
    196, 28, 172, 58, 188, 132, 160, 3, 36, 120, 144, 168, 12, 231, 116, 44, 41, 97, 108, 213, 42, 198, 32, 148,
    218, 107, 247, 112, 204, 14, 66, 68, 91, 224, 206, 235, 33, 130, 203, 178, 1, 134, 199, 78, 249, 123, 7, 145,
    73, 208, 209, 100, 74, 115, 72, 118, 8, 22, 243, 147, 64, 96, 5, 87, 60, 113, 233, 152, 31, 219, 143, 174,
    232, 153, 245, 158, 254, 70, 170, 75, 77, 215, 211, 59, 71, 133, 214, 157, 151, 6, 46, 81, 94, 136, 166, 210,
    4, 43, 241, 29, 223, 176, 67, 63, 186, 137, 129, 40, 248, 255, 55, 15, 62, 183, 222, 105, 236, 197, 127, 54,
    179, 194, 229, 185, 37, 90, 237, 184, 25, 156, 173, 26, 187, 220, 2, 225, 0, 240, 50, 251, 212, 253, 167, 17,
    193, 205, 177, 21, 181, 246, 82, 226, 38, 101, 163, 182, 242, 92, 20, 11, 95, 13, 230, 16, 121, 124, 109, 195,
    117, 39, 98, 239, 84, 56, 139, 161, 47, 201, 51, 135, 250, 10, 19, 150, 45, 111, 27, 24, 142, 80, 85, 83, 234,
    138, 216, 57, 93, 65, 154, 141, 122, 34, 140, 128, 238, 88, 89, 9, 146, 171, 149, 53, 102, 61, 114, 69, 217,
    175, 103, 228, 35, 180, 252, 200, 192, 165, 159, 221, 244, 110, 119, 48])
_HDR = "!BB6s6sHIHHHHI"
_END = b"\xff\xff\x00\x00"
SWITCH_PORT, CLIENT_PORT = 29808, 29809
DISCOVERY, REPLY = 0, 2


def crypt(data: bytes) -> bytes:
    s, out, j = bytearray(_STATE), bytearray(data), 0
    for k in range(len(out)):
        i = (k + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out[k] ^= s[(s[i] + s[j]) & 255]
    return bytes(out)


def request(client_mac: bytes, seq: int) -> bytes:
    return crypt(struct.pack(_HDR, 1, DISCOVERY, bytes(6), client_mac, seq, 0, 36, 0, 0, 0, 0) + _END)


def _text(v: bytes) -> str:
    v = v.split(b"\0", 1)[0]
    for enc in ("utf-8", "gb18030"):
        try:
            return v.decode(enc)
        except UnicodeDecodeError:
            continue
    return v.decode("latin-1")


def parse(datagram: bytes, client_mac: bytes, seq: int) -> dict | None:
    d = crypt(datagram)
    if len(d) < 36 or not d.endswith(_END):
        return None
    ver, op, sw_mac, cmac, rseq, err, length, frag, _f, _t, _c = struct.unpack(_HDR, d[:32])
    if ver != 1 or op != REPLY or cmac != client_mac or rseq != seq or err or length != len(d) or frag:
        return None
    vals, p, body = {}, 0, d[32:-4]
    while p + 4 <= len(body):
        t, n = struct.unpack("!HH", body[p:p + 4])
        if p + 4 + n > len(body):
            return None
        vals[t] = body[p + 4:p + 4 + n]
        p += 4 + n
    mac = vals.get(3) if len(vals.get(3, b"")) == 6 else sw_mac
    ip = lambda k: str(ipaddress.IPv4Address(vals[k])) if len(vals.get(k, b"")) == 4 else None  # noqa: E731
    return {"mac": mac.hex(":"), "model": _text(vals.get(1, b"")), "hostname": _text(vals.get(2, b"")),
            "ip": ip(4), "netmask": ip(5), "gateway": ip(6), "firmware": _text(vals.get(7, b"")),
            "hardware": _text(vals.get(8, b"")), "dhcp": bool(vals[9][0]) if vals.get(9) else None,
            "ports": int.from_bytes(vals[10], "big") if vals.get(10) else None}


def discover(timeout: float = 3.0, interfaces: list[str] | None = None) -> list[dict]:
    """Easy Smart switches on the local segments (all interfaces with an
    IPv4 address, or the ones named).  Needs UDP port 29809 free."""
    if interfaces is None:
        interfaces = [n for n in sorted(os.listdir("/sys/class/net")) if n != "lo"]
    mac = bytes([(secrets.randbits(8) & 0xFE) | 0x02]) + secrets.token_bytes(5)
    seq = secrets.randbelow(0x10000)
    found: dict[str, dict] = {}
    socks = []
    try:
        for ifc in interfaces:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ifc.encode())
                s.bind(("0.0.0.0", CLIENT_PORT))
                s.sendto(request(mac, seq), ("255.255.255.255", SWITCH_PORT))
            except OSError:
                s.close()
                continue
            s.setblocking(False)
            socks.append((ifc, s))
        end = time.time() + timeout
        while time.time() < end and socks:
            for ifc, s in socks:
                try:
                    data, src = s.recvfrom(2048)
                except BlockingIOError:
                    continue
                if src[1] != SWITCH_PORT:
                    continue
                r = parse(data, mac, seq)
                if r:
                    r["ip"] = r["ip"] or src[0]
                    r["interface"] = ifc
                    found[r["mac"]] = r
            time.sleep(0.05)
    finally:
        for _, s in socks:
            s.close()
    return list(found.values())
