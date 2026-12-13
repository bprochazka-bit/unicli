"""UniFi "inform" packet codec.

Wire format (big endian)::

    0   4  magic   b"TNBU"
    4   4  packet version (0)
    8   6  device MAC
    14  2  flags   0x01 encrypted, 0x02 zlib, 0x04 snappy, 0x08 AES-GCM
    16  16 IV
    32  4  payload version (1)
    36  4  payload length
    40  .. payload

CBC payloads are AES-128-CBC with PKCS#7 padding. GCM payloads use the
40-byte header as associated data and carry the 16-byte tag at the end.
Factory-default devices use the well-known key md5("ubnt").
"""

from __future__ import annotations

import os
import struct
import zlib
from dataclasses import dataclass

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"TNBU"
DEFAULT_KEY = bytes.fromhex("ba86f2bbe107c7c57eb5f2690775c712")
DEFAULT_KEY_HEX = DEFAULT_KEY.hex()

F_ENCRYPTED = 0x01
F_ZLIB = 0x02
F_SNAPPY = 0x04
F_GCM = 0x08

_HDR = struct.Struct(">4sI6sH16sII")
HEADER_LEN = _HDR.size  # 40


class InformError(Exception):
    pass


@dataclass
class Header:
    version: int
    mac: str
    flags: int
    iv: bytes
    data_version: int
    length: int

    @property
    def gcm(self) -> bool:
        return bool(self.flags & F_GCM)


@dataclass
class Packet:
    header: Header
    payload: bytes  # decrypted, decompressed

    @property
    def mac(self) -> str:
        return self.header.mac


def mac_to_bytes(mac: str) -> bytes:
    return bytes.fromhex(mac.replace(":", "").replace("-", ""))


def parse_header(raw: bytes) -> Header:
    if len(raw) < HEADER_LEN:
        raise InformError("packet too short")
    magic, ver, mac, flags, iv, dver, length = _HDR.unpack_from(raw)
    if magic != MAGIC:
        raise InformError("bad magic %r" % magic)
    if len(raw) < HEADER_LEN + length:
        raise InformError("truncated payload")
    return Header(ver, mac.hex(":"), flags, iv, dver, length)


def decode(raw: bytes, key: bytes) -> Packet:
    """Decrypt and decompress an inform packet; raises InformError on failure."""
    hdr = parse_header(raw)
    body = raw[HEADER_LEN:HEADER_LEN + hdr.length]
    if hdr.flags & F_ENCRYPTED or hdr.flags & F_GCM:
        try:
            if hdr.gcm:
                body = AESGCM(key).decrypt(hdr.iv, body, raw[:HEADER_LEN])
            else:
                dec = Cipher(algorithms.AES(key), modes.CBC(hdr.iv)).decryptor()
                body = dec.update(body) + dec.finalize()
                unpad = padding.PKCS7(128).unpadder()
                body = unpad.update(body) + unpad.finalize()
        except Exception as e:  # wrong key or corrupt
            raise InformError("decrypt failed: %s" % (e.__class__.__name__,)) from None
    try:
        if hdr.flags & F_ZLIB:
            body = zlib.decompress(body)
        elif hdr.flags & F_SNAPPY:
            body = snappy_decompress(body)
    except Exception as e:
        raise InformError("decompress failed: %s" % e) from None
    if not body.startswith(b"{"):
        raise InformError("payload is not JSON (wrong key?)")
    return Packet(hdr, body)


def encode(mac: str, payload: bytes, key: bytes, gcm: bool = False,
           compression: int = 0) -> bytes:
    """Build an encrypted inform packet.  Controller responses must not be
    compressed: device firmware ignores the compression flags on replies."""
    if compression == F_ZLIB:
        body = zlib.compress(payload)
    elif compression == F_SNAPPY:
        body = snappy_compress(payload)
    else:
        body = payload
        compression = 0
    iv = os.urandom(16)
    flags = F_ENCRYPTED | compression
    if gcm:
        flags |= F_GCM
        hdr = _HDR.pack(MAGIC, 0, mac_to_bytes(mac), flags, iv, 1, len(body) + 16)
        enc = AESGCM(key).encrypt(iv, body, hdr)
    else:
        pad = padding.PKCS7(128).padder()
        body = pad.update(body) + pad.finalize()
        c = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        enc = c.update(body) + c.finalize()
        hdr = _HDR.pack(MAGIC, 0, mac_to_bytes(mac), flags, iv, 1, len(enc))
    return hdr + enc


# --- snappy (raw block format), pure python -------------------------------

def _varint(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, pos
        shift += 7


def snappy_decompress(data: bytes) -> bytes:
    length, pos = _varint(data, 0)
    out = bytearray()
    n = len(data)
    while pos < n:
        tag = data[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:
            ln = tag >> 2
            if ln >= 60:
                nb = ln - 59
                ln = int.from_bytes(data[pos:pos + nb], "little")
                pos += nb
            ln += 1
            out += data[pos:pos + ln]
            pos += ln
            continue
        if kind == 1:
            ln = ((tag >> 2) & 7) + 4
            off = ((tag >> 5) << 8) | data[pos]
            pos += 1
        elif kind == 2:
            ln = (tag >> 2) + 1
            off = int.from_bytes(data[pos:pos + 2], "little")
            pos += 2
        else:
            ln = (tag >> 2) + 1
            off = int.from_bytes(data[pos:pos + 4], "little")
            pos += 4
        if off == 0 or off > len(out):
            raise InformError("bad snappy offset")
        start = len(out) - off
        for i in range(ln):  # may overlap
            out.append(out[start + i])
    if len(out) != length:
        raise InformError("snappy length mismatch")
    return bytes(out)


def snappy_compress(data: bytes) -> bytes:
    """Valid snappy stream using literals only (no matching)."""
    out = bytearray()
    n = len(data)
    v = n
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            break
    pos = 0
    while pos < n:
        chunk = data[pos:pos + 65536]
        ln = len(chunk) - 1
        if ln < 60:
            out.append(ln << 2)
        elif ln < 256:
            out += bytes([60 << 2, ln])
        else:
            out += bytes([61 << 2]) + ln.to_bytes(2, "little")
        out += chunk
        pos += len(chunk)
    return bytes(out)
