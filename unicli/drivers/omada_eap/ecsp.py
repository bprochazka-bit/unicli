"""ECSP, the protocol between Omada access points and their controller:
the transport layer (no adoption logic yet).

- Discovery: the AP broadcasts DISCOVERY (type 1) to UDP 29810 every ~13 s
  while it has no controller. A controller answers with a unicast
  PRE_ADOPT_REQUEST (type 2) giving the TCP port to connect to; the AP takes
  the controller's address from the datagram's source.
- Manage channel: the AP connects to TCP 29814 with TLS (the controller is
  the TLS server) and the two sides exchange JSON messages.

Every message is JSON: {"header": {...}, "body": {...}}; header fields are
sent in TP-Link's order and nulls are left out. On UDP a datagram is a
uint32 big-endian length and the JSON. On TCP (inside TLS) a frame is a
uint32 big-endian length, then either the JSON ("old format") or, once
both sides agreed on the "magic" feature, 0xF0, a type byte (1 PING,
2 PONG, 3 DATA) and the JSON.

The AP checks the controller's TLS certificate against the TP-Link root
built into its firmware, so the TLS server needs a certificate chain the
AP accepts. UniCLI does not ship one: it is read from the paths given in
the configuration.
"""

from __future__ import annotations

import json
import socket
import ssl
import struct
import threading

DISCOVERY_PORT = 29810
MANAGE_PORT = 29814

MAGIC = 0xF0
FRAME_PING, FRAME_PONG, FRAME_DATA = 1, 2, 3
MAX_FRAME = 10 * 1024 * 1024
MAX_UDP = 2000


class MessageType:
    DISCOVERY = 1
    PRE_ADOPT_REQUEST = 2
    PRE_CONNECT_INFO = 3
    PRE_CONNECT_INFO_ACK = 4
    INFORM_REQUEST = 256
    INFORM_RESPONSE = 512
    SET_REQUEST = 4096
    INIT_SYNC = 4352
    REBUILD_REQUEST = 36864      # an AP that is already ours, back after a lost connection
    REBUILD_RESPONSE = 40960
    REBUILD_RESULT = 86016       # the AP's per-key result for a rebuild answer, seq echoed
    SET_RESPONSE = 8192
    FORGET_REQUEST = 16384
    GET_REQUEST = 24576
    GET_RESPONSE = 28672
    UPGRADE_REQUEST_V2 = 69632      # controller -> AP: {rebootAfterUpgrade, downloadLink, maxDownloadTime}
    UPGRADE_RESPONSE_V2 = 73728     # AP -> controller, seq echoed: {errcode, estimateUpgradeTime, ...}
    UPGRADE_NOTIFY_REQUEST = 77824  # AP -> controller: progress {content: {errcode, stage, reboot}}
    UPGRADE_NOTIFY_RESPONSE = 81920
    FORGET_REQUEST_NO_RESET = 131072
    PRE_CONNECT_INFO_RESPONSE = 1048576
    DEVICE_VERIFY_INFO = 1048577
    DEVICE_VERIFY_RESPONSE = 1048578
    SYSTEM_VERIFY_RESULT = 1048579
    DEVICE_NEGOTIATION = 1048580
    SYSTEM_NEGOTIATION = 1048581
    INIT_SYNC_RESULT = 1048582
    VERIFY_SYS_REQ = 1048592
    VERIFY_DEV_REQ = 1048593
    VERIFY_DEV_RESP = 1048594
    DEVICE_NEGOTIATION_REQUEST = 1048595
    REPORT = 1376256

    @classmethod
    def name(cls, value: int) -> str:
        for k, v in vars(cls).items():
            if v == value and k.isupper():
                return k
        return str(value)


class ECSPError(Exception):
    pass


class BadMessage(ECSPError):
    """A whole frame arrived but is not a message UniCLI can read: the
    stream is still in step, so the connection can go on."""

    def __init__(self, msg: str, excerpt: str = ""):
        super().__init__(msg)
        self.excerpt = excerpt


HEADER_ORDER = ("seq", "version", "verCap", "device", "mac", "type", "error", "compress", "dest",
                "timestamp", "ip", "seqNum", "last")


def mac_db(mac: str) -> str:
    """TP-Link's form of a MAC address in messages: AA-BB-CC-DD-EE-FF."""
    return mac.replace(":", "-").upper()


def mac_plain(mac: str) -> str:
    """aa:bb:cc:dd:ee:ff, UniCLI's form."""
    return mac.replace("-", ":").lower()


def ecsp_major(version: str | None) -> int:
    """The protocol major version from a header version such as "1.3.0" or
    "<x> 4.0.0" (the part after the last blank counts)."""
    if not version:
        return 1
    v = version.rsplit(" ", 1)[-1]
    try:
        return int(v.split(".")[0])
    except ValueError:
        return 1


def header(type_: int, mac: str, version: str | None = None, seq: int | None = None, error: int = 0,
           **extra) -> dict:
    h = {"seq": seq, "version": version, "mac": mac_db(mac), "type": type_, "error": error, **extra}
    return {k: h[k] for k in (*HEADER_ORDER, *[k for k in h if k not in HEADER_ORDER]) if h.get(k) is not None}


def message(hdr: dict, body: dict | None = None) -> dict:
    m = {"header": hdr}
    if body is not None:
        m["body"] = {k: v for k, v in body.items() if v is not None}
    return m


def dumps(msg: dict) -> bytes:
    return json.dumps(msg, separators=(",", ":"), ensure_ascii=False).encode()


def loads(data: bytes) -> dict:
    try:
        text = data.decode("utf-8", errors="replace")
        msg, end = json.JSONDecoder(strict=False).raw_decode(text)
    except ValueError as e:
        pos = getattr(e, "pos", 0) or 0
        raise BadMessage(f"not ECSP JSON: {e}", text[max(0, pos - 120):pos + 60]) from None
    if text[end:].strip("\0 \r\n"):
        raise ECSPError(f"ECSP JSON followed by {len(text) - end} more bytes: {text[end:end + 40]!r}")
    if not isinstance(msg, dict) or not isinstance(msg.get("header"), dict):
        raise ECSPError("ECSP message without a header")
    return msg


# -- UDP ---------------------------------------------------------------------
def udp_pack(msg: dict) -> bytes:
    payload = dumps(msg)
    if len(payload) > MAX_UDP:
        raise ECSPError(f"UDP message of {len(payload)} bytes (at most {MAX_UDP})")
    return struct.pack(">I", len(payload)) + payload


def udp_unpack(datagram: bytes) -> dict:
    if len(datagram) < 4:
        raise ECSPError("short datagram")
    n = struct.unpack(">I", datagram[:4])[0]
    if n != len(datagram) - 4 or n > MAX_UDP:
        raise ECSPError("datagram length does not match")
    return loads(datagram[4:])


SERVER_VERCAP = 0b0010   # the protocol versions UniCLI speaks: v2 only (bit n-1 = version n)


def negotiated_version(ver_cap: int | None) -> str | None:
    """The highest protocol version both sides support, as the controller
    writes it ("2.0.0"); None if there is none. The AP adopts with the
    version named in the PRE_ADOPT_REQUEST: echoing its own header version
    ("1.3.0") puts it into the v1 (RSA) handshake."""
    common = (ver_cap or 0) & SERVER_VERCAP
    if not common:
        return None
    return f"{common.bit_length()}.0.0"


def pre_adopt_request(discovery: dict, adopt_port: int = MANAGE_PORT) -> dict:
    """The answer to an AP's DISCOVERY that sends it to our manage port."""
    h = discovery["header"]
    version = negotiated_version(h.get("verCap"))
    if not version:
        raise ECSPError(f"the AP speaks no protocol version UniCLI does (verCap {h.get('verCap')})")
    return message(header(MessageType.PRE_ADOPT_REQUEST, h["mac"], version, dest=h.get("dest")),
                   {"adoptPort": adopt_port})


# -- TCP frames ----------------------------------------------------------------
def frame(msg: dict | None, magic: bool, kind: int = FRAME_DATA) -> bytes:
    payload = dumps(msg) if msg is not None else b""
    if magic:
        payload = bytes((MAGIC, kind)) + payload
    return struct.pack(">I", len(payload)) + payload


class Channel:
    """One AP's manage connection: reads and writes ECSP frames, answers
    PINGs. Thread-safe for sending."""

    def __init__(self, sock: socket.socket, peer: tuple):
        self.sock = sock
        self.peer = peer
        self.magic = False          # set once PRE_CONNECT_INFO_ACK negotiated it
        self.lock = threading.Lock()
        self.last_in = self.last_out = None  # message types, for diagnostics

    def _read(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("the AP closed the connection")
            buf += chunk
        return buf

    def recv(self) -> dict:
        """The next message; PINGs are answered on the way."""
        while True:
            n = struct.unpack(">I", self._read(4))[0]
            if n < 2 or n > MAX_FRAME:
                raise ECSPError(f"bad frame length {n}")
            data = self._read(n)
            if data[0] == MAGIC and data[1] in (FRAME_PING, FRAME_DATA):
                if data[1] == FRAME_PING:
                    with self.lock:
                        self.sock.sendall(frame(None, True, FRAME_PONG))
                    continue
                data = data[2:]
            m = loads(data)
            self.last_in = (m.get("header") or {}).get("type")
            return m

    def send(self, msg: dict, magic: bool | None = None) -> None:
        with self.lock:
            self.sock.sendall(frame(msg, self.magic if magic is None else magic))
            self.last_out = (msg.get("header") or {}).get("type")

    def where(self) -> str:
        """The last message each way, for logs."""
        return f"last received {MessageType.name(self.last_in)}, last sent {MessageType.name(self.last_out)}"

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def server_context(chain: str, key: str) -> ssl.SSLContext:
    """TLS server context for the manage port. The AP may present a client
    certificate; it is not needed and not checked."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(chain, key)
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


# -- adoption: mutual verification (legacy path) ------------------------------
# Firmware that sends an empty PRE_CONNECT_INFO (EAP670 1.3.13) proves it
# knows the AP's local account, and so must the controller: both hash the
# account with a random key the other side chose. Nothing is encrypted.
PROTOCOL_VERSION = "2.0.0"      # what the controller writes in its headers
CIPHER_SHA256, CIPHER_MD5 = 4, 5
VERIFY_RESULT_ACK = 1048585
INIT_SYNC_RESULT_ACK = 1048586
_HEX_UPPER = set("0123456789ABCDEF")


def password_hash(password: str, cipher_type: int | None, salt: str | None) -> str:
    import hashlib
    if cipher_type in (None, CIPHER_MD5):
        return hashlib.md5(password.encode()).hexdigest().upper()
    if cipher_type == CIPHER_SHA256:
        if not salt or len(salt) < 12 or set(salt) - _HEX_UPPER:
            raise ECSPError("bad salt for SHA256 verification")
        return hashlib.sha256(hashlib.md5(password.encode()).digest() + bytes.fromhex(salt)).hexdigest().upper()
    raise ECSPError(f"unknown cipherType {cipher_type}")


def legacy_auth(username: str, pw_hash: str, random_key: str) -> str:
    import hashlib
    inner = hashlib.sha256((username + pw_hash).encode()).hexdigest().upper()
    return hashlib.sha256((inner + random_key).encode()).hexdigest().upper()


class Verified:
    """The outcome of a verification: the AP's MAC, its PRE_CONNECT_INFO and
    the account it accepted."""

    def __init__(self, mac: str, pre_connect: dict, username: str, password: str):
        self.mac, self.pre_connect, self.username, self.password = mac, pre_connect, username, password


def verify(ch: Channel, accounts, dest_ip: str, timeout: float = 15,
           offer_spake: bool = True) -> Verified:
    """Run the controller side of verification on a fresh manage channel,
    up to VERIFY_RESULT_ACK. accounts: (username, password) candidates for
    the AP's local account. Changes nothing on the AP: what follows
    (SYSTEM_NEGOTIATION) is what adopts it."""
    import hmac
    import uuid
    ch.sock.settimeout(timeout)
    pci = ch.recv()
    h = pci["header"]
    if h.get("type") != MessageType.PRE_CONNECT_INFO:
        raise ECSPError(f"expected PRE_CONNECT_INFO, got {MessageType.name(h.get('type'))}")
    mac = mac_plain(h.get("mac", ""))
    if callable(accounts):  # accounts may depend on which AP this is
        accounts = accounts(mac)
    if not accounts:
        raise ECSPError(f"{mac} is not to be adopted by UniCLI")
    body = pci.get("body") or {}
    if body.get("preVerify") or body.get("pake") or body.get("features") or body.get("secureCap"):
        raise ECSPError("this AP asks for SPAKE2+ or quick adoption, which UniCLI does not do yet")
    dev_key = str(uuid.uuid4())
    ch.send(message(header(MessageType.PRE_CONNECT_INFO_RESPONSE, mac, PROTOCOL_VERSION, seq=h.get("seq")), {
        "randomKeyForDeviceVerify": dev_key, "destIp": dest_ip, "destPort": MANAGE_PORT,
        "destDiscPort": DISCOVERY_PORT, "cipherCap": [CIPHER_SHA256, CIPHER_MD5],
        "encryptCap": 65540 if offer_spake else 65536, "spakeEnable": 1 if offer_spake else 0}))
    dvi = ch.recv()
    if dvi["header"].get("type") != MessageType.DEVICE_VERIFY_INFO:
        raise ECSPError(f"expected DEVICE_VERIFY_INFO, got {MessageType.name(dvi['header'].get('type'))}")
    b = dvi.get("body") or {}
    if b.get("shareV") or b.get("encryptType"):
        raise ECSPError("this AP verifies with SPAKE2+, which UniCLI does not do yet")
    sys_key, ctype, salt = b.get("randomKeyForSystemVerify") or "", b.get("cipherType"), b.get("salt")
    if len(sys_key) < 36:
        raise ECSPError("the AP's random key is too short")
    got = (b.get("auth") or "").upper()
    for user, pw in accounts:
        try:
            pwh = password_hash(pw, ctype, salt)
        except ECSPError as e:
            ch.send(message(header(MessageType.DEVICE_VERIFY_RESPONSE, mac, PROTOCOL_VERSION, error=-25004), {}))
            raise ECSPError(f"verification refused: {e}") from None
        if hmac.compare_digest(legacy_auth(user, pwh, dev_key), got):
            break
    else:
        ch.send(message(header(MessageType.DEVICE_VERIFY_RESPONSE, mac, PROTOCOL_VERSION, error=-1), {}))
        raise ECSPError("the AP's account matches none UniCLI knows (give it with --username/--password)")
    ch.send(message(header(MessageType.DEVICE_VERIFY_RESPONSE, mac, PROTOCOL_VERSION),
                    {"auth": legacy_auth(user, pwh, sys_key)}))
    res = ch.recv()
    if res["header"].get("type") != MessageType.SYSTEM_VERIFY_RESULT or res["header"].get("error", 0) != 0:
        raise ECSPError(f"the AP did not accept the controller ({MessageType.name(res['header'].get('type'))}, "
                        f"error {res['header'].get('error')})")
    ch.send(message(header(VERIFY_RESULT_ACK, mac, PROTOCOL_VERSION)))
    return Verified(mac, pci, user, pw)


# -- informs: compression and fragments ----------------------------------------
LZO = "lzo-2.07"


def lzo_unpack(data: bytes) -> bytes:
    """TP-Link's LZO stream: blocks of uint32 raw length, uint32 compressed
    length, LZO1X data. Needs python3-lzo."""
    try:
        import lzo
    except ImportError:
        raise ECSPError("a compressed message arrived, and python3-lzo is not installed") from None
    out, i = [], 0
    while i < len(data):
        if len(data) - i < 8:
            raise ECSPError("truncated LZO block header")
        raw_len, comp_len = struct.unpack(">II", data[i:i + 8])
        i += 8
        if raw_len > MAX_FRAME or comp_len > len(data) - i:
            raise ECSPError("bad LZO block")
        try:
            out.append(lzo.decompress(data[i:i + comp_len], False, raw_len))
        except lzo.error as e:
            raise ECSPError(f"LZO: {e}") from None
        i += comp_len
    return b"".join(out)


def lzo_pack(data: bytes, block: int = 65536) -> bytes:
    import lzo
    out = []
    for i in range(0, len(data), block):
        c = lzo.compress(data[i:i + block], 1, False)
        out.append(struct.pack(">II", len(data[i:i + block]), len(c)) + c)
    return b"".join(out)


def body_of(msg: dict) -> dict:
    """A message's body, decompressed if the header says so."""
    import base64
    body = msg.get("body")
    comp = msg["header"].get("compress")
    if comp:
        if comp.lower() != LZO or not isinstance(body, dict) or "compressData" not in body:
            raise ECSPError(f"unsupported compression {comp!r}")
        try:
            raw = base64.b64decode(body["compressData"])
        except ValueError:
            raise ECSPError("bad base64 in a compressed message") from None
        text = lzo_unpack(raw).rstrip(b"\0 \r\n").decode("utf-8", errors="replace")  # NUL-terminated, like frames
        try:
            body, _ = json.JSONDecoder(strict=False).raw_decode(text)
        except ValueError as e:
            pos = getattr(e, "pos", 0) or 0
            raise BadMessage(f"compressed body is not JSON: {e}", text[max(0, pos - 120):pos + 60]) from None
        if not isinstance(body, dict):
            raise BadMessage("compressed body is not an object")
        return body
    return body if isinstance(body, dict) else {}


def deep_merge(a: dict, b: dict) -> dict:
    """Fragments of one inform: maps merged recursively, lists concatenated."""
    out = dict(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = deep_merge(out[k], v)
        elif isinstance(v, list) and isinstance(out.get(k), list):
            out[k] = out[k] + v
        else:
            out[k] = v
    return out


CONFIG_VERSION_WRAP = 65533


def next_config_version(v: int) -> int:
    return v % CONFIG_VERSION_WRAP + 1
