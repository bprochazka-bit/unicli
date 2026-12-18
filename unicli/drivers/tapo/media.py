"""Tapo camera media port (8800): download recordings from the SD card.

The protocol as pytapo (MIT) documents it in media_stream/session.py,
crypto.py and downloader.py:

  POST /stream HTTP/1.1, Content-Type multipart/mixed;boundary=--client-stream-boundary--
            -> 401, WWW-Authenticate: Digest realm, nonce, opaque[, encrypt_type="3"]
  again with HTTP Digest (MD5, qop auth, uri /stream) for user admin; its "password"
            is H(admin password) in uppercase hex, H = SHA256 if encrypt_type is 3 (else
            MD5; some firmware advertises 3 and takes MD5, so a 401 allows one MD5 try)
            -> 200, Key-Exchange: username="..." nonce="...", multipart/mixed reply
  parts     both ways: "--boundary", headers (Content-Type, Content-Length,
            X-If-Encrypt, X-Session-Id, X-Data-Sequence), blank line, body
  payload   AES-128-CBC, PKCS7, the same IV for every part:
            key = MD5(nonce + ":" + H(pw)), iv = MD5(username + ":" + nonce)
  download  {"type":"request","seq":S,"params":{"download":{"client_id": getUserID,
            "channels":[0],"media_type":0,"start_time":"T0","end_time":"T1",
            "player_id": UUID},"method":"get"}}
            -> video/mp2t parts (MPEG-TS, H.264 + G.711) as fast as the link allows,
            then a JSON notification {"event_type":"stream_status","status":"finished"}.
            The client acknowledges every window_size parts (X-Data-Received).
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import socket
import time
import uuid

from .client import TapoAuthError, TapoError, _aes

PORT = 8800
CLIENT_BOUNDARY = b"--client-stream-boundary--"
# the camera's error codes for "another client has the stream" (pytapo Downloader)
BUSY = {-52405: "too many requests", -52407: "too many clients", -52417: "busy", -52435: "playback slots full"}


def _hash(password: str, method: str) -> str:
    h = hashlib.sha256 if method == "sha256" else hashlib.md5
    return h(password.encode()).hexdigest().upper()


def parse_kv(s: str) -> dict:
    """'Digest realm="x", nonce="y"' or 'username="a" nonce="b"' -> {realm: x, ...}"""
    if s.lower().startswith("digest "):
        s = s[7:]
    return {k: (q if v.startswith('"') else v) for k, v, q in re.findall(r'([\w-]+)=("([^"]*)"|[^\s,]*)', s)}


class MediaSession:
    """One connection to the camera's media port."""

    def __init__(self, host: str, password: str, username: str = "admin", port: int = PORT,
                 timeout: float = 15, window_size: int = 200):
        self.host, self.port, self.username, self.password = host, port, username, password
        self.timeout, self.window_size = timeout, window_size
        self.sock: socket.socket | None = None
        self.buf = b""
        self.key = self.iv = None
        self.boundary = b"--device-stream-boundary--"

    # -- socket ---------------------------------------------------------------------
    def _recv(self) -> None:
        try:
            data = self.sock.recv(1 << 16)
        except OSError as e:
            raise TapoError(f"{self.host}:{self.port}: {e}") from None
        if not data:
            raise TapoError(f"{self.host}:{self.port}: the camera closed the connection")
        self.buf += data

    def _until(self, sep: bytes, limit: int = 1 << 16) -> bytes:
        while (i := self.buf.find(sep)) < 0:
            if len(self.buf) > limit:
                raise TapoError(f"{self.host}:{self.port}: no {sep!r} in the camera's answer")
            self._recv()
        out, self.buf = self.buf[:i + len(sep)], self.buf[i + len(sep):]
        return out

    def _exactly(self, n: int) -> bytes:
        while len(self.buf) < n:
            self._recv()
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def _send(self, first_line: bytes, headers: dict, body: bytes = b"", crlf: bool = False) -> None:
        msg = first_line + b"\r\n" + b"".join(f"{k}: {v}\r\n".encode() for k, v in headers.items()) + b"\r\n"
        try:
            self.sock.sendall(msg + body + (b"\r\n" if crlf else b""))
        except OSError as e:
            raise TapoError(f"{self.host}:{self.port}: {e}") from None

    def _response(self) -> tuple[int, dict]:
        """The status and headers of an HTTP response (some firmware puts the body
        of a 401, 'HTTP ERROR 401', before the next status line)."""
        head = self._until(b"\r\n\r\n")
        i = head.find(b"HTTP/")
        if i < 0:
            raise TapoError(f"{self.host}:{self.port}: not an HTTP answer")
        lines = head[i:].decode(errors="replace").split("\r\n")
        try:
            status = int(lines[0].split()[1])
        except (IndexError, ValueError):
            raise TapoError(f"{self.host}:{self.port}: bad status line {lines[0]!r}") from None
        hdrs = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        n = int(hdrs.get("content-length") or 0)
        if 0 < n < 1 << 16 and status != 200:   # a 200 is the multipart stream: its length is "-1"
            self._exactly(n)
        return status, hdrs

    # -- login ----------------------------------------------------------------------
    def _connect(self) -> None:
        self.close()
        self.buf = b""
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError as e:
            raise TapoError(f"{self.host}:{self.port}: {e}") from None

    def _open(self, method: str | None) -> None:
        """Log in; method None: the hash the camera asks for."""
        self._connect()
        line = b"POST /stream HTTP/1.1"
        headers = {"Content-Type": "multipart/mixed;boundary=" + CLIENT_BOUNDARY.decode(),
                   "Connection": "keep-alive", "Content-Length": "-1"}
        self._send(line, headers)
        status, h = self._response()
        if status != 401 or "www-authenticate" not in h:
            raise TapoError(f"{self.host}:{self.port}: expected a login challenge, got HTTP {status}")
        ch = parse_kv(h["www-authenticate"])
        if not ch.get("nonce") or "realm" not in ch:
            raise TapoError(f"{self.host}:{self.port}: incomplete login challenge")
        self.method = method or ("sha256" if ch.get("encrypt_type") == "3" else "md5")
        self.hashed = _hash(self.password, self.method)
        cnonce, nc, qop = os.urandom(24).hex(), "00000001", "auth"
        ha1 = hashlib.md5(f"{self.username}:{ch['realm']}:{self.hashed}".encode()).hexdigest()
        ha2 = hashlib.md5(b"POST:/stream").hexdigest()
        resp = hashlib.md5(f"{ha1}:{ch['nonce']}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
        headers["Authorization"] = (
            f'Digest username="{self.username}",realm="{ch["realm"]}",uri="/stream",algorithm=MD5,'
            f'nonce="{ch["nonce"]}",nc={nc},cnonce="{cnonce}",qop={qop},response="{resp}",'
            f'opaque="{ch.get("opaque", "")}"')
        self._send(line, headers)
        status, h = self._response()
        if status == 401:
            raise TapoAuthError(f"{self.host}: the camera refused the media login (HTTP 401)")
        if status != 200:
            raise TapoError(f"{self.host}:{self.port}: media login failed (HTTP {status})")
        kx = parse_kv(h.get("key-exchange") or "")
        if not kx.get("nonce") or not kx.get("username"):
            raise TapoError(f"{self.host}:{self.port}: no key exchange in the camera's answer")
        for p in (h.get("content-type") or "").split(";"):
            if p.strip().startswith("boundary="):
                self.boundary = p.strip()[9:].encode()
        if kx["username"] == "none":
            raise TapoError(f"{self.host}: the camera's media encryption is off (not supported)")
        self.key = hashlib.md5(f"{kx['nonce']}:{self.hashed}".encode()).digest()
        self.iv = hashlib.md5(f"{kx['username']}:{kx['nonce']}".encode()).digest()

    def open(self) -> "MediaSession":
        try:
            try:
                self._open(None)
            except TapoAuthError:
                if self.method != "sha256":
                    raise
                self.close()
                self._open("md5")   # firmware that advertises SHA-256 but takes MD5 (one retry, like the app)
        except BaseException:
            self.close()            # a refused login leaves no socket behind
            raise
        return self

    def close(self) -> None:
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def __enter__(self):
        return self.open()

    def __exit__(self, *exc):
        self.close()

    # -- parts ------------------------------------------------------------------------
    def send_json(self, obj: dict, session: int | None = None, extra: dict | None = None) -> None:
        body = json.dumps(obj, separators=(",", ":")).encode()
        h = {"Content-Type": "application/json", "Content-Length": str(len(body))}
        if session is not None:
            h["X-Session-Id"] = str(session)
        h.update(extra or {})
        self._send(b"--" + CLIENT_BOUNDARY, h, body, crlf=True)

    def read_part(self) -> tuple[dict, bytes]:
        """The next part from the camera: (headers, decrypted body)."""
        self._until(self.boundary, limit=1 << 24)
        raw = self._until(b"\r\n\r\n").decode(errors="replace")
        h = {}
        for ln in raw.split("\r\n"):
            if ":" in ln:
                k, v = ln.split(":", 1)
                h[k.strip().lower()] = v.strip()
        try:
            n = int(h.get("content-length", ""))
        except ValueError:
            raise TapoError(f"{self.host}:{self.port}: a part without a length") from None
        if not 0 <= n < 1 << 26:
            raise TapoError(f"{self.host}:{self.port}: implausible part length {n}")
        body = self._exactly(n)
        if h.get("x-if-encrypt") == "1":
            try:
                body = _aes(self.key, self.iv, body, False)
            except ValueError:
                raise TapoError(f"{self.host}: cannot decrypt the camera's data (wrong password?)") from None
        return h, body

    # -- download ---------------------------------------------------------------------
    def download(self, user_id: int, start: int, end: int, out, progress=None,
                 stall: float = 60) -> dict:
        """Write the recording [start, end] (Unix times) to the binary file out as
        MPEG-TS. progress(bytes) is called now and then. Returns {"bytes", "parts",
        "finished"}; finished False: the camera stopped sending before its
        end-of-stream note (the file has what arrived)."""
        seq = random.randint(1000, 0x7FFF)
        self.send_json({"type": "request", "seq": seq, "params": {"download": {
            "client_id": user_id, "channels": [0], "media_type": 0, "start_time": str(int(start)),
            "end_time": str(int(end)), "player_id": str(uuid.uuid4())}, "method": "get"}},
            extra={"X-Data-Window-Size": str(self.window_size)})
        self.sock.settimeout(stall)
        session, total, parts, finished, last = None, 0, 0, False, 0.0
        while True:
            try:
                h, body = self.read_part()
            except TapoError as e:
                if "timed out" in str(e) and parts:
                    break   # the camera went quiet: keep what came
                raise
            ctype = h.get("content-type", "")
            if h.get("x-session-id"):
                session = int(h["x-session-id"])
            if ctype == "application/json":
                try:
                    j = json.loads(body)
                except ValueError:
                    continue
                p = j.get("params") or {}
                if p.get("session_id") is not None:
                    session = int(p["session_id"])
                code = p.get("error_code")
                if j.get("type") == "response" and code not in (0, None):
                    code = int(code)
                    if code in BUSY:
                        raise TapoError(f"{self.host}: the camera is busy ({BUSY[code]}, {code}): another app "
                                        "is playing or downloading; try again later")
                    raise TapoError(f"{self.host}: the camera refused the download ({code})")
                if j.get("type") == "notification" and p.get("event_type") == "stream_status" \
                        and p.get("status") == "finished":
                    finished = True
                    break
                continue
            if ctype != "video/mp2t":
                continue
            out.write(body)
            total += len(body)
            parts += 1
            s = h.get("x-data-sequence")
            if s and s.isdigit() and int(s) % self.window_size == 0 and session is not None:
                ack = json.dumps({"type": "notification", "params": {"event_type": "stream_sequence"}},
                                 separators=(",", ":")).encode()
                self._send(b"--" + CLIENT_BOUNDARY, {
                    "X-Session-Id": str(session),
                    "X-Data-Received": str(self.window_size * (int(s) // self.window_size)),
                    "Content-Length": str(len(ack))}, ack)
            if progress and time.monotonic() - last > 1:
                last = time.monotonic()
                progress(total)
        return {"bytes": total, "parts": parts, "finished": finished}


# -- the audio of a recording -----------------------------------------------------------
# The camera puts G.711 in the MPEG-TS under private stream types players do not
# decode (0x90 A-law, 0x91 mu-law), so the video plays without sound. The audio
# is taken out into a WAV file (format 6 A-law / 7 mu-law, 8 bits a sample).
G711 = {0x90: 6, 0x91: 7}


def _packets(data: bytes):
    for i in range(0, len(data) - 187, 188):
        p = data[i:i + 188]
        if p[0] != 0x47:
            continue
        pid = ((p[1] & 0x1F) << 8) | p[2]
        afc = (p[3] >> 4) & 3
        off = 4 + (1 + p[4] if afc & 2 else 0)
        if afc & 1 and off < 188:
            yield pid, bool(p[1] & 0x40), p[off:]


def _section(payload: bytes) -> bytes:
    return payload[1 + payload[0]:] if payload else b""


def ts_audio(data: bytes) -> tuple[int, bytes, float] | None:
    """(WAV format tag, samples, seconds by the timestamps) of the G.711 audio in
    an MPEG-TS, or None."""
    pmt_pid = audio_pid = fmt = None
    out, pts = bytearray(), []
    for pid, start, pl in _packets(data):
        if pid == 0 and start and pmt_pid is None:
            s = _section(pl)
            if len(s) >= 12:
                pmt_pid = ((s[10] & 0x1F) << 8) | s[11]
        elif pid == pmt_pid and start and audio_pid is None:
            s = _section(pl)
            if len(s) < 12:
                continue
            end = 3 + (((s[1] & 0x0F) << 8) | s[2]) - 4
            j = 12 + (((s[10] & 0x0F) << 8) | s[11])
            while j + 5 <= min(end, len(s)):
                if s[j] in G711:
                    fmt, audio_pid = G711[s[j]], ((s[j + 1] & 0x1F) << 8) | s[j + 2]
                    break
                j += 5 + (((s[j + 3] & 0x0F) << 8) | s[j + 4])
        elif pid == audio_pid:
            if start:
                if len(pl) < 9 or pl[:3] != b"\0\0\1":
                    continue
                if pl[7] & 0x80 and len(pl) >= 14:
                    b = pl[9:14]
                    pts.append((((b[0] >> 1) & 7) << 30 | b[1] << 22 | (b[2] >> 1) << 15 | b[3] << 7 | b[4] >> 1)
                               / 90000)
                pl = pl[9 + pl[8]:]
            out += pl
    if not out:
        return None
    return fmt, bytes(out), (pts[-1] - pts[0]) if len(pts) > 1 else 0.0


def wav(fmt: int, samples: bytes, seconds: float) -> bytes:
    """A WAV file of G.711 samples; the rate (8 or 16 kHz) from their count and length."""
    rate = 8000
    if seconds > 1:
        rate = min((8000, 16000), key=lambda r: abs(len(samples) / seconds - r))
    hdr = (b"fmt " + (18).to_bytes(4, "little") + fmt.to_bytes(2, "little") + (1).to_bytes(2, "little")
           + rate.to_bytes(4, "little") + rate.to_bytes(4, "little") + (1).to_bytes(2, "little")
           + (8).to_bytes(2, "little") + (0).to_bytes(2, "little"))
    fact = b"fact" + (4).to_bytes(4, "little") + len(samples).to_bytes(4, "little")
    body = hdr + fact + b"data" + len(samples).to_bytes(4, "little") + samples + (b"\0" if len(samples) % 2 else b"")
    return b"RIFF" + (4 + len(body)).to_bytes(4, "little") + b"WAVE" + body
