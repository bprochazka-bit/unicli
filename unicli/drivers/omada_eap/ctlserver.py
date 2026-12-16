"""UniCLI as the controller of Omada access points (ECSP v2): the listeners
and one session per adopted AP.

Only APs the controller has been told to adopt are answered: an AP that
broadcasts discovery is invited (PRE_ADOPT_REQUEST) only if `accounts(mac)`
returns credentials for it, and a manage connection from any other AP is
dropped after its first message. Adoption replaces the AP's standalone
configuration, so nothing here happens to an AP by accident.

What the AP is told to run (the initial sync after DEVICE_NEGOTIATION and
later SET_REQUESTs) comes from the caller: `build_sync(session)`.
"""

from __future__ import annotations

import logging
import socket
import ssl
import threading
import time

from . import ecsp
from .ecsp import MessageType as T

log = logging.getLogger("unicli.omada.ctl")

INVITE_EVERY = 30.0          # seconds between PRE_ADOPT_REQUESTs to one AP
SET_TIMEOUT = 30.0


class Session:
    """One adopted AP's manage channel after verification."""

    def __init__(self, server: "ECSPServer", ch: ecsp.Channel, verified: ecsp.Verified):
        self.server, self.ch, self.verified = server, ch, verified
        self.mac = verified.mac
        self.negotiation: dict = {}         # the AP's DEVICE_NEGOTIATION body
        self.informs: dict = {}             # latest INFORM body per section
        self.last_inform = 0.0
        self.config_version = 0
        self._seq = 0
        self._waiting: dict[int, list] = {}  # sequenceId -> [event, response]
        self._lock = threading.Lock()
        self.closed = threading.Event()

    def _hdr(self, type_: int, seq: int | None = None, **kw) -> dict:
        return ecsp.header(type_, self.mac, ecsp.PROTOCOL_VERSION, seq=seq, **kw)

    # -- adoption --------------------------------------------------------------
    def negotiate(self, timeout: float = 60) -> None:
        """DEVICE_NEGOTIATION -> SYSTEM_NEGOTIATION -> INIT_SYNC_RESULT -> ACK."""
        self.ch.sock.settimeout(timeout)
        m = self.ch.recv()
        if m["header"].get("type") != T.DEVICE_NEGOTIATION:
            raise ecsp.ECSPError(f"expected DEVICE_NEGOTIATION, got {T.name(m['header'].get('type'))}")
        self.negotiation = m.get("body") or {}
        body = self.server.build_sync(self)
        self.config_version = int(body.get("configVersion") or 1)
        self.ch.send(ecsp.message(self._hdr(T.SYSTEM_NEGOTIATION, seq=m["header"].get("seq")), body))
        r = self.ch.recv()
        if r["header"].get("type") != T.INIT_SYNC_RESULT:
            raise ecsp.ECSPError(f"expected INIT_SYNC_RESULT, got {T.name(r['header'].get('type'))}")
        if r["header"].get("error", 0) != 0:
            raise ecsp.ECSPError(f"the AP refused the initial configuration (error {r['header'].get('error')}): "
                                 f"{r.get('body')}")
        self.ch.send(ecsp.message(self._hdr(ecsp.INIT_SYNC_RESULT_ACK, seq=r["header"].get("seq"))))

    # -- steady state ------------------------------------------------------------
    def run(self, idle_timeout: float = 600) -> None:
        """Receive until the AP goes away; answers informs, matches SET_RESPONSEs."""
        self.ch.sock.settimeout(idle_timeout)
        answered_inform = False
        try:
            while True:
                m = self.ch.recv()
                h, b = m["header"], m.get("body") or {}
                t = h.get("type")
                if t == T.INFORM_REQUEST:
                    self.informs.update(b if isinstance(b, dict) else {"data": b})
                    self.last_inform = time.time()
                    if not answered_inform:
                        self.ch.send(ecsp.message(ecsp.header(T.INFORM_RESPONSE, self.mac, h.get("version"),
                                                              seq=h.get("seq"))))
                        answered_inform = True
                    self.server.on_inform(self, b)
                elif t == T.SET_RESPONSE:
                    w = self._waiting.get(b.get("sequenceId"))
                    if w:
                        w[1] = m
                        w[0].set()
                else:
                    log.debug("%s: %s", self.mac, T.name(t))
        except (OSError, ConnectionError, ecsp.ECSPError) as e:
            log.info("%s: manage channel closed: %s", self.mac, e)
        finally:
            self.close()

    def set(self, keys: dict, timeout: float = SET_TIMEOUT) -> dict:
        """Send configuration keys; returns the SET_RESPONSE body."""
        with self._lock:
            self._seq += 1
            seq = self._seq
            self.config_version += 1
            body = {**keys, "sequenceId": seq, "configVersion": self.config_version}
            ev = threading.Event()
            self._waiting[seq] = [ev, None]
        try:
            self.ch.send(ecsp.message(self._hdr(T.SET_REQUEST, seq=seq), body))
            if not ev.wait(timeout):
                raise ecsp.ECSPError(f"{self.mac}: no answer to the configuration change within {timeout:.0f}s")
            resp = self._waiting[seq][1]
        finally:
            self._waiting.pop(seq, None)
        rb = resp.get("body") or {}
        if rb.get("errcode", resp["header"].get("error", 0)) not in (0, None):
            raise ecsp.ECSPError(f"{self.mac}: the AP refused the change (errcode {rb.get('errcode')})")
        return rb

    def close(self) -> None:
        if not self.closed.is_set():
            self.closed.set()
            self.ch.close()
            if self.server.sessions.get(self.mac) is self:
                del self.server.sessions[self.mac]
            self.server.on_close(self)


class ECSPServer:
    def __init__(self, bind_ip: str, chain: str | None, key: str | None, accounts, build_sync,
                 on_session=None, on_inform=None, on_close=None, on_discovery=None,
                 discovery_port: int = ecsp.DISCOVERY_PORT, manage_port: int = ecsp.MANAGE_PORT):
        self.bind_ip = bind_ip
        self.tls = ecsp.server_context(chain, key) if chain and key else None
        self.accounts = accounts            # mac -> [(user, password)] or [] if not ours
        self.build_sync = build_sync        # Session -> SYSTEM_NEGOTIATION body
        self.on_session = on_session or (lambda s: None)
        self.on_inform = on_inform or (lambda s, b: None)
        self.on_close = on_close or (lambda s: None)
        self.on_discovery = on_discovery or (lambda mac, ip, msg: None)
        self.discovery_port, self.manage_port = discovery_port, manage_port
        self.sessions: dict[str, Session] = {}
        self._invited: dict[str, float] = {}
        self._stop = threading.Event()
        self._socks: list[socket.socket] = []

    # -- listeners ---------------------------------------------------------------
    def start(self) -> None:
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        udp.bind(("", self.discovery_port))
        udp.settimeout(1)
        tcp = socket.socket()
        tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp.bind((self.bind_ip, self.manage_port))
        tcp.listen(16)
        tcp.settimeout(1)
        self._socks = [udp, tcp]
        self.discovery_port, self.manage_port = udp.getsockname()[1], tcp.getsockname()[1]
        for fn, s in ((self._udp_loop, udp), (self._tcp_loop, tcp)):
            threading.Thread(target=fn, args=(s,), daemon=True, name=f"ecsp-{fn.__name__}").start()

    def stop(self) -> None:
        self._stop.set()
        for s in self._socks:
            s.close()
        for sess in list(self.sessions.values()):
            sess.close()

    def _udp_loop(self, udp: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, src = udp.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                self.handle_discovery(data, src, udp)
            except ecsp.ECSPError as e:
                log.debug("discovery from %s: %s", src[0], e)

    def handle_discovery(self, data: bytes, src: tuple, udp: socket.socket) -> bool:
        """Invite the AP if it is ours; returns whether it was invited."""
        msg = ecsp.udp_unpack(data)
        h = msg["header"]
        if h.get("type") != T.DISCOVERY:
            return False
        mac = ecsp.mac_plain(h.get("mac", ""))
        self.on_discovery(mac, src[0], msg)
        if mac in self.sessions or not self.accounts(mac):
            return False
        now = time.time()
        if now - self._invited.get(mac, 0) < INVITE_EVERY:
            return False
        self._invited[mac] = now
        udp.sendto(ecsp.udp_pack(ecsp.pre_adopt_request(msg, self.manage_port)), src)
        log.info("invited %s at %s", mac, src[0])
        return True

    def _tcp_loop(self, tcp: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                raw, peer = tcp.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.handle_connection, args=(raw, peer), daemon=True,
                             name=f"ecsp-{peer[0]}").start()

    def handle_connection(self, raw: socket.socket, peer: tuple) -> Session | None:
        try:
            raw.settimeout(15)
            first = raw.recv(1, socket.MSG_PEEK)
            if first == b"\x16":
                if not self.tls:
                    raise ecsp.ECSPError("the AP wants TLS, but no controller certificate is configured")
                raw = self.tls.wrap_socket(raw, server_side=True)
            ch = ecsp.Channel(raw, peer)
            v = ecsp.verify(ch, self.accounts, self.bind_ip)
            sess = Session(self, ch, v)
            old = self.sessions.get(v.mac)
            if old:
                old.close()
            sess.negotiate()
            self.sessions[v.mac] = sess
            self.on_session(sess)
        except (OSError, ssl.SSLError, ConnectionError, ecsp.ECSPError) as e:
            log.info("manage connection from %s: %s", peer[0], e)
            try:
                raw.close()
            except OSError:
                pass
            return None
        threading.Thread(target=sess.run, daemon=True, name=f"ecsp-{sess.mac}").start()
        return sess
