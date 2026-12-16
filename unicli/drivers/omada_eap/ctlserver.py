"""UniCLI as the controller of Omada access points (ECSP v2): the listeners
and one session per adopted AP.

Only APs the controller has been told to adopt are answered: an AP that
broadcasts discovery is invited (PRE_ADOPT_REQUEST) only if `accounts(mac)`
returns credentials for it, and a manage connection from any other AP is
dropped after its first message. Adoption replaces the AP's standalone
configuration, so nothing here happens to an AP by accident.

The order, as TP-Link's controller does it: after verification the AP
reports itself (DEVICE_NEGOTIATION); the controller answers with
SYSTEM_NEGOTIATION, which carries only the account, time, controller
settings and inform subscription (`build_negotiation(session)`); the AP
confirms (INIT_SYNC_RESULT, acknowledged). The configuration itself
(SSIDs, radios, LAN) goes out as one full SET_REQUEST when the AP's first
INFORM arrives (`build_config(session)`); later changes are SET_REQUESTs
with only the changed keys.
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


def refusal_detail(rb: dict, sent: dict) -> str:
    """What the AP said about a refused SET: the keys it refused (those with
    an errcode of their own) and its other result fields."""
    bad = [k for k, v in rb.items() if isinstance(v, dict) and v.get("errcode") not in (0, None)]
    other = {k: v for k, v in rb.items() if not isinstance(v, (dict, list)) and k not in ("errcode", "sequenceId")}
    parts = []
    if bad:
        parts.append("refused: " + ", ".join(f"{k} ({rb[k].get('errcode')})" for k in bad))
    if other:
        parts.append(", ".join(f"{k} {v}" for k, v in other.items()))
    lists = [k for k, v in rb.items() if isinstance(v, list)]
    if lists:
        parts.append("lists: " + ", ".join(f"{k}={str(rb[k])[:200]}" for k in lists))
    if not parts and sent:
        parts.append("no detail; sent " + ", ".join(sorted(sent)))
    return "; " + "; ".join(parts) if parts else ""
REBUILD_TIMEOUT = 120.0   # the EAP670 takes ~30 s to apply a whole configuration (radios restart)


class Session:
    """One adopted AP's manage channel after verification."""

    def __init__(self, server: "ECSPServer", ch: ecsp.Channel, verified: ecsp.Verified):
        self.server, self.ch, self.verified = server, ch, verified
        self.mac = verified.mac
        self.negotiation: dict = {}         # the AP's DEVICE_NEGOTIATION body
        self.informs: dict = {}             # latest INFORM body per section
        self.last_inform = 0.0
        self.config_version = 0             # UniCLI's version of the AP's configuration
        self.configured = threading.Event()  # the full configuration was accepted
        self.config_error: str | None = None
        self._frags: dict = {}
        self.pending: dict | None = None      # the full configuration being sent
        self.rebuild: dict | None = None      # the AP's REBUILD_REQUEST, if it came back that way
        self.rebuild_reported = 0             # the configVersion it reported then
        self.sent_account = False             # the configuration it took carried its login
        self.unchanged = False                # it came back running what it had: nothing resent
        self.dst: dict | None = None          # the daylight-saving block the AP runs
        self._seq = 0
        self._waiting: dict[int, list] = {}  # sequenceId -> [event, response]
        self._lock = threading.Lock()
        self.closed = threading.Event()

    def _hdr(self, type_: int, seq: int | None = None, **kw) -> dict:
        return ecsp.header(type_, self.mac, ecsp.PROTOCOL_VERSION, seq=seq, **kw)

    # -- adoption --------------------------------------------------------------
    def negotiate(self, timeout: float = 60) -> None:
        """DEVICE_NEGOTIATION -> SYSTEM_NEGOTIATION -> INIT_SYNC_RESULT -> ACK;
        or REBUILD_REQUEST from an AP that already belongs to this
        controller, answered with its whole configuration from run()."""
        self.ch.sock.settimeout(timeout)
        m = self.ch.recv()
        if m["header"].get("type") == T.REBUILD_REQUEST:
            self.rebuild = m
            self.negotiation = self.server.load_negotiation(self.mac) or {}
            body = ecsp.body_of(m)
            log.info("%s: rebuild request (configVersion %s; %s)", self.mac, body.get("configVersion"),
                     ", ".join(sorted(body)) or "no body")
            reported = int(body.get("configVersion") or 0)
            self.rebuild_reported = reported
            self.config_version = ecsp.next_config_version(reported)
            return
        if m["header"].get("type") != T.DEVICE_NEGOTIATION:
            raise ecsp.ECSPError(f"expected DEVICE_NEGOTIATION, got {T.name(m['header'].get('type'))}")
        self.negotiation = ecsp.body_of(m)
        reported = int(self.negotiation.get("configVersion") or 0)
        body = {"sequenceId": self._next_seq(), "configVersion": reported, **self.server.build_negotiation(self)}
        self.config_version = ecsp.next_config_version(reported)
        self.ch.send(ecsp.message(self._hdr(T.SYSTEM_NEGOTIATION), body))
        r = self.ch.recv()
        if r["header"].get("type") != T.INIT_SYNC_RESULT:
            raise ecsp.ECSPError(f"expected INIT_SYNC_RESULT, got {T.name(r['header'].get('type'))}")
        if r["header"].get("error", 0) != 0:
            raise ecsp.ECSPError(f"the AP refused the initial configuration (error {r['header'].get('error')}): "
                                 f"{r.get('body')}")
        self.ch.send(ecsp.message(self._hdr(ecsp.INIT_SYNC_RESULT_ACK, seq=r["header"].get("seq"))))

    def _next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    def _inform(self, m: dict) -> dict | None:
        """The whole inform body once its last fragment is in, else None."""
        h = m["header"]
        b = ecsp.body_of(m)
        if h.get("last") is None and not h.get("seqNum"):
            return b
        key = str(h.get("seqNum") or "").split(".")[0] or str(h.get("seq"))
        merged = ecsp.deep_merge(self._frags.pop(key, {}), b)
        if h.get("last") is False:
            self._frags[key] = merged
            return None
        return merged

    def _send_full_config(self) -> None:
        try:
            body = self.server.build_config(self)
            r = self._set(body, full=True)
            log.info("%s: configuration %s in place", self.mac, r.get("configVersion"))
        except Exception as e:  # noqa: BLE001 - reported, the session stays up
            self.config_error = str(e)
            log.warning("%s: configuration refused: %s", self.mac, e)
        try:
            self.server.on_configured(self)
        finally:
            if not self.config_error:
                self.configured.set()  # after on_configured has recorded what the AP runs

    def _send_rebuild(self) -> None:
        """Answer the REBUILD_REQUEST with the whole configuration, as
        TP-Link's controller does when the AP's version is not its own
        (errorCode 0, reset 0, needResult 1), and wait for the AP's result."""
        req = self.rebuild["header"]
        seq = req.get("seq")
        try:
            cfg = self.server.build_config(self)
            if self.server.runs(self, self.rebuild_reported, cfg):
                # it runs this configuration already: TP-Link's short answer, nothing resent
                self.config_version = self.rebuild_reported
                self.ch.send(ecsp.message(self._hdr(T.REBUILD_RESPONSE, seq=seq), {"errorCode": 0, "reset": 1}))
                log.info("%s: back, configuration %s unchanged", self.mac, self.config_version)
                self.pending = cfg
                self.unchanged = True
                self.server.on_configured(self)
                self.configured.set()
                return
            self.sent_account = "userAccount" in cfg
            body = {**cfg, "sequenceId": seq, "configVersion": self.config_version,
                    "errorCode": 0, "reset": 0, "needResult": 1}
            ev = threading.Event()
            with self._lock:
                self._waiting[seq] = [ev, None]
            try:
                self.ch.send(ecsp.message(self._hdr(T.REBUILD_RESPONSE, seq=seq), body))
                if not ev.wait(REBUILD_TIMEOUT):
                    raise ecsp.ECSPError(f"{self.mac}: no result for the rebuild within {REBUILD_TIMEOUT:.0f}s")
                resp = self._waiting[seq][1]
            finally:
                self._waiting.pop(seq, None)
            rb = ecsp.body_of(resp)
            code = rb.get("errcode", rb.get("errorCode", resp["header"].get("error", 0)))
            if code not in (0, None):
                raise ecsp.ECSPError(f"{self.mac}: the AP refused the configuration (errcode {code}): {rb}")
            log.info("%s: configuration %s in place (rebuild)", self.mac, rb.get("configVersion"))
        except Exception as e:  # noqa: BLE001 - reported, the session stays up
            self.config_error = str(e)
            log.warning("%s: rebuild configuration refused: %s", self.mac, e)
        try:
            self.server.on_configured(self)
        finally:
            if not self.config_error:
                self.configured.set()

    # -- steady state ------------------------------------------------------------
    def run(self, idle_timeout: float = 600) -> None:
        """Receive until the AP goes away; answers informs, matches SET_RESPONSEs."""
        self.ch.sock.settimeout(idle_timeout)
        first = self.rebuild is None   # after a rebuild the configuration went with its answer
        if self.rebuild is not None:
            threading.Thread(target=self._send_rebuild, daemon=True, name=f"ecsp-rebuild-{self.mac}").start()
        try:
            while True:
                try:
                    m = self.ch.recv()
                except ecsp.BadMessage as e:
                    log.warning("%s: skipped a message: %s; around it: %r", self.mac, e, e.excerpt)
                    continue
                h = m["header"]
                t = h.get("type")
                if t == T.INFORM_REQUEST:
                    try:
                        b = self._inform(m)
                    except ecsp.BadMessage as e:
                        # acknowledged all the same, or the AP gives up on the connection
                        log.warning("%s: unreadable report: %s; around it: %r", self.mac, e, e.excerpt)
                        self.ch.send(ecsp.message(ecsp.header(T.INFORM_RESPONSE, self.mac, h.get("version"),
                                                              seq=h.get("seq"))))
                        continue
                    if b is None:
                        continue
                    if b.get("needReply", 1) != 0:
                        self.ch.send(ecsp.message(ecsp.header(T.INFORM_RESPONSE, self.mac, h.get("version"),
                                                              seq=h.get("seq"))))
                    self.informs.update(b)
                    self.last_inform = time.time()
                    if first:  # the configuration goes out with the first inform, as TP-Link's does
                        first = False
                        threading.Thread(target=self._send_full_config, daemon=True,
                                         name=f"ecsp-cfg-{self.mac}").start()
                    self.server.on_inform(self, b)
                elif t == T.UPGRADE_NOTIFY_REQUEST:
                    b = ecsp.body_of(m) if isinstance(m.get("body"), dict) else {}
                    if b.get("needReply", True):
                        self.ch.send(ecsp.message(self._hdr(T.UPGRADE_NOTIFY_RESPONSE, seq=self._next_seq()), {}))
                    self.server.on_upgrade(self, b.get("content") or {})
                else:
                    # a result: SET_RESPONSE, the AP's answer to a rebuild or an
                    # upgrade request, matched by sequence
                    b = ecsp.body_of(m) if isinstance(m.get("body"), dict) else {}
                    key = b.get("sequenceId", h.get("seq"))
                    w = self._waiting.get(key)
                    if w and t != T.INFORM_RESPONSE:
                        w[1] = m
                        w[0].set()
                    else:
                        log.info("%s: unexpected %s (seq %s; %s)", self.mac, T.name(t), h.get("seq"),
                                 ", ".join(sorted(b)) or "no body")
        except (OSError, ConnectionError, ecsp.ECSPError) as e:
            if self.closed.is_set():
                log.info("%s: manage channel closed by UniCLI", self.mac)
            else:
                log.info("%s: manage channel closed: %s", self.mac, e)
        finally:
            self.close()

    def set(self, keys: dict, timeout: float = SET_TIMEOUT) -> dict:
        """Change some configuration keys; returns the SET_RESPONSE body."""
        return self._set(keys, False, timeout)

    def _set(self, keys: dict, full: bool, timeout: float = SET_TIMEOUT) -> dict:
        """A full SET carries the configVersion the AP is to run; an
        incremental one only configVersionInc 1, and the AP moves its version
        on by one itself (TP-Link's controller leaves configVersion out: the
        EAP670 takes one given there as is, and the versions part)."""
        seq = self._next_seq()
        with self._lock:
            if full:
                body = {"sequenceId": seq, "configVersion": self.config_version, **keys}
            else:
                body = {"sequenceId": seq, "configVersionInc": 1, **keys}
                self.config_version = ecsp.next_config_version(self.config_version)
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
            raise ecsp.ECSPError(f"{self.mac}: the AP refused the change (errcode {rb.get('errcode')}"
                                 f"{refusal_detail(rb, keys)})")
        return rb

    def _request(self, type_: int, body: dict, timeout: float) -> dict:
        """Send a message and wait for the answer with the same seq; its body."""
        seq = self._next_seq()
        ev = threading.Event()
        with self._lock:
            self._waiting[seq] = [ev, None]
        try:
            self.ch.send(ecsp.message(self._hdr(type_, seq=seq), {"sequenceId": seq, **body}
                                      if type_ == T.SET_REQUEST else body))
            if not ev.wait(timeout):
                raise ecsp.ECSPError(f"{self.mac}: no answer within {timeout:.0f}s")
            resp = self._waiting[seq][1]
        finally:
            self._waiting.pop(seq, None)
        rb = resp.get("body") if isinstance(resp.get("body"), dict) else {}
        code = rb.get("errcode", resp["header"].get("error", 0))
        if code not in (0, None) or resp["header"].get("error", 0) != 0:
            raise ecsp.ECSPError(f"{self.mac}: the AP refused it (errcode {code})")
        return rb

    def action(self, keys: dict, timeout: float = 60) -> dict:
        """A SET that changes no configuration (reboot): no version fields."""
        return self._request(T.SET_REQUEST, keys, timeout)

    def upgrade(self, link: str, timeout: float = 60) -> dict:
        """Ask the AP to fetch firmware from link, write it and reboot."""
        return self._request(T.UPGRADE_REQUEST_V2, {"rebootAfterUpgrade": True, "downloadLink": link,
                                                    "maxDownloadTime": 600, "upgradeSceneCode": 3}, timeout)

    @property
    def local_ip(self) -> str:
        """The address of this end of the connection: the one the AP reaches."""
        return self.ch.sock.getsockname()[0]

    def forget(self, reset: bool = True) -> None:
        """Release the AP (reset: back to its factory settings)."""
        t = T.FORGET_REQUEST if reset else T.FORGET_REQUEST_NO_RESET
        try:
            self.ch.send(ecsp.message(self._hdr(t), {}))
        except OSError:
            pass
        self.close()

    def close(self) -> None:
        if not self.closed.is_set():
            self.closed.set()
            self.ch.close()
            if self.server.sessions.get(self.mac) is self:
                del self.server.sessions[self.mac]
            self.server.on_close(self)


class ECSPServer:
    def __init__(self, bind_ip: str, chain: str | None, key: str | None, accounts, build_negotiation,
                 build_config, on_session=None, on_inform=None, on_close=None, on_discovery=None,
                 on_configured=None,
                 discovery_port: int = ecsp.DISCOVERY_PORT, manage_port: int = ecsp.MANAGE_PORT):
        self.bind_ip = bind_ip
        self.tls = ecsp.server_context(chain, key) if chain and key else None
        self.accounts = accounts            # mac -> [(user, password)] or [] if not ours
        self.build_negotiation = build_negotiation  # Session -> SYSTEM_NEGOTIATION keys
        self.build_config = build_config            # Session -> keys of the full configuration SET
        self.on_configured = on_configured or (lambda s: None)
        self.load_negotiation = lambda mac: None  # mac -> the AP's last DEVICE_NEGOTIATION body
        self.runs = lambda sess, version, cfg: False  # does the AP run cfg already, under version?
        self.on_upgrade = lambda sess, content: None  # upgrade progress the AP reports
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
            # the address the AP reached us on: the one it should come back to
            v = ecsp.verify(ch, self.accounts, raw.getsockname()[0])
            sess = Session(self, ch, v)
            old = self.sessions.get(v.mac)
            if old:
                old.close()
            sess.negotiate()
            self.sessions[v.mac] = sess
            self.on_session(sess)
        except (OSError, ssl.SSLError, ConnectionError, ecsp.ECSPError) as e:
            ch_ = locals().get("ch")
            log.info("manage connection from %s: %s%s", peer[0], e, f" ({ch_.where()})" if ch_ else "")
            try:
                raw.close()
            except OSError:
                pass
            return None
        threading.Thread(target=sess.run, daemon=True, name=f"ecsp-{sess.mac}").start()
        return sess
