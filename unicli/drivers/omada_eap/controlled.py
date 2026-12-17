"""Omada access points in controller mode: UniCLI adopts them the way
TP-Link's controller does (ECSP, see ctlserver.py) and sends them their
whole configuration, instead of editing their standalone web settings.

Only access points switched to controller mode (`unicli omada-mode DEVICE
controller`) are invited; every other Omada device on the network is left
alone. Adoption resets the access point's own settings: from then on it
runs only what UniCLI sends (the SSIDs of the site networks, with RADIUS,
RADIUS-assigned VLANs and MAC authentication), and its local login is the
one UniCLI keeps for it.

Needs settings omada_controller = true and the controller certificate
chain and key in omada_cert_dir (controller-chain.pem, controller-key.pem):
the access points accept only a chain signed by TP-Link's CA.
"""

from __future__ import annotations

import queue
import re
import logging
import os
import secrets
import threading
import time

from ...errors import APIError
from . import ctlconfig, ctlserver, ecsp, fwserver

log = logging.getLogger("unicli")

MODE_KEY = "eap_mode:{}"        # "controller" or absent
ACCOUNT_KEY = "eap_ctl_account:{}"  # the login UniCLI gives an adopted AP
NEGOTIATION_KEY = "eap_negotiation:{}"  # the AP's last DEVICE_NEGOTIATION (radios, LAN), for rebuilds
RADIO_KEY = "eap_radio:{}"              # per-band radio options UniCLI keeps for an AP ({"5g": {"dfs": false}})
APPLIED_KEY = "eap_applied:{}"          # {version, digest, dst} of the configuration the AP runs


def uptime_seconds(v) -> int | None:
    """The AP reports its uptime as text, "3 days 08:09:47"."""
    if isinstance(v, (int, float)):
        return int(v)
    m = re.fullmatch(r"\s*(?:(\d+)\s*days?\s*)?(\d+):(\d+):(\d+)\s*", str(v or ""))
    if not m:
        return None
    d, h, mi, s = (int(x or 0) for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + s


BANDS = {0: "2.4 GHz", 1: "5 GHz", 2: "5 GHz (2)", 3: "6 GHz"}   # a client's "rid": the radio it is on
BAND_KEY = {0: "2g", 1: "5g", 2: "5g", 3: "6g"}


def _mac_like(name: str) -> bool:
    """The EAP names a client without a host name by its MAC."""
    return bool(re.fullmatch(r"[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}", name.strip()))


def digest(cfg: dict) -> str:
    """A fingerprint of a configuration, without the clock and the login change."""
    import hashlib
    import json
    keep = {k: v for k, v in cfg.items() if k not in ("timeSetting", "dst", "userAccount")}
    return hashlib.sha256(json.dumps(keep, sort_keys=True).encode()).hexdigest()
SECRET_WORDS = ("key", "pwd", "password", "psk", "secret")


def _scrub(o):
    """Inform data without anything that looks like a secret."""
    if isinstance(o, dict):
        return {k: ("(set)" if any(w in k.lower() for w in SECRET_WORDS) and v else _scrub(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [_scrub(x) for x in o]
    return o


class Controlled:
    """The controller-mode side of the Omada EAP driver."""
    PORTS = (ecsp.DISCOVERY_PORT, ecsp.MANAGE_PORT)
    FW_PORT = fwserver.PORT

    def __init__(self, drv):
        self.drv = drv
        self.ctl, self.store, self.s = drv.ctl, drv.store, drv.s
        self.server: ctlserver.ECSPServer | None = None
        self._applied: dict[str, str] = {}    # mac -> digest of the configuration the AP runs
        self._upgrades: dict[str, queue.Queue] = {}   # mac -> upgrade progress for a waiting command
        self._applied_cfg: dict[str, dict] = {}   # mac -> that configuration (for incremental changes)
        self._locate: dict[str, threading.Timer] = {}   # mac -> the timer that ends locating
        self.fw: fwserver.FirmwareServer | None = None
        self._lock = threading.Lock()

    # -- which APs ---------------------------------------------------------------
    def is_controlled(self, dev_or_mac) -> bool:
        mac = dev_or_mac if isinstance(dev_or_mac, str) else dev_or_mac["mac"]
        return self.store.get_setting(MODE_KEY.format(mac)) == "controller"

    def account(self, mac: str) -> tuple[str, str]:
        a = self.store.get_setting(ACCOUNT_KEY.format(mac))
        if not a:
            a = {"user": "admin", "password": secrets.token_urlsafe(18)}
            self.store.set_setting(ACCOUNT_KEY.format(mac), a)
        return a["user"], a["password"]

    def accounts(self, mac: str) -> list[tuple[str, str]]:
        """The logins an AP of ours may have: the one UniCLI gave it, its
        standalone login, the factory one. [] for an AP that is not ours."""
        mac = mac.lower()
        dev = self.store.get_device(mac)
        if not dev or dev.get("driver") != self.drv.name or dev["state"] != "adopted" or not self.is_controlled(mac):
            return []
        out = [self.account(mac)]
        for a in ((dev.get("adopt_user"), dev.get("adopt_pass")), ("admin", "admin")):
            if a[0] and a not in out:
                out.append(a)
        return out

    def controller_id(self) -> str:
        cid = self.store.get_setting("omada_controller_id")
        if not cid:
            cid = secrets.token_hex(16)
            self.store.set_setting("omada_controller_id", cid)
        return cid

    # -- service ---------------------------------------------------------------
    def start(self) -> list[str]:
        if not self.s.omada_controller:
            return []
        d = self.s.omada_cert_dir
        chain, key = os.path.join(d, "controller-chain.pem"), os.path.join(d, "controller-key.pem")
        if not (os.path.exists(chain) and os.path.exists(key)):
            return [f"omada_controller: no {chain} and {key}; Omada controller mode disabled"]
        try:
            self.server = ctlserver.ECSPServer(
                self.s.listen or "0.0.0.0", chain, key, self.accounts,
                build_negotiation=lambda sess: ctlconfig.negotiation(
                    self.controller_id(), self.account(sess.mac),
                    current=(sess.verified.username, sess.verified.password)),
                build_config=self._initial_config, on_session=self._on_session,
                on_configured=self._on_configured, on_close=self._on_close,
                discovery_port=self.PORTS[0], manage_port=self.PORTS[1])
            self.server.load_negotiation = lambda mac: self.store.get_setting(NEGOTIATION_KEY.format(mac))
            self.server.runs = self._runs
            self.server.on_upgrade = self._on_upgrade
            self.fw = fwserver.FirmwareServer(self.s.listen or "0.0.0.0", chain, key, self.FW_PORT)
            self.server.start()
        except (OSError, RuntimeError, ValueError) as e:
            self.server = None
            return [f"Omada controller mode disabled: {e}"]
        log.info("Omada controller listening on %s (discovery %d, management %d)", self.server.bind_ip,
                 self.server.discovery_port, self.server.manage_port)
        return []

    def stop(self) -> None:
        for t in self._locate.values():
            t.cancel()
        if self.server:
            self.server.stop()
        if self.fw:
            self.fw.stop()

    def radio_settings(self, mac: str) -> dict:
        return self.store.get_setting(RADIO_KEY.format(mac)) or {}

    def set_radio(self, dev: dict, band: str, dfs: bool | None) -> dict:
        """Radio options of a controlled AP; the configuration follows."""
        mac = dev["mac"]
        if not self.is_controlled(dev):
            raise APIError("radio options are set in controller mode only (unicli omada-mode)")
        if band != "5g":
            raise APIError("only 5g has radar-detection (DFS) channels")
        r = self.radio_settings(mac)
        opts = dict(r.get(band) or {})
        if dfs is not None:
            if not dfs and not ctlconfig.no_dfs_channels(
                    self.store.get_setting(NEGOTIATION_KEY.format(mac)) or {}, 1):
                raise APIError("the access point has reported no channels without radar detection (DFS)")
            opts["dfs"] = dfs
        r[band] = opts
        self.store.set_setting(RADIO_KEY.format(mac), r)
        self.store.event(mac, "radio", f"{band}: radar-detection (DFS) channels {'allowed' if opts.get('dfs', True) else 'avoided'}")
        return {"mac": mac, "band": band, "dfs": opts.get("dfs", True)}

    # -- commands ------------------------------------------------------------------
    UPGRADE_VERDICT_WAIT = 90   # within `unicli`'s default 120 s
    LOCATE_SECONDS = 600   # TP-Link's controller shows an AP as locating for 10 minutes
    UPGRADE_ERRORS = {-1: "the download failed", -2: "the image did not validate",
                      50002: "it already runs this firmware", 314: "writing the firmware failed"}

    def command(self, dev: dict, cmd: dict) -> str:
        """locate, reboot or upgrade over the manage connection; what was done."""
        sess = self.session(dev["mac"])
        if not sess or not sess.configured.is_set():
            raise APIError("the access point is not connected (controller mode)")
        a = cmd["action"]
        try:
            if a == "locate":
                on = bool(cmd.get("on", True))
                self._set_locate(sess, on)
                return f"locate {'on' if on else 'off'}" + (f" (off again in {self.LOCATE_SECONDS // 60} minutes)"
                                                            if on else "")
            if a == "reboot":
                sess.action({"system": {"action": 0}})
                sess.close()   # as TP-Link's controller does; the AP comes back on its own
                return "reboot (back in about 2 minutes)"
            if a == "upgrade":
                data, name = self.drv._image(cmd)
                link = self.fw.offer(data, sess.local_ip)
                q = self._upgrades[sess.mac] = queue.Queue()
                try:
                    r = sess.upgrade(link)
                    est = sum(int(r.get(k) or 0) for k in ("estimateUpgradeTime", "estimateRebootTime"))
                    # its first verdict (downloaded and validated, or refused) comes within seconds
                    try:
                        content = q.get(timeout=self.UPGRADE_VERDICT_WAIT)
                    except queue.Empty:
                        content = None
                finally:
                    self._upgrades.pop(sess.mac, None)
                if content is not None and content.get("errcode") not in (0, 1, None):
                    raise APIError(self._upgrade_text(content))
                return (f"firmware {name} ({len(data) >> 20} MB) "
                        + ("downloaded and validated by the access point" if content is not None else "offered")
                        + "; it writes it and reboots"
                        + (f" (about {est // 60 + 1} minutes)" if est else " (3-5 minutes)"))
        except ecsp.ECSPError as e:
            raise APIError(str(e)) from None
        raise APIError(f"controller mode: no {a}")

    def _set_locate(self, sess: ctlserver.Session, on: bool) -> None:
        t = self._locate.pop(sess.mac, None)
        if t:
            t.cancel()
        sess.set({"led": {"enable": "on", "locate": on}})
        self._bump(sess)
        if on:
            def off():
                self._locate.pop(sess.mac, None)
                if sess.closed.is_set():
                    return
                try:
                    sess.set({"led": {"enable": "on", "locate": False}})
                    self._bump(sess)
                except Exception as e:  # noqa: BLE001
                    log.warning("%s: locate off: %s", sess.mac, e)
            t = threading.Timer(self.LOCATE_SECONDS, off)
            t.daemon = True
            self._locate[sess.mac] = t
            t.start()

    def _bump(self, sess: ctlserver.Session) -> None:
        """An incremental SET moved the AP's version on."""
        a = self.store.get_setting(APPLIED_KEY.format(sess.mac)) or {}
        self.store.set_setting(APPLIED_KEY.format(sess.mac), {**a, "version": sess.config_version})

    def _upgrade_text(self, content: dict) -> str:
        code, stage = content.get("errcode"), content.get("stage")
        if code not in (0, 1, None):
            return f"firmware upgrade failed: {self.UPGRADE_ERRORS.get(code, f'error {code}')} (stage {stage})"
        if str(stage) in ("UPGRADE", "4"):
            return "firmware written" + (", rebooting" if content.get("reboot") else "")
        return f"firmware upgrade: {'downloaded and validated' if str(stage) in ('DOWNVAL', '3') else stage}"

    def _on_upgrade(self, sess: ctlserver.Session, content: dict) -> None:
        text = self._upgrade_text(content)
        q = self._upgrades.get(sess.mac)
        if q is not None:
            q.put(content)
        log.info("%s: %s", sess.mac, text)
        with self.ctl.lock:
            self.store.event(sess.mac, "upgrade", text)

    def session(self, mac: str) -> ctlserver.Session | None:
        return self.server.sessions.get(mac) if self.server else None

    # -- configuration -------------------------------------------------------------
    def config(self, dev: dict, negotiation: dict, current: tuple[str, str] | None = None) -> dict:
        def profile(name):
            p = self.ctl.radius_profile(name, dev)
            if not p:
                raise APIError(f"no RADIUS profile {name!r}")
            return p
        return ctlconfig.full_config(self.drv.served_networks(dev), profile, self.controller_id(),
                                     self.account(dev["mac"]), negotiation, current=current,
                                     radios=self.radio_settings(dev["mac"]))

    def _initial_config(self, sess: ctlserver.Session) -> dict:
        dev = self.store.get_device(sess.mac)
        # a rebuild resets the AP's login to the factory one before it applies the
        # configuration: the account goes with it, from admin/admin (as TP-Link's
        # controller always sends it; seen on the EAP670)
        cur = ("admin", "admin") if sess.rebuild is not None else None
        cfg = self.config(dev, sess.negotiation, current=cur)
        sess.pending = cfg
        return cfg

    def _on_session(self, sess: ctlserver.Session) -> None:
        proved = (sess.verified.username, sess.verified.password)
        dev = self.store.get_device(sess.mac) or {}
        which = ("UniCLI's" if proved == self.account(sess.mac) else
                 "its standalone" if proved == (dev.get("adopt_user"), dev.get("adopt_pass")) else
                 "the factory" if proved == ("admin", "admin") else "another")
        log.info("%s: verified with %s login", sess.mac, which)
        if sess.rebuild is None and sess.negotiation:
            self.store.set_setting(NEGOTIATION_KEY.format(sess.mac), sess.negotiation)
        with self.ctl.lock:
            self.store.event(sess.mac, "connected", f"adopted over ECSP from {sess.ch.peer[0] if sess.ch.peer else '?'}")
            self.ctl.cond.notify_all()

    def _on_configured(self, sess: ctlserver.Session) -> None:
        dev = self.store.get_device(sess.mac)
        with self.ctl.lock:
            if sess.config_error:
                self.store.upsert_device(sess.mac, provision_error=sess.config_error)
                self.store.event(sess.mac, "provision_failed", sess.config_error)
            else:
                if sess.unchanged:   # the AP runs what it was last given, daylight saving included
                    sess.dst = (self.store.get_setting(APPLIED_KEY.format(sess.mac)) or {}).get("dst")
                    self._applied[sess.mac] = digest(sess.pending)
                    self._applied_cfg[sess.mac] = sess.pending
                else:
                    self._record(sess, sess.pending)
                self.store.upsert_device(sess.mac, cfgversion=self.drv.desired_version(dev),
                                         provisioned_at=time.time(), provision_error=None)
                self.store.event(sess.mac, "provisioned", f"configuration {sess.config_version} in place")
            self.ctl.cond.notify_all()
        proved = (sess.verified.username, sess.verified.password)
        if (not sess.config_error and sess.rebuild is not None and not sess.sent_account
                and proved != self.account(sess.mac)):
            # back with the configuration it has, but another login: a SET of its own
            threading.Thread(target=self._set_login, args=(sess, proved), daemon=True,
                             name=f"ecsp-login-{sess.mac}").start()

    def _record(self, sess: ctlserver.Session, cfg: dict) -> None:
        """What the AP now runs: its version, the fingerprint and DST block of cfg."""
        sess.dst = cfg.get("dst")
        self._applied[sess.mac] = digest(cfg)
        self._applied_cfg[sess.mac] = cfg
        self.store.set_setting(APPLIED_KEY.format(sess.mac),
                               {"version": sess.config_version, "digest": digest(cfg), "dst": sess.dst})

    def check_clock(self, sess: ctlserver.Session, now: float | None = None) -> bool:
        """Daylight saving moves on (a period ends, the next one is due): the
        AP gets the new block and its clock, as an incremental SET. True if sent."""
        if not sess.configured.is_set() or sess.closed.is_set():
            return False
        dst = ctlconfig.dst_setting(now)
        if dst == sess.dst:
            return False
        sess.set({"timeSetting": ctlconfig.time_setting(now), "dst": dst})
        a = self.store.get_setting(APPLIED_KEY.format(sess.mac)) or {}
        self.store.set_setting(APPLIED_KEY.format(sess.mac), {**a, "version": sess.config_version, "dst": dst})
        sess.dst = dst
        log.info("%s: daylight saving updated (%s)", sess.mac, dst)
        return True

    def _runs(self, sess: ctlserver.Session, version: int, cfg: dict) -> bool:
        a = self.store.get_setting(APPLIED_KEY.format(sess.mac)) or {}
        return bool(version) and a.get("version") == version and a.get("digest") == digest(cfg)

    def _set_login(self, sess: ctlserver.Session, current: tuple[str, str]) -> None:
        user, pw = self.account(sess.mac)
        try:
            sess.set({"userAccount": ctlconfig.user_account(user, pw, current=current)})
        except Exception as e:  # noqa: BLE001
            log.warning("%s: setting its login failed: %s", sess.mac, e)
            with self.ctl.lock:
                self.store.event(sess.mac, "login", f"setting its login failed: {e}")
            return
        a = self.store.get_setting(APPLIED_KEY.format(sess.mac)) or {}
        self.store.set_setting(APPLIED_KEY.format(sess.mac), {**a, "version": sess.config_version})
        with self.ctl.lock:
            self.store.upsert_device(sess.mac, adopt_user=user, adopt_pass=pw)
            self.store.event(sess.mac, "login", "its login is now the one UniCLI keeps (unicli login)")
        log.info("%s: login set", sess.mac)

    def _on_close(self, sess: ctlserver.Session) -> None:
        self._applied.pop(sess.mac, None)
        self._applied_cfg.pop(sess.mac, None)

    RESYNC_TIMEOUT = 150   # reconnect (~5 s) + the AP applying it all (~30 s) + slack

    def apply(self, dev: dict) -> None:
        """Bring the AP to the site networks after a change. A second full
        SET on a managed EAP670 is refused (errcode 100), after it has
        reset itself part-way; TP-Link's controller re-sends everything
        only through a rebuild. So does UniCLI: it drops the connection,
        the AP comes back with REBUILD_REQUEST under the version it runs,
        and as the configuration differs it gets all of it (login
        included) in the answer. Radios restart, clients reconnect."""
        mac = dev["mac"]
        sess = self.session(mac)
        if not sess:
            raise APIError("waiting for the access point to connect")
        if not sess.configured.wait(60):
            raise APIError(sess.config_error or "the access point has not taken its first configuration")
        cfg = self.config(dev, sess.negotiation)
        want = digest(cfg)
        if self._applied.get(mac) == want:   # the clock alone is no change
            return
        old = self._applied_cfg.get(mac)
        inc = ctlconfig.increment(old, cfg) if old else None
        if inc:
            # as TP-Link's controller: only what changed, the AP's version one on
            try:
                sess.set(inc, timeout=ctlserver.REBUILD_TIMEOUT)
            except ecsp.ECSPError as e:
                log.warning("%s: incremental change refused (%s); resynchronising through a reconnect", mac, e)
            else:
                a = self.store.get_setting(APPLIED_KEY.format(mac)) or {}
                self._applied[mac], self._applied_cfg[mac] = want, cfg
                self.store.set_setting(APPLIED_KEY.format(mac), {**a, "version": sess.config_version, "digest": want})
                log.info("%s: changed %s", mac, ", ".join(sorted(inc)))
                return
        log.info("%s: configuration changed; resynchronising through a reconnect", mac)
        sess.close()
        deadline = time.time() + self.RESYNC_TIMEOUT
        while time.time() < deadline:
            new = self.session(mac)
            if new is not None and new is not sess and new.configured.wait(2):
                if self._applied.get(mac) == want:
                    return
                if new.config_error:
                    raise APIError(new.config_error)
            time.sleep(1)
        raise APIError("the access point did not come back with the new configuration "
                       f"within {self.RESYNC_TIMEOUT} s")

    # -- status -------------------------------------------------------------------
    def poll(self, dev: dict) -> tuple[dict, dict]:
        sess = self.session(dev["mac"])
        if not sess or not sess.informs:
            raise APIError("not connected (controller mode)")
        try:
            self.check_clock(sess)
        except Exception as e:  # noqa: BLE001 - reported; the next poll tries again
            log.warning("%s: updating daylight saving failed: %s", sess.mac, e)
        d = sess.informs.get("deviceInfo") or {}
        raw = {"ecsp": _scrub(sess.informs), "last_inform": sess.last_inform}
        fields = {"version": d.get("firmwareVersion"), "model": d.get("model"), "model_display": d.get("model"),
                  "hostname": d.get("name")}
        if d.get("ip"):
            fields["ip"] = d["ip"]
        return raw, {k: v for k, v in fields.items() if v}

    @staticmethod
    def info(raw: dict) -> dict:
        e = raw["ecsp"]
        d = e.get("deviceInfo") or {}
        return {"hostname": d.get("name"), "uptime": uptime_seconds(d.get("upTime")), "cpu": d.get("cpuUti"),
                "mem": d.get("memUti"), "netmask": d.get("mask"), "mode": "controller",
                "ssids": sorted({c["ssid"] for c in e.get("clients") or [] if c.get("ssid")}),
                "radios": Controlled._radios(e),
                "wifi_clients": len(e.get("clients") or [])}

    @staticmethod
    def _radios(e: dict) -> list[dict]:
        """Per radio, from its wSettings_* report: channel ("120 / 5600MHz"),
        width, power, and the clients on it (by their "rid")."""
        out = []
        for rid, (band, key) in enumerate((("2.4 GHz", "wSettings_2G"), ("5 GHz", "wSettings_5G"),
                                           ("5 GHz (2)", "wSettings_5G2"), ("6 GHz", "wSettings_6G"))):
            w = e.get(key)
            if not isinstance(w, dict):
                continue
            ch = str(w.get("ch") or "").split("/")[0].strip()
            out.append({"band": band, "channel": f"{ch} ({w['bw']})" if ch and w.get("bw") else ch or None,
                        "clients": sum(1 for c in e.get("clients") or [] if c.get("rid") == rid),
                        "tx_power": w.get("txPower")})
        return out

    @staticmethod
    def clients(raw: dict) -> list[dict]:
        out = []
        for c in raw["ecsp"].get("clients") or []:
            if c.get("mac"):
                out.append({"mac": c["mac"].replace("-", ":").lower(), "ip": c.get("ip") or None, "port": None,
                            "band": BAND_KEY.get(c.get("rid")), "ssid": c.get("ssid") or None,
                            "signal": c.get("rssi") if isinstance(c.get("rssi"), int) else None,
                            "hostname": c.get("name") if c.get("name") and _mac_like(c["name"]) is False else None,
                            "vlan": int(c.get("vlan") or 0)})   # 0 = untagged
        return out

    def network_state(self, dev: dict, nets: dict) -> dict[str, tuple[str, str]]:
        try:
            self.config(dev, (self.session(dev["mac"]).negotiation if self.session(dev["mac"]) else {}))
        except APIError as e:
            return {vid: ("pending", str(e)) for vid in nets}
        in_sync = dev.get("cfgversion") and dev.get("cfgversion") == self.drv.desired_version(dev)
        return {vid: (("ok" if in_sync else "pending"),
                      ", ".join(s["name"] for s in n["ssids"]) if in_sync else "applying")
                if n["ssids"] else ("n/a", "no SSIDs on this network") for vid, n in nets.items()}

    # -- mode ---------------------------------------------------------------------
    def set_mode(self, dev: dict, mode: str) -> dict:
        mac = dev["mac"]
        if mode == "controller":
            if not self.server:
                raise APIError("Omada controller mode is not running (settings omada_controller and omada_cert_dir)")
            if not any(n.get("ssids") for n in self.drv.served_networks(dev).values()):
                raise APIError("the site networks have no SSIDs: adopted, the access point would run none "
                               "(its own SSIDs are reset). Add them first: unicli site set VID NAME --ssid ...")
            self.config(dev, {})  # refuses what these access points cannot run
            self.account(mac)
            self.store.set_setting(MODE_KEY.format(mac), "controller")
            self.store.upsert_device(mac, cfgversion=None, provision_error=None)
            self.store.event(mac, "mode", "controller mode: UniCLI adopts it when it next announces itself")
        elif mode == "standalone":
            sess = self.session(mac)
            if sess:
                sess.forget()
            self.store.set_setting(MODE_KEY.format(mac), None)
            self.store.upsert_device(mac, cfgversion=None, provision_error=None)
            self.store.event(mac, "mode", "standalone mode" + (": told to reset to factory settings" if sess else ""))
        else:
            raise APIError("mode is controller or standalone")
        return {"mac": mac, "mode": mode}
