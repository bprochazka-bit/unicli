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

import re
import logging
import os
import secrets
import threading
import time

from ...errors import APIError
from . import ctlconfig, ctlserver, ecsp

log = logging.getLogger("unicli")

MODE_KEY = "eap_mode:{}"        # "controller" or absent
ACCOUNT_KEY = "eap_ctl_account:{}"  # the login UniCLI gives an adopted AP
NEGOTIATION_KEY = "eap_negotiation:{}"  # the AP's last DEVICE_NEGOTIATION (radios, LAN), for rebuilds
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

    def __init__(self, drv):
        self.drv = drv
        self.ctl, self.store, self.s = drv.ctl, drv.store, drv.s
        self.server: ctlserver.ECSPServer | None = None
        self._applied: dict[str, str] = {}    # mac -> digest of the configuration the AP runs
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
            self.server.start()
        except (OSError, RuntimeError, ValueError) as e:
            self.server = None
            return [f"Omada controller mode disabled: {e}"]
        log.info("Omada controller listening on %s (discovery %d, management %d)", self.server.bind_ip,
                 self.server.discovery_port, self.server.manage_port)
        return []

    def stop(self) -> None:
        if self.server:
            self.server.stop()

    def session(self, mac: str) -> ctlserver.Session | None:
        return self.server.sessions.get(mac) if self.server else None

    # -- configuration -------------------------------------------------------------
    def config(self, dev: dict, negotiation: dict, current: tuple[str, str] | None = None) -> dict:
        def profile(name):
            p = self.ctl.radius_profile(name, dev)
            if not p:
                raise APIError(f"no RADIUS profile {name!r}")
            return p
        return ctlconfig.full_config(self.ctl.networks(), profile, self.controller_id(),
                                     self.account(dev["mac"]), negotiation, current=current)

    def _initial_config(self, sess: ctlserver.Session) -> dict:
        dev = self.store.get_device(sess.mac)
        # after a rebuild the account goes with the configuration (no negotiation set it)
        cur = (sess.verified.username, sess.verified.password) if sess.rebuild is not None else None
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

    def apply(self, dev: dict) -> None:
        """Send the configuration again if the site networks changed. The
        AP gets all of it (as TP-Link's controller does when it
        re-provisions); its version moves on by one."""
        sess = self.session(dev["mac"])
        if not sess:
            raise APIError("waiting for the access point to connect")
        if not sess.configured.wait(60):
            raise APIError(sess.config_error or "the access point has not taken its first configuration")
        cfg = self.config(dev, sess.negotiation)
        if self._applied.get(dev["mac"]) == digest(cfg):   # the clock alone is no change
            return
        sess.push_full(cfg)
        self._record(sess, cfg)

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
                "wifi_clients": len(e.get("clients") or [])}

    @staticmethod
    def clients(raw: dict) -> list[dict]:
        out = []
        for c in raw["ecsp"].get("clients") or []:
            if c.get("mac"):
                out.append({"mac": c["mac"].replace("-", ":").lower(), "ip": c.get("ip") or None, "port": None,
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
            if not any(n.get("ssids") for n in self.ctl.networks().values()):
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
