"""Controller core: inform handling, adoption/provisioning state machine,
command queue, statistics, and the management API used by both the
service daemon and the on-demand client."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import threading
import time

from . import devcfg, discovery, inform, sitekey, sshutil
from .settings import Settings
from .store import Store

log = logging.getLogger("unicli")

PROVISION_RETRY = 90  # seconds before re-sending an unacknowledged setparam
GUARD_LIFETIME = 600  # the on-device DHCP guard gives up after 15 min; re-arm before that
GUARD_RETRY = 60
PROVISION_QUIET = 180  # a provisioning device may not inform for this long


class APIError(Exception):
    pass


def norm_mac(s: str) -> str | None:
    h = re.sub(r"[^0-9a-fA-F]", "", s or "")
    if len(h) != 12 or not re.fullmatch(r"[0-9a-fA-F:.\-]+", s):
        return None
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)).lower()


class Controller:
    def __init__(self, settings: Settings, store: Store, service: bool = False):
        self.s = settings
        self.store = store
        self.service = service
        self.lock = threading.RLock()
        self.cond = threading.Condition(self.lock)
        self.started = time.time()
        self._provision_sent: dict[str, tuple[str, float]] = {}
        self._online: dict[str, bool] = {}
        self._kicks: dict[str, float] = {}
        self._force: set[str] = set()
        self._verifying: dict[str, str] = {}
        self._rejected: dict[str, str] = {}
        self._guard: dict[str, tuple[str, float]] = {}  # mac -> (arming|armed|failed, since)
        self._rekey_sent: dict[str, float] = {}
        self.site: sitekey.SiteKey | None = (sitekey.SiteKey.load(settings.site_key_file)
                                             if settings.site_key_file else None)
        self.listener: discovery.Listener | None = None

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    def inform_url(self) -> str:
        return self.s.inform_url()

    def new_authkey(self, mac: str) -> str:
        """Inform key for a device being adopted: derived from the site key, if any."""
        return self.site.authkey(mac) if self.site else secrets.token_hex(16)

    def device_creds(self) -> dict:
        """Site-wide SSH credentials pushed to adopted devices."""
        if self.site:
            return self.site.ssh_creds()
        c = self.store.get_setting("device_ssh")
        if not c:
            pw = secrets.token_urlsafe(15)
            c = {"username": "admin", "password": pw, "hash": sshutil.sha512_crypt(pw)}
            self.store.set_setting("device_ssh", c)
        return c

    def resolve(self, ref: str) -> dict:
        """Find a device by MAC, IP, name or unique prefix."""
        if not ref:
            raise APIError("no device given")
        mac = norm_mac(ref)
        devs = self.store.devices()
        if mac:
            for d in devs:
                if d["mac"] == mac:
                    return d
        for key in ("ip", "name"):
            m = [d for d in devs if d[key] and d[key].lower() == ref.lower()]
            if len(m) == 1:
                return m[0]
        low = ref.lower().replace("-", ":")
        m = [d for d in devs if d["mac"].startswith(low) or d["mac"].replace(":", "").endswith(low.replace(":", ""))
             or (d["name"] or "").lower().startswith(low)]
        if len(m) == 1:
            return m[0]
        if len(m) > 1:
            raise APIError(f"{ref!r} is ambiguous: " + ", ".join(d["mac"] for d in m))
        raise APIError(f"no such device: {ref}")

    def _cfg(self, dev: dict) -> dict:
        if dev.get("desired_cfg"):
            return json.loads(dev["desired_cfg"])
        return devcfg.default_config(self._inform(dev))

    @staticmethod
    def _inform(dev: dict) -> dict:
        return json.loads(dev["last_inform"]) if dev.get("last_inform") else {}

    def _render(self, dev: dict) -> tuple[str, str, dict]:
        cfg = self._cfg(dev)
        creds = self.device_creds()
        sys_cfg = devcfg.render_system_cfg(cfg, dev.get("baseline_cfg"), creds["username"], creds["hash"])
        return sys_cfg, devcfg.cfg_version(sys_cfg, cfg), cfg

    def desired_version(self, dev: dict) -> str | None:
        if dev["state"] != "adopted":
            return None
        return self._render(dev)[1]

    def is_online(self, dev: dict) -> bool:
        return bool(dev.get("last_seen")) and time.time() - dev["last_seen"] < self.s.offline_after

    # ------------------------------------------------------------------
    # inform handling
    # ------------------------------------------------------------------
    def handle_inform(self, raw: bytes, peer: str) -> bytes | None:
        hdr = inform.parse_header(raw)
        mac = hdr.mac
        with self.lock:
            dev = self.store.get_device(mac)
            keys: list[tuple[str, bytes]] = []
            if dev and dev.get("authkey"):
                keys.append(("auth", bytes.fromhex(dev["authkey"])))
            site_key = self.site.authkey(mac) if self.site else None
            if site_key and (not dev or dev.get("authkey") != site_key):
                keys.append(("site", bytes.fromhex(site_key)))
            keys.append(("default", inform.DEFAULT_KEY))
            pkt = used = None
            for name, k in keys:
                try:
                    pkt = inform.decode(raw, k)
                    used = (name, k)
                    break
                except inform.InformError:
                    continue
            if pkt is None:
                log.warning("inform from %s (%s): cannot decrypt (unknown key)", mac, peer)
                return None
            payload = json.loads(pkt.payload)
            now = time.time()
            if used[0] == "site":
                dev = self._site_key_inform(mac, dev, payload, peer)
                used = ("auth", used[1])
            if dev is None:
                self.store.upsert_device(mac, state="pending")
                self.store.event(mac, "discovered", f"{payload.get('model_display', payload.get('model'))} "
                                                    f"at {payload.get('ip', peer)} is informing")
                dev = self.store.get_device(mac)

            prev = self._inform(dev)
            # Notification informs ("inform_as_notif") are partial: no port
            # table or stats.  Merge them over the last full payload.
            full = "port_table" in payload
            merged = payload if full else {**prev, **payload}
            fields = dict(
                model=payload.get("model"), model_display=payload.get("model_display"),
                ip=payload.get("ip") or peer, version=payload.get("version"), serial=payload.get("serial"),
                cfgversion=payload.get("cfgversion"), last_seen=now, last_inform=json.dumps(merged),
            )
            if not dev.get("name"):
                fields["name"] = payload.get("hostname")
            self.store.upsert_device(mac, **fields)
            if not self._online.get(mac, True) or mac not in self._online:
                if mac in self._online:
                    self.store.event(mac, "online", "device is back online")
            self._online[mac] = True
            if full:
                self._port_events(mac, prev, payload)
                self._collect(mac, dev, payload, now)
            dev = self.store.get_device(mac)

            resp = self._decide(dev, payload, used[0])
            self.cond.notify_all()
            if resp is None:
                return None
            key = used[1]
            body = json.dumps(resp, separators=(",", ":")).encode()
            log.debug("-> %s %s", mac, resp.get("_type"))
            # Devices do not decompress responses: send them encrypted only.
            return inform.encode(mac, body, key, gcm=hdr.gcm, compression=0)

    def _site_key_inform(self, mac: str, dev: dict | None, payload: dict, peer: str) -> dict:
        """A device informed with the site key: re-keyed, or adopted elsewhere."""
        key = self.site.authkey(mac)
        model = payload.get("model_display") or payload.get("model")
        if dev and dev["state"] in ("adopted", "adopting"):
            self.store.upsert_device(mac, authkey=key)
            if dev["state"] == "adopted":
                self._rekey_sent.pop(mac, None)
                self.store.event(mac, "rekeyed", "device now uses the site key")
            return self.store.get_device(mac)
        if self.s.site_adopt:
            known = dev is not None and bool(dev.get("desired_cfg"))
            self.store.upsert_device(mac, state="adopted", authkey=key, adopted_at=time.time(),
                                     provisioned_at=None)
            self.store.event(mac, "adopted", f"{model} at {payload.get('ip', peer)} uses the site key: taken over"
                             + (" with its stored configuration" if known else ""))
            log.info("%s: informing with the site key; taken over", mac)
        else:
            self.store.upsert_device(mac, state="pending", authkey=key)
            self.store.event(mac, "discovered", f"{model} at {payload.get('ip', peer)} uses the site key; "
                             f"adopt it to manage it (site_adopt is off)")
        return self.store.get_device(mac)

    def _base(self, t: str, **kw) -> dict:
        return {"_type": t, "server_time_in_utc": str(int(time.time() * 1000)), **kw}

    def _noop(self) -> dict:
        return self._base("noop", interval=self.s.inform_interval)

    def _decide(self, dev: dict, payload: dict, keyname: str) -> dict | None:
        mac, state = dev["mac"], dev["state"]
        is_default = bool(payload.get("default"))

        if state == "adopted" and keyname == "default":
            if is_default and dev.get("provisioned_at"):
                self.store.upsert_device(mac, state="pending", authkey=None, provisioned_at=None)
                self.store.event(mac, "reset", "device was factory reset; it is pending adoption again")
                self._provision_sent.pop(mac, None)
                return self._noop()
            state = "adopting"  # device lost its key; hand it over again

        if state == "adopting":
            if keyname == "default":
                authkey = dev.get("authkey") or self.new_authkey(mac)
                self.store.upsert_device(mac, authkey=authkey)
                mgmt = devcfg.render_mgmt_cfg(None, authkey, "0000000000000000", self.inform_url())
                log.info("adopting %s: sending authkey", mac)
                return self._base("setparam", mgmt_cfg=mgmt)
            self.store.upsert_device(mac, state="adopted", adopted_at=time.time())
            self.store.event(mac, "adopted", "device accepted the controller key")
            dev = self.store.get_device(mac)
            state = "adopted"

        if state == "adopted" and not dev.get("desired_cfg"):
            known = self._inform(dev)
            if "port_table" not in known:
                return self._noop()  # wait for a full inform before provisioning
            self.store.upsert_device(mac, desired_cfg=json.dumps(devcfg.default_config(known)))
            dev = self.store.get_device(mac)

        if state != "adopted":
            return self._noop()

        if self.site and keyname == "auth" and dev["authkey"] != self.site.authkey(mac):
            # move the device to the site key; it informs with it next time
            if time.time() - self._rekey_sent.get(mac, 0) < PROVISION_RETRY:
                return self._noop()
            self._rekey_sent[mac] = time.time()
            cfg = json.loads(dev["desired_cfg"]) if dev.get("desired_cfg") else None
            log.info("%s: switching to the site key", mac)
            mgmt = devcfg.render_mgmt_cfg(cfg, self.site.authkey(mac), payload.get("cfgversion") or "0" * 16,
                                          self.inform_url())
            return self._base("setparam", mgmt_cfg=mgmt)

        # commands go first
        cmd = self.store.next_command(mac)
        if cmd:
            self.store.mark_sent(cmd["id"])
            msg = json.loads(cmd["payload"])
            log.info("-> %s command %s", mac, msg.get("cmd", msg.get("_type")))
            self.store.event(mac, "command", msg.get("cmd", msg.get("_type")))
            if msg.get("_type") == "setdefault":
                self.store.delete_device(mac)
                self.store.event(mac, "forgotten", "factory reset sent; device removed")
            return self._base(msg.pop("_type"), **msg)

        sys_cfg, version, cfg = self._render(dev)
        if payload.get("cfgversion") == version and mac not in self._force:
            if mac in self._provision_sent:
                # The device adopts cfgversion from mgmt_cfg even when it
                # rejects system_cfg, so check what it actually stored.
                self._provision_sent.pop(mac)
                self._verifying[mac] = version
                threading.Thread(target=self._verify, args=(mac, version, sys_cfg), daemon=True).start()
            elif not dev.get("provisioned_at") and mac not in self._verifying:
                self.store.upsert_device(mac, provisioned_at=time.time())
            return self._noop()
        if self._rejected.get(mac) == version:
            return self._noop()  # do not resend a config the device refused

        sent = self._provision_sent.get(mac)
        if sent and sent[0] == version and time.time() - sent[1] < PROVISION_RETRY:
            return self._noop()  # still applying
        if self.store.get_setting(f"dhcp_guard:{mac}"):
            # static -> DHCP: arm the on-device workaround first (see sshutil)
            state, since = self._guard.get(mac, ("", 0.0))
            age = time.time() - since
            if not (state == "armed" and age < GUARD_LIFETIME):
                if state != "arming" and not (state == "failed" and age < GUARD_RETRY):
                    self._guard[mac] = ("arming", time.time())
                    threading.Thread(target=self._arm_guard, args=(mac, state == "failed"),
                                     daemon=True).start()
                return self._noop()
        self._force.discard(mac)
        self._provision_sent[mac] = (version, time.time())
        log.info("provisioning %s: %s -> %s", mac, payload.get("cfgversion"), version)
        mgmt = devcfg.render_mgmt_cfg(cfg, dev["authkey"], version, self.inform_url())
        return self._base("setparam", mgmt_cfg=mgmt, system_cfg=sys_cfg)

    def _arm_guard(self, mac: str, retry: bool = False) -> None:
        dev = self.store.get_device(mac) or {}
        err = "no SSH credentials worked"
        for u, p in self._ssh_candidates(dev):
            try:
                sshutil.arm_dhcp_guard(dev["ip"], u, p)
                with self.lock:
                    self._guard[mac] = ("armed", time.time())
                    self.store.upsert_device(mac, provision_error=None)
                    self.cond.notify_all()
                log.info("%s: DHCP guard armed", mac)
                return
            except sshutil.SSHError as e:
                err = str(e)
            except Exception as e:  # noqa: BLE001
                err = str(e)
                break
        with self.lock:
            if self._guard.get(mac, ("",))[0] == "arming":
                self._guard[mac] = ("failed", time.time())
                msg = ("change to DHCP held: the firmware needs an SSH-started workaround to switch "
                       f"from a static address to DHCP, and SSH failed ({err}); retrying every "
                       f"{GUARD_RETRY}s")
                self.store.upsert_device(mac, provision_error=msg)
                if not retry:
                    self.store.event(mac, "provision_held", msg)
                log.warning("%s: %s", mac, msg)

    def _verify(self, mac: str, version: str, sys_cfg: str) -> None:
        want = hashlib.md5(sys_cfg.encode()).hexdigest()
        result, detail = "unverified", "device SSH unavailable"
        dev = self.store.get_device(mac)
        for u, p in self._ssh_candidates(dev or {}):
            try:
                with sshutil.DeviceSSH(dev["ip"], u, p, timeout=8) as s:
                    _, out = s.run("md5sum /tmp/system.cfg")
                    got = out.split()[0] if out.strip() else ""
                    if got == want:
                        result, detail = "ok", ""
                    else:
                        result = "rejected"
                        _, bad = s.run("tail -n 30 /var/log/messages | grep -i 'apply-config' | tail -n 1")
                        detail = bad.strip() or "device kept its previous system.cfg"
                break
            except sshutil.SSHError:
                continue
            except Exception as e:  # noqa: BLE001
                detail = str(e)
                break
        with self.lock:
            if self._verifying.get(mac) != version:
                return
            self._verifying.pop(mac, None)
            if result == "rejected":
                self._rejected[mac] = version
                self.store.upsert_device(mac, provision_error=detail)
                self.store.event(mac, "provision_failed", f"configuration {version} rejected: {detail}")
                log.error("%s rejected configuration %s: %s", mac, version, detail)
            else:
                self._rejected.pop(mac, None)
                if self._guard.pop(mac, ("",))[0] == "armed":
                    self.store.set_setting(f"dhcp_guard:{mac}", None)
                self.store.upsert_device(mac, provisioned_at=time.time(), provision_error=None)
                self.store.event(mac, "provisioned", f"configuration {version} applied"
                                 + ("" if result == "ok" else f" ({detail}; not verified)"))
            self.cond.notify_all()

    def _port_events(self, mac: str, prev: dict, cur: dict) -> None:
        old = {p.get("port_idx"): p for p in prev.get("port_table", [])}
        for p in cur.get("port_table", []):
            o = old.get(p.get("port_idx"))
            if o is not None and bool(o.get("up")) != bool(p.get("up")):
                if p.get("up"):
                    self.store.event(mac, "port_up", f"port {p['port_idx']} up at {p.get('speed')} Mbps")
                else:
                    self.store.event(mac, "port_down", f"port {p['port_idx']} down")

    def _collect(self, mac: str, dev: dict, payload: dict, now: float) -> None:
        for p in payload.get("port_table", []):
            for c in p.get("mac_table", []):
                self.store.execute(
                    "INSERT INTO clients(mac, device, port, vlan, ip, first_seen, last_seen) VALUES (?,?,?,?,?,?,?) "
                    "ON CONFLICT(mac, device) DO UPDATE SET port=excluded.port, vlan=excluded.vlan, "
                    "ip=COALESCE(excluded.ip, clients.ip), last_seen=excluded.last_seen",
                    (c.get("mac"), mac, p.get("port_idx"), c.get("vlan"), c.get("ip"), now, now))
        if now - (dev.get("last_stats") or 0) < self.s.stats_interval:
            return
        rows = [(now, mac, p.get("port_idx"), int(bool(p.get("up"))), p.get("speed"),
                 p.get("rx_bytes"), p.get("tx_bytes"), p.get("rx_packets"), p.get("tx_packets"),
                 p.get("rx_errors"), p.get("tx_errors"), p.get("rx_dropped"), p.get("tx_dropped"),
                 float(p.get("poe_power") or 0)) for p in payload.get("port_table", [])]
        with self.store.lock:
            self.store.db.executemany("INSERT INTO port_stats VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        ss = payload.get("system-stats", {})

        def f(v):
            try:
                return float(v)
            except (TypeError, ValueError):
                return None
        temp = None
        for t in payload.get("temperatures", []) or []:
            temp = f(t.get("value"))
            break
        if temp is None:
            temp = f(payload.get("general_temperature"))
        poe_used = sum(f(p.get("poe_power")) or 0 for p in payload.get("port_table", []))
        self.store.execute("INSERT INTO device_stats VALUES (?,?,?,?,?,?,?)",
                           (now, mac, payload.get("uptime"), f(ss.get("cpu")), f(ss.get("mem")), temp, poe_used))
        self.store.upsert_device(mac, last_stats=now)

    # ------------------------------------------------------------------
    # discovery
    # ------------------------------------------------------------------
    def on_discovery(self, info: dict) -> None:
        with self.lock:
            mac = info["mac"]
            dev = self.store.get_device(mac)
            fields = dict(last_discovered=info["seen"])
            if info.get("ip"):
                fields["ip"] = info["ip"]
            if not dev or dev["state"] == "pending":
                fields.update(model=info.get("model_short") or info.get("platform"),
                              model_display=info.get("model") or info.get("platform"),
                              version=info.get("version"))
                if not (dev and dev.get("name")):
                    fields["name"] = info.get("hostname")
            if dev and dev.get("last_seen") and self.is_online(dev):
                fields.pop("ip", None)  # inform data is authoritative
            self.store.upsert_device(mac, **fields)
            if not dev:
                self.store.event(mac, "discovered", f"{info.get('model', '?')} at {info.get('ip')} "
                                                    f"(fw {info.get('version', '?')}, default={info.get('is_default')})")
            self.cond.notify_all()

    def start_discovery(self) -> bool:
        self.listener = discovery.Listener(self.on_discovery, self.s.interface or None)
        ok = self.listener.start()
        if not ok:
            self.listener = None
        return ok

    def stop(self) -> None:
        if self.listener:
            self.listener.stop()

    # ------------------------------------------------------------------
    # maintenance (service mode)
    # ------------------------------------------------------------------
    def maintenance(self) -> None:
        with self.lock:
            for d in self.store.devices():
                if not d.get("last_seen"):
                    continue
                online = self.is_online(d)
                sent = self._provision_sent.get(d["mac"])
                if not online and sent and time.time() - sent[1] < PROVISION_QUIET:
                    continue  # firmware 7.6+ stays silent while writing config to flash
                if self._online.get(d["mac"], online) and not online:
                    self.store.event(d["mac"], "offline", "no inform for %ds" % int(time.time() - d["last_seen"]))
                self._online[d["mac"]] = online
        self.store.prune(self.s.stats_retention_days)

    # ------------------------------------------------------------------
    # API (exposed over the control socket and used by on-demand mode)
    # ------------------------------------------------------------------
    def api_status(self) -> dict:
        devs = self.store.devices()
        return {
            "mode": "service" if self.service else "on-demand",
            "pid": os.getpid(),
            "uptime": int(time.time() - self.started),
            "inform_url": self.inform_url(),
            "devices": len(devs),
            "adopted": sum(d["state"] == "adopted" for d in devs),
            "online": sum(self.is_online(d) for d in devs),
            "pending_commands": len(self.store.pending_commands()),
            "discovery": bool(self.listener),
            "site_key": self.site.fingerprint if self.site else None,
        }

    def _summary(self, d: dict) -> dict:
        inf = self._inform(d)
        want = self.desired_version(d)
        return {
            "mac": d["mac"], "name": d["name"], "model": d["model"], "model_display": d["model_display"],
            "ip": d["ip"], "version": d["version"], "state": d["state"], "online": self.is_online(d),
            "last_seen": d["last_seen"], "last_discovered": d["last_discovered"],
            "uptime": inf.get("uptime"), "in_sync": (want == d["cfgversion"]) if want else None,
            "pending_commands": len(self.store.pending_commands(d["mac"])),
            "default": inf.get("default"), "provision_error": d.get("provision_error"),
        }

    def api_devices(self) -> list[dict]:
        return [self._summary(d) for d in self.store.devices()]

    def api_device(self, device: str) -> dict:
        d = self.resolve(device)
        inf = self._inform(d)
        res = self._summary(d)
        ss = inf.get("system-stats", {})
        res.update({
            "serial": d["serial"], "first_seen": d["first_seen"], "adopted_at": d["adopted_at"],
            "provisioned_at": d["provisioned_at"], "cfgversion": d["cfgversion"],
            "desired_cfgversion": self.desired_version(d), "hostname": inf.get("hostname"),
            "netmask": inf.get("netmask"), "inform_url": inf.get("inform_url"),
            "cpu": ss.get("cpu"), "mem": ss.get("mem"), "locating": inf.get("locating"),
            "total_max_power": inf.get("total_max_power"), "uplink": inf.get("uplink"),
            "has_temperature": inf.get("has_temperature"), "has_fan": inf.get("has_fan"),
            "lldp": inf.get("lldp_table", []), "kernel_version": inf.get("kernel_version"),
            "ports": len(inf.get("port_table", [])),
        })
        return res

    def api_raw(self, device: str) -> dict:
        return self._inform(self.resolve(device))

    def api_ports(self, device: str) -> list[dict]:
        d = self.resolve(device)
        inf = self._inform(d)
        cfg = self._cfg(d) if d["state"] == "adopted" else None
        if cfg:
            try:
                cfg = devcfg.validate(cfg)
            except devcfg.ConfigError:
                pass
        lag_of = {m: int(lid) for lid, lag in ((cfg or {}).get("lags") or {}).items() for m in lag["ports"]}
        mirror = (cfg or {}).get("mirror") or {}
        dot1x_on = bool(((cfg or {}).get("dot1x") or {}).get("enabled"))
        lacp_active = {}
        for p in inf.get("port_table", []):
            for st in p.get("lacp_state") or []:
                lacp_active[st.get("member_port")] = bool(st.get("active"))
        out = []
        for p in inf.get("port_table", []):
            idx = p.get("port_idx")
            pc = (cfg or {}).get("ports", {}).get(str(idx), {})
            roles = []
            if idx in lag_of:
                roles.append(f"lag{lag_of[idx]}" + ("" if lacp_active.get(idx) else " (inactive)"))
            if mirror.get("destination") == idx:
                roles.append(f"mirror<-{mirror['source']}")
            if mirror.get("source") == idx:
                roles.append(f"mirrored->{mirror['destination']}")
            if dot1x_on and pc.get("dot1x", "force_authorized") != "force_authorized":
                roles.append(f"802.1X {pc['dot1x']} ({p.get('dot1x_status', '?')})")
            vl = devcfg.port_vlan_membership(cfg, str(idx)) if cfg and str(idx) in cfg.get("ports", {}) else {}
            out.append({
                "port": idx, "name": pc.get("name") or p.get("name") or f"Port {idx}",
                "enabled": p.get("enable"), "up": p.get("up"), "speed": p.get("speed"),
                "full_duplex": p.get("full_duplex"), "media": p.get("media"), "uplink": p.get("is_uplink"),
                "stp_state": p.get("stp_state"), "poe_capable": p.get("port_poe"), "poe_mode": p.get("poe_mode"),
                "poe_enable": p.get("poe_enable"), "poe_power": p.get("poe_power"), "poe_class": p.get("poe_class"),
                "native_vlan": pc.get("native_vlan"), "tagged": pc.get("tagged"),
                "vlans": {str(k): v for k, v in vl.items()},
                "rx_bytes": p.get("rx_bytes"), "tx_bytes": p.get("tx_bytes"),
                "rx_errors": p.get("rx_errors"), "tx_errors": p.get("tx_errors"),
                "macs": p.get("mac_table_count", len(p.get("mac_table", []))),
                "lag": lag_of.get(idx), "lacp_active": lacp_active.get(idx),
                "dot1x_mode": pc.get("dot1x") if dot1x_on else None, "dot1x_status": p.get("dot1x_status"),
                "role": ", ".join(roles),
            })
        return out

    def api_clients(self, device: str | None = None, max_age: int = 300) -> list[dict]:
        cutoff = time.time() - max_age
        if device:
            mac = self.resolve(device)["mac"]
            rows = self.store.query("SELECT * FROM clients WHERE device=? AND last_seen>=? ORDER BY port, mac",
                                    (mac, cutoff))
        else:
            rows = self.store.query("SELECT * FROM clients WHERE last_seen>=? ORDER BY device, port, mac", (cutoff,))
        uplinks = {}
        for d in self.store.devices():
            uplinks[d["mac"]] = {p.get("port_idx") for p in self._inform(d).get("port_table", []) if p.get("is_uplink")}
        for r in rows:
            r["uplink"] = r["port"] in uplinks.get(r["device"], set())
        return rows

    def api_discover(self, timeout: float = 4.0) -> list[dict]:
        start = time.time()
        if self.listener:
            end = start + timeout
            while time.time() < end:
                self.listener.probe()
                time.sleep(min(1.0, max(0, end - time.time())))
            found = [d for d in self.store.devices() if (d["last_discovered"] or 0) >= start]
        else:
            for info in discovery.scan(timeout, self.s.interface or None):
                self.on_discovery(info)
            found = [d for d in self.store.devices() if (d["last_discovered"] or 0) >= start]
        return [self._summary(d) for d in found]

    def api_adopt(self, device: str, username: str = "ubnt", password: str = "ubnt") -> dict:
        """Adopt by MAC/IP/name. Uses SSH (set-inform) unless the device is
        already informing this controller."""
        dev = None
        try:
            dev = self.resolve(device)
        except APIError:
            if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", device):
                raise
        host = dev["ip"] if dev else device
        if dev and dev["state"] == "adopted":
            raise APIError(f"{dev['mac']} is already adopted")
        informing = dev and self.is_online(dev)
        baseline = None
        mac = dev["mac"] if dev else None
        ssh_msg = None
        if host:
            try:
                with sshutil.DeviceSSH(host, username, password) as s:
                    rc, info = s.run("mca-cli-op info")
                    m = re.search(r"MAC Address:\s*([0-9a-fA-F:]{17})", info)
                    if not m:
                        raise APIError(f"{host} does not look like a UniFi device")
                    mac = m.group(1).lower()
                    rc, out = s.run("cat /tmp/default.cfg 2>/dev/null || cat /usr/etc/default.cfg")
                    baseline = out if rc == 0 and "netconf" in out else None
                    rc, dump = s.run("mca-dump", timeout=40)
                    try:
                        full = json.loads(dump) if rc == 0 else {}
                    except ValueError:
                        full = {}
                    with self.lock:
                        self.store.upsert_device(mac, ip=host)
                        if "port_table" in full:
                            self.store.upsert_device(mac, last_inform=json.dumps(full),
                                                     model=full.get("model"), model_display=full.get("model_display"),
                                                     version=full.get("version"), serial=full.get("serial"))
                        self.store.upsert_device(mac, state="adopting", authkey=self.new_authkey(mac),
                                                 baseline_cfg=baseline, adopt_user=username, adopt_pass=password,
                                                 desired_cfg=None, provisioned_at=None)
                    rc, out = s.run("mca-cli-op set-inform " + self.inform_url())
                    ssh_msg = out.strip()
                    if rc != 0:
                        raise APIError(f"set-inform failed: {out.strip()}")
            except sshutil.SSHError as e:
                if not informing:
                    raise APIError(f"{e} (device is not informing this controller either)") from None
                ssh_msg = f"ssh unavailable ({e}); adopting over inform"
        if not mac:
            raise APIError("could not determine device MAC")
        with self.lock:
            dev = self.store.get_device(mac)
            if dev["state"] != "adopting":
                self.store.upsert_device(mac, state="adopting", authkey=self.new_authkey(mac),
                                         desired_cfg=None, provisioned_at=None)
            self.store.event(mac, "adopting", f"adoption started ({self.inform_url()})")
            self.cond.notify_all()
        return {"mac": mac, "inform_url": self.inform_url(), "ssh": ssh_msg}

    def _queue(self, device: str, payload: dict, need_adopted: bool = True) -> dict:
        d = self.resolve(device)
        if need_adopted and d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        cid = self.store.add_command(d["mac"], payload)
        with self.lock:
            self.cond.notify_all()
        return {"mac": d["mac"], "queued": cid}

    def api_locate(self, device: str, on: bool = True) -> dict:
        return self._queue(device, {"_type": "cmd", "cmd": "set-locate" if on else "unset-locate"})

    def api_reboot(self, device: str) -> dict:
        return self._queue(device, {"_type": "reboot", "reboot_type": "soft"})

    def api_power_cycle(self, device: str, port: int) -> dict:
        # mcad reads "port" for power-cycle, clear-counters and port-recovery
        return self._queue(device, {"_type": "cmd", "cmd": "power-cycle", "port": int(port)})

    def api_clear_counters(self, device: str, port: int | None = None) -> dict:
        if port is None:
            # "clear-all-counters" fails in firmware (api fail:
            # ubnt_clear_counters_all), so clear each port instead.
            d = self.resolve(device)
            ports = [p.get("port_idx") for p in self._inform(d).get("port_table", []) if p.get("port_idx")]
            if not ports:
                raise APIError("port list unknown; wait for the device to inform")
            r = {}
            for idx in ports:
                r = self._queue(device, {"_type": "cmd", "cmd": "clear-counters", "port": int(idx)})
            return r
        return self._queue(device, {"_type": "cmd", "cmd": "clear-counters", "port": int(port)})

    def api_upgrade(self, device: str, url: str | None = None, file: str | None = None,
                    sha256: str | None = None) -> dict:
        """Firmware upgrade. A local file is served by the inform HTTP server;
        the device verifies md5sum/sha256sum after downloading."""
        msg: dict = {"_type": "upgrade"}
        if file:
            os.makedirs(self.s.firmware_dir, exist_ok=True)
            name = os.path.basename(file)
            dest = os.path.join(self.s.firmware_dir, name)
            shutil.copyfile(file, dest)
            md5, sha = hashlib.md5(), hashlib.sha256()
            with open(dest, "rb") as f:
                while chunk := f.read(1 << 20):
                    md5.update(chunk)
                    sha.update(chunk)
            if sha256 and sha256.lower() != sha.hexdigest():
                raise APIError(f"{name}: sha256 mismatch (file is {sha.hexdigest()})")
            msg.update(md5sum=md5.hexdigest(), sha256sum=sha.hexdigest())
            url = f"http://{self.s.resolved_inform_host()}:{self.s.inform_port}/firmware/{name}"
        elif sha256:
            msg["sha256sum"] = sha256.lower()
        if not url:
            raise APIError("give a firmware URL or file")
        msg["url"] = url
        self.store.event(self.resolve(device)["mac"], "upgrade", f"firmware upgrade requested: {url}")
        return self._queue(device, msg)

    def api_forget(self, device: str, reset: bool = True) -> dict:
        d = self.resolve(device)
        if reset and d["state"] == "adopted":
            return self._queue(device, {"_type": "setdefault"})
        with self.lock:
            self.store.delete_device(d["mac"])
            self.store.event(d["mac"], "forgotten", "removed from controller")
        return {"mac": d["mac"], "removed": True}

    def api_get_config(self, device: str) -> dict:
        d = self.resolve(device)
        return self._cfg(d)

    def api_set_config(self, device: str, config: dict) -> dict:
        d = self.resolve(device)
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        try:
            cfg = devcfg.validate(config)
        except devcfg.ConfigError as e:
            raise APIError(str(e)) from None
        try:
            old = devcfg.validate(self._cfg(d))["network"]["mode"]
        except devcfg.ConfigError:
            old = "dhcp"
        with self.lock:
            if old == "static" and cfg["network"]["mode"] == "dhcp":
                self.store.set_setting(f"dhcp_guard:{d['mac']}", True)
                self._guard.pop(d["mac"], None)
            elif cfg["network"]["mode"] == "static":
                self.store.set_setting(f"dhcp_guard:{d['mac']}", None)
            self.store.upsert_device(d["mac"], desired_cfg=json.dumps(cfg))
            if cfg.get("name"):
                self.store.upsert_device(d["mac"], name=cfg["name"])
            self.store.event(d["mac"], "config", "configuration changed")
            self.cond.notify_all()
        d = self.store.get_device(d["mac"])
        return {"mac": d["mac"], "cfgversion": self.desired_version(d)}

    def api_set_port(self, device: str, port: int, changes: dict) -> dict:
        d = self.resolve(device)
        cfg = self._cfg(d)
        p = cfg.get("ports", {}).get(str(port))
        if p is None:
            raise APIError(f"device has no port {port}")
        for k, v in changes.items():
            if k not in ("name", "enabled", "poe", "native_vlan", "tagged", "isolation", "speed", "dot1x"):
                raise APIError(f"unknown port setting {k}")
            if k == "poe" and p.get("poe") is None and v is not None:
                raise APIError(f"port {port} is not PoE capable")
            p[k] = v
        return self.api_set_config(device, cfg)

    def api_set_vlan(self, device: str, vlan: int, name: str | None = None, remove: bool = False) -> dict:
        d = self.resolve(device)
        cfg = self._cfg(d)
        key = str(int(vlan))
        if remove:
            if key not in cfg["vlans"]:
                raise APIError(f"VLAN {vlan} is not defined")
            if int(vlan) == int(cfg.get("management_vlan", 1)):
                raise APIError("cannot remove the management VLAN")
            for pidx, p in cfg["ports"].items():
                if p.get("native_vlan") == int(vlan):
                    raise APIError(f"VLAN {vlan} is the native VLAN of port {pidx}")
                if isinstance(p.get("tagged"), list) and int(vlan) in p["tagged"]:
                    p["tagged"].remove(int(vlan))
            del cfg["vlans"][key]
        else:
            cfg["vlans"].setdefault(key, {})
            if name:
                cfg["vlans"][key]["name"] = name
        return self.api_set_config(device, cfg)

    SECTIONS = ("network", "lags", "mirror", "dot1x", "acl")

    def api_set_section(self, device: str, section: str, value) -> dict:
        """Replace one optional section (network, lags, mirror, dot1x, acl)."""
        if section not in self.SECTIONS:
            raise APIError(f"unknown section {section}; one of {', '.join(self.SECTIONS)}")
        d = self.resolve(device)
        cfg = self._cfg(d)
        cfg[section] = value
        return self.api_set_config(device, cfg)

    def api_get_section(self, device: str, section: str):
        if section not in self.SECTIONS:
            raise APIError(f"unknown section {section}")
        d = self.resolve(device)
        try:
            return devcfg.validate(self._cfg(d)).get(section)
        except devcfg.ConfigError as e:
            raise APIError(str(e)) from None

    def api_set(self, device: str, key: str, value) -> dict:
        """Set a top-level or dotted config key, e.g. stp.priority=4096."""
        d = self.resolve(device)
        cfg = self._cfg(d)
        cur = cfg
        parts = key.split(".")
        for part in parts[:-1]:
            if not isinstance(cur.get(part), dict):
                raise APIError(f"no such setting: {key}")
            cur = cur[part]
        if parts[-1] not in cur and parts[-1] not in ("syslog",) + self.SECTIONS:
            raise APIError(f"no such setting: {key}")
        cur[parts[-1]] = value
        return self.api_set_config(device, cfg)

    def api_provision(self, device: str) -> dict:
        d = self.resolve(device)
        if d["state"] != "adopted":
            raise APIError(f"{d['mac']} is not adopted")
        with self.lock:
            self._provision_sent.pop(d["mac"], None)
            self._force.add(d["mac"])
            self.cond.notify_all()
        return {"mac": d["mac"], "cfgversion": self.desired_version(d)}

    def api_stats(self, device: str, port: int | None = None, since: float = 3600) -> dict:
        d = self.resolve(device)
        t0 = time.time() - since
        dev_rows = self.store.query("SELECT * FROM device_stats WHERE mac=? AND ts>=? ORDER BY ts", (d["mac"], t0))
        if port is None:
            prow = self.store.query("SELECT * FROM port_stats WHERE mac=? AND ts>=? ORDER BY port, ts", (d["mac"], t0))
        else:
            prow = self.store.query("SELECT * FROM port_stats WHERE mac=? AND port=? AND ts>=? ORDER BY ts",
                                    (d["mac"], int(port), t0))
        return {"mac": d["mac"], "device": dev_rows, "ports": prow}

    def api_events(self, limit: int = 50, device: str | None = None) -> list[dict]:
        mac = self.resolve(device)["mac"] if device else None
        return self.store.events(limit, mac)

    def api_ssh_creds(self, username: str | None = None, password: str | None = None) -> dict:
        c = self.device_creds()
        if (username or password) and self.site:
            raise APIError("the device SSH login is derived from the site key; it changes only with the key")
        if username or password:
            if password is not None and len(password) < 8:
                raise APIError("password must be at least 8 characters")
            c = {"username": username or c["username"], "password": password or c["password"]}
            if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", c["username"]):
                raise APIError("invalid username")
            c["hash"] = sshutil.sha512_crypt(c["password"])
            self.store.set_setting("device_ssh", c)
            self.store.event(None, "config", "device SSH credentials changed")
            with self.lock:
                self.cond.notify_all()
        return {"username": c["username"], "password": c["password"]}

    def _ssh_candidates(self, d: dict) -> list[tuple[str, str]]:
        c = self.device_creds()
        cands = [(c["username"], c["password"])]
        if d.get("adopt_user"):
            cands.append((d["adopt_user"], d["adopt_pass"]))
        cands.append(("ubnt", "ubnt"))
        return list(dict.fromkeys(cands))

    def api_kick(self, device: str) -> dict:
        """Ask a device over SSH to inform immediately (best effort)."""
        d = self.resolve(device)
        if not d.get("ip"):
            return {"mac": d["mac"], "kicked": False}
        last = self._kicks.get(d["mac"], 0)
        if time.time() - last < 5:
            return {"mac": d["mac"], "kicked": True}
        self._kicks[d["mac"]] = time.time()
        for u, p in self._ssh_candidates(d):
            try:
                sshutil.request_inform(d["ip"], u, p)
                return {"mac": d["mac"], "kicked": True}
            except sshutil.SSHError:
                continue
            except Exception as e:  # noqa: BLE001
                log.debug("kick %s failed: %s", d["mac"], e)
                break
        return {"mac": d["mac"], "kicked": False}

    def _synced(self, mac: str) -> tuple[bool, str]:
        d = self.store.get_device(mac)
        if d is None:
            return True, "removed"
        if d["state"] != "adopted":
            return False, d["state"]
        if self.store.pending_commands(mac):
            return False, "commands pending"
        want = self.desired_version(d)
        if self._rejected.get(mac) == want:
            return False, "rejected: " + (d.get("provision_error") or "configuration refused by device")
        if d["cfgversion"] != want or mac in self._force or mac in self._verifying:
            return False, "provisioning"
        return True, "in sync"

    def api_wait(self, device: str, timeout: float = 60, inform_after: float | None = None,
                 kick: bool = False) -> dict:
        """Block until the device has everything it is owed (or a fresh inform
        arrives, when inform_after is given)."""
        d = self.resolve(device)
        mac = d["mac"]
        end = time.time() + timeout
        next_kick = time.time() + 2
        with self.lock:
            while True:
                if inform_after is not None:
                    cur = self.store.get_device(mac)
                    ok = bool(cur and (cur["last_seen"] or 0) > inform_after)
                    why = "fresh inform" if ok else "waiting for inform"
                else:
                    ok, why = self._synced(mac)
                    if why.startswith("rejected"):
                        return {"mac": mac, "ok": False, "status": why}
                if ok:
                    return {"mac": mac, "ok": True, "status": why}
                left = end - time.time()
                if left <= 0:
                    return {"mac": mac, "ok": False, "status": why}
                if kick and time.time() >= next_kick:
                    next_kick = time.time() + 15
                    threading.Thread(target=self.api_kick, args=(mac,), daemon=True).start()
                self.cond.wait(min(left, 1.0))
