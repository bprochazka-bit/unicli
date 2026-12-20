"""OPNsense routers (tested: 25.7): the router part of the site networks.

For every site network with a subnet the driver keeps, on the router's
trunk port (device configuration "trunk", e.g. igc1):
  * a VLAN device (Interfaces > Devices > VLAN), description "unicli ..."
  * an assigned interface "unicli_<name>" with the router address
    (over SSH, see client.py; the API cannot assign interfaces)
  * a DHCP range, description "unicli vlan N", with the network's fixed
    addresses: dnsmasq or Kea (device configuration "dhcp_server", see dhcp.py)
  * a firewall rule letting the VLAN's clients out, description "unicli vlan N";
    on a guest network, rules before it that let clients use the router's
    DNS and DHCP and block the router itself and the private networks
    ("unicli guest ... vlan N")
The untagged network (key "0") lives on the interface that gets the trunk
port's untagged traffic: the trunk's own interface, or the bridge it is a
member of.  Its address is only checked (changing it could cut the
router off); its DHCP range is "unicli vlan 0" there, refused while a
range UniCLI did not make serves that interface (unicli dhcp takeover
replaces it).  No
firewall rules are added for it.
Objects without the unicli marks are never changed or removed.  Networks
removed from the site are taken down in reverse order.

Credentials come from the settings: opnsense_api_file (the key file
OPNsense downloads) and opnsense_ssh_key / opnsense_ssh_user.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time

from ...errors import APIError
from ..base import PushDriver, port_status
from . import dhcp
from .client import OPNsense, OPNsenseError

MARK = "unicli"


def _hardware_mac(ifaces: list[dict], mac: str) -> str:
    """A router is kept under one of its NICs' MACs: a bridge's (the LAN's,
    often) is made up and changes. The NIC's own, if mac is one; else the
    lowest."""
    hw = sorted(_mac(r["macaddr"]) for r in ifaces if r.get("is_physical") and r.get("macaddr")
                and r["macaddr"] != "00:00:00:00:00:00")
    return mac if not hw or mac in hw else hw[0]


def _mac(s: str) -> str:
    return s.lower()


def _uptime(s: str | None) -> int | None:
    m = re.match(r"(?:(\d+) days?, )?(\d+):(\d+):(\d+)", s or "")
    if not m:
        return None
    d, h, mi, se = (int(x or 0) for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + se


# fibre / direct-attach media types (FreeBSD ifmedia): the port is an SFP/SFP+ cage
_SFP_MEDIA = re.compile(r"(?i)\b\d+G?base-?(SR|LR|ER|LRM|SX|LX|ZR|CX|CR|SFI|AOC|ACC)\d*\b|twinax|\bSFP|\bDA\b")


def _port_media(r: dict) -> str:
    """'SFP+' / 'SFP' for a cage (also an empty one: its supported media),
    'RJ45' for copper, 'virtual' for an interface with no hardware behind it."""
    if (r.get("macaddr") or "00:00:00:00:00:00") == "00:00:00:00:00:00" and not r.get("supported_media") \
            and not r.get("media"):
        return "virtual"   # listed as physical but no hardware address or media: e.g. Zenarmor's zen0
    kinds = list(r.get("supported_media") or []) + [r.get("media") or ""]
    if any(_SFP_MEDIA.search(k) for k in kinds):
        fast = any(re.search(r"(?i)\b(10|25|40|100)Gbase", k) for k in kinds)
        return "SFP+" if fast else "SFP"
    return "RJ45"


def _speed(media: str) -> int | None:
    m = re.search(r"(\d+)(G|base|Base)", media or "")
    if not m:
        return None
    return int(m.group(1)) * (1000 if m.group(2) == "G" else 1)


# one rule each: the rule API refuses a list of networks
PRIVATE = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")


def firewall_rules(vid: str, net: dict, ifname: str) -> dict[str, dict]:
    """description -> rule for one site network.  Rules apply in sequence
    order; the guest rules come before the general pass rule."""
    def rule(desc, action, seq, protocol="any", dest="any", port="", **kw):
        return desc, {"enabled": "1", "action": action, "quick": "1", "interface": ifname, "direction": "in",
                      "ipprotocol": "inet", "protocol": protocol, "source_net": ifname, "destination_net": dest,
                      "destination_port": port, "sequence": str(seq), "description": desc, **kw}
    out = dict([rule(f"{MARK} vlan {vid}", "pass", 200)])
    if net.get("guest"):
        out.update([
            rule(f"{MARK} guest dns vlan {vid}", "pass", 50, "TCP/UDP", "(self)", "53"),
            rule(f"{MARK} guest dhcp vlan {vid}", "pass", 51, "UDP", "(self)", "67"),
            rule(f"{MARK} guest block-router vlan {vid}", "block", 52, dest="(self)"),
        ])
        out.update(rule(f"{MARK} guest block-{p.split('.')[0]} vlan {vid}", "block", 53 + i, dest=p)
                   for i, p in enumerate(PRIVATE))
    return out


def blocked_hosts(net: dict) -> list[dict]:
    """The network's reservations without internet."""
    return [r for r in net.get("reservations") or [] if r.get("internet") is False]


HOST_RULE_KEYS = ("sequence", "action", "source_net", "destination_net", "destination_port")


def host_rules(net: dict, ifname: str) -> tuple[dict[str, dict], dict[str, dict]]:
    """Hosts without internet (reservations with internet False): (filter rules,
    destination NAT rules) by description. Each host may ask the router for DNS,
    DHCP and the time, and reach its own network and multicast (service
    announcements such as mDNS, which HomeKit uses); the rest is blocked. A
    bridged LAN filters traffic between its ports too, so the local rules
    matter there. Its time queries to any server are answered by the
    router's ntpd."""
    rules, nat = {}, {}
    router = str(ipaddress.IPv4Interface(net["subnet"]).ip) if net.get("subnet") else None
    for r in blocked_hosts(net):
        ip, m = r["ip"], r["mac"]

        def rule(what, action, seq, protocol="any", dest="any", port=""):
            desc = f"{MARK} no-internet {what} {m} {ip}"   # the address in it: a new one replaces the rule
            rules[desc] = {"enabled": "1", "action": action, "quick": "1", "interface": ifname, "direction": "in",
                           "ipprotocol": "inet", "protocol": protocol, "source_net": ip, "destination_net": dest,
                           "destination_port": port, "sequence": str(seq), "description": desc}
        rule("dns", "pass", 10, "TCP/UDP", "(self)", "53")
        rule("dhcp", "pass", 11, "UDP", "(self)", "67")
        rule("ntp", "pass", 12, "UDP", "(self)", "123")
        if net.get("subnet"):
            rule("local", "pass", 13, dest=str(ipaddress.IPv4Interface(net["subnet"]).network))
        rule("multicast", "pass", 14, dest="224.0.0.0/4")
        rule("block", "block", 15)
        if router:
            desc = f"{MARK} no-internet ntp {m} {ip}"
            nat[desc] = {"interface": ifname, "ipprotocol": "inet", "protocol": "udp",
                         "source": {"network": ip}, "destination": {"network": "any", "port": "123"},
                         "target": router, "local-port": "123", "descr": desc}
    return rules, nat


def _ifdescr(name: str) -> str:
    base = re.sub(r"[^a-z0-9_]", "", name.lower().replace(" ", "_").replace("-", "_"))
    base = re.sub(rf"^{MARK}_?", "", base) or "net"  # no unicli_unicli_...
    return MARK + "_" + base[:20]


def _vlan_rows(api) -> list[dict]:
    """VLAN devices; 26.7 shows vlanif as "vlan01 [description]"."""
    rows = api.rows("interfaces/vlan_settings/searchItem")
    for v in rows:
        v["vlanif"] = str(v.get("vlanif") or "").split(" [", 1)[0].strip()
    return rows


class OPNsenseDriver(PushDriver):
    name = "opnsense"
    title = "OPNsense"
    site_role = "router"
    capabilities = frozenset({"vlans"})
    poll_interval = 60

    def __init__(self, ctl):
        super().__init__(ctl)
        self._api: dict[str, OPNsense] = {}
        self._fdb_fail: dict[str, float] = {}  # host -> when reading the bridge tables last failed
        self._clock: dict[str, tuple[float, float]] = {}  # mac -> (router clock offset, when measured)

    def api(self, host: str) -> OPNsense:
        a = self._api.get(host)
        if a is None:
            try:
                a = OPNsense(host, self.s.opnsense_api_file, self.s.opnsense_ssh_user, self.s.opnsense_ssh_key)
            except OPNsenseError as e:
                raise APIError(str(e)) from None
            self._api[host] = a
        return a

    def firmware_check(self, dev: dict, fresh: bool = False) -> dict | None:
        """The router's own update status (System > Firmware): read only; the
        router's own check (its schedule or the Check button) fills it."""
        try:
            r = self.api(dev["ip"]).call("core/firmware/status")
        except OPNsenseError as e:
            raise APIError(f"firmware status: {e}") from None
        st, msg = r.get("status"), (r.get("status_msg") or "").strip()
        p = r.get("product") or {}
        chk = p.get("product_check") or {}
        if st in ("update", "upgrade"):
            latest = (chk.get("product_latest") if isinstance(chk, dict) else None) or p.get("product_latest")
            return {"latest": latest or "?", "available": True, "url": None,
                    "note": (msg or "updates available") + " (install from the router's System > Firmware)"}
        if not chk:
            return {"latest": None, "available": None, "url": None,
                    "note": "the router has not checked for updates yet (System > Firmware > Check for updates)"}
        return {"latest": p.get("product_version"), "available": False, "url": None, "note": msg or "up to date"}

    def backup(self, dev: dict) -> list[tuple[str, bytes]]:
        """The router's whole config.xml (System > Configuration > Backups)."""
        try:
            data = self.api(dev["ip"]).download("core/backup/download/this")
        except OPNsenseError as e:
            raise APIError(f"config.xml: {e}") from None
        if b"<opnsense>" not in data[:4096]:
            raise APIError("config.xml: the router answered something else")
        return [("config.xml", data)]

    # ------------------------------------------------------------------
    # adoption and status
    # ------------------------------------------------------------------
    def adopt(self, dev, host, username, password) -> dict:
        if not host:
            raise APIError("give the router's address")
        api = self.api(host)
        try:
            sysinfo = api.call("diagnostics/system/systemInformation")
            ifaces = api.rows("interfaces/overview/interfacesInfo")
        except OPNsenseError as e:
            raise APIError(str(e)) from None
        mac = None
        for r in ifaces:
            if any(str(a.get("ipaddr", "")).split("/")[0] == host for a in r.get("ipv4", [])):
                mac = _mac(r.get("macaddr", ""))
        if not mac:
            raise APIError(f"{host} is not an address of this router")
        mac = _hardware_mac(ifaces, mac)
        version = next((v for v in sysinfo.get("versions", []) if v.startswith("OPNsense")), "")
        with self.ctl.lock:
            cur = self.store.get_device(mac)
            if cur and cur["state"] == "adopted":
                raise APIError(f"{mac} is already adopted")
            self.store.upsert_device(mac, driver=self.name, state="adopted", ip=host, adopted_at=time.time(),
                                     model="OPNsense", model_display="OPNsense",
                                     version=version.replace("OPNsense ", ""), name=sysinfo.get("name"),
                                     desired_cfg=None, cfgversion=None, provision_error=None)
            self.store.event(mac, "adopted", f"OPNsense router {sysinfo.get('name')} at {host}")
            self.ctl.cond.notify_all()
        self.changed(mac)
        return {"mac": mac, "note": "set its trunk port: unicli config set ROUTER trunk=<port>"}

    def poll(self, dev: dict) -> tuple[dict, dict]:
        api = self.api(dev["ip"])
        sysinfo = api.call("diagnostics/system/systemInformation")
        stime = api.call("diagnostics/system/systemTime")
        res = api.call("diagnostics/system/systemResources").get("memory", {})
        ifaces = api.rows("interfaces/overview/interfacesInfo")
        traffic = api.call("diagnostics/traffic/interface").get("interfaces", {})
        vlans = _vlan_rows(api)
        dhcp_raw = dhcp.read(api)
        rules = [r for r in api.rows("firewall/filter/searchRule") if r.get("description", "").startswith(MARK)]
        try:
            nat = [r for r in api.rows("firewall/d_nat/searchRule") if str(r.get("descr", "")).startswith(MARK)]
        except OPNsenseError:
            nat = []
        blocked = {r["mac"] for n in self.ctl.networks().values() for r in blocked_hosts(n)}
        ndp = []
        if blocked:     # a host without internet must not have IPv6 (the block is IPv4)
            try:
                ndp = [x for x in api.call("diagnostics/interface/getNdp") or []
                       if isinstance(x, dict) and str(x.get("mac", "")).lower() in blocked]
            except OPNsenseError:
                pass
        leases = []
        for b in self._backends(dev):     # who has which address: followed for devices that went missing
            try:
                leases += [{"mac": x["mac"], "ip": x["ip"]} for x in dhcp.lease_rows(b, api.rows(dhcp.LEASES[b]))
                           if x.get("mac") and x.get("active")]
            except OPNsenseError:
                pass
        arp = api.call("diagnostics/interface/getArp")
        by_dev = {t.get("device"): t for t in traffic.values()}
        # per-NIC counters: 26.7's traffic API lists only assigned, enabled
        # interfaces (so not bridge members); interface statistics list all
        try:
            nic = {v.get("name"): v for v in
                   api.call("diagnostics/interface/get_interface_statistics").get("statistics", {}).values()
                   if v.get("name") and "Link#" in str(v.get("network", ""))}
        except OPNsenseError:
            nic = {}
        for dev_, v in nic.items():
            by_dev[dev_] = {"bytes received": v.get("received-bytes"), "bytes transmitted": v.get("sent-bytes"),
                            "packets received": v.get("received-packets"),
                            "packets transmitted": v.get("sent-packets")}
        try:
            bridges = [{"bridgeif": b.get("bridgeif"), "members": [m for m in (b.get("members") or "").split(",") if m]}
                       for b in api.rows("interfaces/bridge_settings/searchItem")]
        except OPNsenseError:
            bridges = []
        fdb = None  # bridge MAC tables: the add-on API route or SSH; retried every 10 minutes after a failure
        if time.time() - self._fdb_fail.get(dev["ip"], 0) > 600:
            try:
                fdb = api.bridge_fdb()
                self._fdb_fail.pop(dev["ip"], None)
            except OPNsenseError:
                self._fdb_fail[dev["ip"]] = time.time()
        elif self.raw(dev).get("bridge_fdb") is not None:
            fdb = self.raw(dev)["bridge_fdb"]
        keep = ("device", "identifier", "description", "status", "macaddr", "media", "is_physical", "ipv4",
                "vlan_tag", "enabled", "supported_media")
        raw = {
            "system": {"name": sysinfo.get("name"), "versions": sysinfo.get("versions"),
                       "uptime": stime.get("uptime"), "loadavg": stime.get("loadavg"),
                       "mem_total": res.get("total"), "mem_used": res.get("used")},
            "interfaces": [{**{k: r.get(k) for k in keep},
                            "rx_bytes": int(by_dev.get(r.get("device"), {}).get("bytes received", 0) or 0),
                            "tx_bytes": int(by_dev.get(r.get("device"), {}).get("bytes transmitted", 0) or 0),
                            "rx_packets": int(by_dev.get(r.get("device"), {}).get("packets received", 0) or 0),
                            "tx_packets": int(by_dev.get(r.get("device"), {}).get("packets transmitted", 0)
                                              or 0)}
                           for r in ifaces],
            "bridge_fdb": fdb, "bridges": bridges,
            "vlans": [{k: v.get(k) for k in ("uuid", "if", "tag", "vlanif", "descr")} for v in vlans],
            "dhcp": dhcp_raw,
            "rules": [{k: r.get(k) for k in ("uuid", "description", "enabled", "interface")} for r in rules],
            "nat": [{k: r.get(k) for k in ("uuid", "descr", "disabled")} for r in nat],
            "ndp": [{k: x.get(k) for k in ("mac", "ip", "intf")} for x in ndp],
            "leases": leases[:2000],
            "arp": [{k: a.get(k) for k in ("mac", "ip", "intf", "manufacturer", "permanent")} for a in arp][:2000],
        }
        version = next((v for v in raw["system"]["versions"] or [] if v.startswith("OPNsense")), "")
        return raw, {"version": version.replace("OPNsense ", "") or None, "hostname": raw["system"]["name"]}

    def info(self, dev: dict) -> dict:
        s = self.raw(dev).get("system", {})
        mem = None
        if s.get("mem_total"):
            mem = round(100 * float(s["mem_used"]) / float(s["mem_total"]))
        return {"hostname": s.get("name"), "uptime": _uptime(s.get("uptime")), "mem": mem,
                "loadavg": s.get("loadavg"), "versions": s.get("versions")}

    def ports(self, dev: dict) -> list[dict]:
        phys = sorted((r for r in self.raw(dev).get("interfaces", []) if r.get("is_physical")),
                      key=lambda r: r["device"])
        out = []
        for i, r in enumerate(phys, 1):
            label = r["device"] + (f" ({r['description']})" if r.get("identifier") else "")
            # bridge members are assigned but "disabled"; the port itself is in use
            out.append(port_status(port=i, name=label, enabled=True,
                                   up=r.get("status") == "up", speed=_speed(r.get("media", "")) if
                                   r.get("status") == "up" else 0,
                                   full_duplex="full-duplex" in (r.get("media") or ""),
                                   rx_bytes=r.get("rx_bytes"), tx_bytes=r.get("tx_bytes"),
                                   rx_packets=r.get("rx_packets"), tx_packets=r.get("tx_packets"),
                                   uplink=r.get("identifier") == "wan", media=_port_media(r)))
        return out

    def _phys(self, dev: dict) -> list[dict]:
        return sorted((r for r in self.raw(dev).get("interfaces", []) if r.get("is_physical")),
                      key=lambda r: r["device"])

    def macs(self, dev: dict) -> dict[str, int | None]:
        out = {dev["mac"]: None}
        for i, r in enumerate(self._phys(dev), 1):
            if r.get("macaddr") and r["macaddr"] != "00:00:00:00:00:00":
                out[_mac(r["macaddr"])] = i
        for r in self.raw(dev).get("interfaces", []):   # bridges, VLANs, laggs: the router as a whole
            m = r.get("macaddr")
            if m and m != "00:00:00:00:00:00" and not r.get("is_physical"):
                out.setdefault(_mac(m), None)
        return out

    def fdb(self, dev: dict) -> dict[int, set[str]] | None:
        """Routed ports: the ARP entries on them (and on their VLANs);
        bridged ports: the bridge's learned MACs (needs SSH)."""
        raw = self.raw(dev)
        idx = {r["device"]: i for i, r in enumerate(self._phys(dev), 1)}
        parent = {v["vlanif"]: v["if"] for v in raw.get("vlans", []) if v.get("vlanif")}
        own = set(self.macs(dev))
        out: dict[int, set[str]] = {}
        for a in raw.get("arp", []):
            dv = parent.get(a.get("intf"), a.get("intf"))
            if dv in idx and a.get("mac"):
                out.setdefault(idx[dv], set()).add(_mac(a["mac"]))
        fdb = raw.get("bridge_fdb")
        if fdb is not None:
            for e in fdb:
                if e["member"] in idx:
                    out.setdefault(idx[e["member"]], set()).add(_mac(e["mac"]))
            for e in fdb:  # bridge members we have the table for, even if empty
                if e["member"] in idx:
                    out.setdefault(idx[e["member"]], set())
        for k in out:
            out[k] -= own
        return out

    def fdb_partial(self, dev: dict) -> set:
        """Ports known from ARP only (no bridge table for them)."""
        raw = self.raw(dev)
        idx = {r["device"]: i for i, r in enumerate(self._phys(dev), 1)}
        bridged = {idx[e["member"]] for e in raw.get("bridge_fdb") or [] if e["member"] in idx}
        return set(idx.values()) - bridged

    def clients(self, dev: dict, ports: list[dict]) -> list[dict]:
        """The ARP table on the site networks' interfaces (with a trunk set;
        the router's own addresses and other interfaces, such as the WAN,
        left out).  Without a trunk: every interface, VLAN unknown unless
        it is a VLAN interface."""
        raw = self.raw(dev)
        trunk = self.ctl.cfg(dev).get("trunk") or ""
        tag = {v["vlanif"]: int(v["tag"]) for v in raw.get("vlans", []) if v.get("vlanif")}
        vid_of = self._vid_of(raw, trunk)
        dev_vid = {r["device"]: int(vid_of[r["identifier"]]) for r in raw.get("interfaces", [])
                   if r.get("identifier") in vid_of and r.get("device")}
        out = []
        for a in raw.get("arp", []):
            if not a.get("mac") or a.get("intf") == "lo0" or str(a.get("permanent")).lower() in ("true", "1"):
                continue
            if trunk:
                if a.get("intf") not in dev_vid:
                    continue
                vlan = dev_vid[a["intf"]]   # 0 = untagged
            else:
                vlan = tag.get(a.get("intf"))
            vendor = a.get("manufacturer") or None
            out.append({"mac": _mac(a["mac"]), "ip": a.get("ip"), "port": None, "vlan": vlan,
                        "vendor": None if vendor and vendor.startswith("IEEE Registration") else vendor})
        return out

    # ------------------------------------------------------------------
    # configuration
    # ------------------------------------------------------------------
    def local_login(self, dev: dict) -> dict:
        raise APIError(f"UniCLI keeps no OPNsense login: it uses the API key in {self.s.opnsense_api_file} "
                       f"and the SSH key {self.s.opnsense_ssh_key}")

    def default_config(self, dev: dict) -> dict:
        return {"name": dev.get("name") or "router", "trunk": "", "dhcp_server": "dnsmasq"}

    def validate(self, cfg: dict, dev: dict) -> dict:
        if not isinstance(cfg, dict) or set(cfg) - {"name", "trunk", "dhcp_server"}:
            raise APIError("router configuration has name, trunk and dhcp_server")
        backend = str(cfg.get("dhcp_server") or "dnsmasq")
        if backend not in dhcp.BACKENDS:
            raise APIError(f"dhcp_server is one of {', '.join(dhcp.BACKENDS)}")
        trunk = str(cfg.get("trunk") or "")
        devices = {r["device"] for r in self.raw(dev).get("interfaces", []) if r.get("is_physical")}
        if trunk and devices and trunk not in devices:
            raise APIError(f"trunk must be one of the router's ports: {', '.join(sorted(devices))}")
        return {"name": str(cfg.get("name") or ""), "trunk": trunk, "dhcp_server": backend}

    def backend(self, dev: dict) -> str:
        return self.ctl.cfg(dev).get("dhcp_server") or "dnsmasq"

    def _vid_of(self, raw: dict, trunk: str) -> dict[str, str]:
        """Interface identifier -> site network key ("0": untagged)."""
        out = {}
        tags = {v["vlanif"]: str(v["tag"]) for v in raw.get("vlans", []) if v.get("if") == trunk and v.get("vlanif")}
        for r in raw.get("interfaces", []):
            if r.get("identifier") and r.get("device") in tags:
                out[r["identifier"]] = tags[r["device"]]
        if trunk:
            row = self.untagged_if(trunk, raw.get("interfaces", []), raw.get("bridges", []))
            if row:
                out[row["identifier"]] = "0"
        return out

    def dhcp_scopes(self, dev: dict) -> list[dict]:
        """Every DHCP scope on the router, UniCLI's or not, with the site
        network it serves (vid; None: an interface that is not a site
        network's) and its fixed addresses."""
        raw = self.raw(dev)
        d = raw.get("dhcp") or {}
        vid_of = self._vid_of(raw, self.ctl.cfg(dev).get("trunk") or "")
        addr = {r["identifier"]: r.get("ipv4") or [] for r in raw.get("interfaces", []) if r.get("identifier")}
        out = []
        for sc in dhcp.scopes(d, dhcp.iface_nets(raw.get("interfaces", []))):
            net = None
            for a in addr.get(sc["interface"], []):
                try:
                    net = ipaddress.IPv4Interface(str(a.get("ipaddr"))).network
                    break
                except ValueError:
                    continue
            res = dhcp.host_reservations(d, net) if net else []
            out.append({**sc, "vid": vid_of.get(sc["interface"]),
                        "router_subnet": next((str(a.get("ipaddr")) for a in addr.get(sc["interface"], [])), None),
                        "reservations": [r for r in res if r["backend"] == sc["backend"]]})
        return out

    def _backends(self, dev: dict) -> list[str]:
        """dnsmasq, and Kea where the router has it."""
        return ["dnsmasq"] + (["kea"] if (self.raw(dev).get("dhcp") or {}).get("kea") is not None else [])

    def stable_mac(self, dev: dict) -> str | None:
        ifaces = self.raw(dev).get("interfaces", [])
        mac = _hardware_mac(ifaces, dev["mac"])
        return mac if mac != dev["mac"] else None

    def identity(self, raw: dict) -> set[str] | None:
        """Its NICs' hardware MACs (a bridge's MAC is made up, and changes)."""
        out = {str(r.get("macaddr")).lower() for r in raw.get("interfaces", [])
               if r.get("is_physical") and r.get("macaddr") and str(r.get("macaddr")) != "00:00:00:00:00:00"}
        return out or None

    def leases_seen(self, dev: dict) -> list[dict]:
        return self.raw(dev).get("leases", [])

    def dhcp_leases(self, dev: dict) -> list[dict]:
        api = self.api(dev["ip"])
        raw = self.raw(dev)
        vid_of = self._vid_of(raw, self.ctl.cfg(dev).get("trunk") or "")
        out = []
        for b in self._backends(dev):
            try:
                rows = api.rows(dhcp.LEASES[b])
            except OPNsenseError as e:
                raise APIError(f"{dev['name'] or dev['mac']}: {b} leases: {e}") from None
            out += [{**r, "vid": vid_of.get(r["interface"])} for r in dhcp.lease_rows(b, rows)]
        return out

    def _clock_offset(self, dev: dict, api) -> float:
        """Seconds the router's local time (its log timestamps) is ahead of UTC."""
        c = self._clock.get(dev["mac"])
        if c and time.time() - c[1] < 600:
            return c[0]
        import datetime
        txt = str(api.call("diagnostics/system/systemTime").get("datetime") or "")
        parts = txt.split()
        try:  # "Thu Dec 17 11:54:59 UTC 2026": the zone name may be anything
            local = datetime.datetime.strptime(" ".join(parts[:4] + parts[-1:]), "%a %b %d %H:%M:%S %Y")
            utc = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
            off = round((local - utc).total_seconds() / 900) * 900
        except ValueError:
            off = 0
        self._clock[dev["mac"]] = (off, time.time())
        return off

    def dhcp_log(self, dev: dict, query: str = "", limit: int = 200) -> list[dict]:
        import datetime
        api = self.api(dev["ip"])
        raw = self.raw(dev)
        off = self._clock_offset(dev, api)
        tags = {v["vlanif"]: str(v["tag"]) for v in raw.get("vlans", [])
                if v.get("if") == (self.ctl.cfg(dev).get("trunk") or "") and v.get("vlanif")}
        vid_of = self._vid_of(raw, self.ctl.cfg(dev).get("trunk") or "")
        dev_vid = {r["device"]: vid_of[r["identifier"]] for r in raw.get("interfaces", [])
                   if r.get("identifier") in vid_of and r.get("device")}
        out = []
        for b in self._backends(dev):
            try:
                j = api.call(dhcp.LOGS[b], {"current": 1, "rowCount": int(limit), "severity": "",
                                            "searchPhrase": query or "DHCP"})
            except OPNsenseError as e:
                raise APIError(f"{dev['name'] or dev['mac']}: {b} log: {e}") from None
            for r in reversed((j.get("rows") if isinstance(j, dict) else None) or []):  # newest first
                ev = dhcp.parse_log(b, r)
                if not ev:
                    continue
                try:
                    t = datetime.datetime.fromisoformat(str(ev["when"]).replace(" ", "T")[:19])
                    ev["ts"] = t.replace(tzinfo=datetime.timezone.utc).timestamp() - off
                except ValueError:
                    ev["ts"] = None
                ifc = ev.get("interface")  # dnsmasq names the device (bridge0, vlan01)
                ev["vid"] = dev_vid.get(ifc, tags.get(ifc)) if ifc else None
                out.append(ev)
        return sorted(out, key=lambda e: e["ts"] or 0)

    def _dhcp_state(self, dev: dict, raw: dict, vid: str, n: dict) -> tuple[str, str] | None:
        """None when the network's DHCP is as it should be, else (state, detail)."""
        backend = self.backend(dev)
        mine = self._our_uuids(raw, backend, vid)
        s = next((x for x in dhcp.scopes(raw.get("dhcp") or {}, dhcp.iface_nets(raw.get("interfaces", [])))
                  if x["backend"] == backend and x["uuid"] in mine),
                 None)
        if not s or (s["start"], s["end"]) != (n["dhcp"]["start"], n["dhcp"]["end"]):
            return "pending", f"DHCP range missing or different ({backend})"
        if not s["active"]:
            return "error", f"DHCP range in place but {s['why']}"
        return None

    @staticmethod
    def _our_uuids(raw: dict, backend: str, vid: str) -> set:
        d = raw.get("dhcp") or {}
        if backend == "kea":
            return {s["uuid"] for s in (d.get("kea") or {}).get("subnets", []) if s.get("description") == dhcp.desc(vid)}
        return {r["uuid"] for r in (d.get("dnsmasq") or {}).get("ranges", []) if r.get("description") == dhcp.desc(vid)}

    def _wanted(self, dev: dict) -> tuple[str, dict]:
        """The trunk port and the tagged site networks with a router part."""
        cfg = self.ctl.cfg(dev)
        nets = {vid: n for vid, n in self.ctl.networks().items() if n["subnet"] and vid != "0"}
        return cfg.get("trunk") or "", nets

    @staticmethod
    def _nat_rows(api) -> list[dict]:
        """UniCLI's destination NAT rules (none where the API is missing)."""
        try:
            return [r for r in api.rows("firewall/d_nat/searchRule") if str(r.get("descr", "")).startswith(MARK)]
        except OPNsenseError:
            return []

    def _untagged(self) -> dict | None:
        """The untagged network, if the router has a part in it."""
        n = self.ctl.networks().get("0")
        return n if n and (n.get("subnet") or n.get("dhcp")) else None

    @staticmethod
    def untagged_if(trunk: str, ifaces: list[dict], bridges: list[dict]) -> dict | None:
        """The interface row that gets the trunk port's untagged traffic:
        the trunk's own assigned interface, or the bridge it is a member of."""
        own = next((r for r in ifaces if r.get("device") == trunk and r.get("identifier")), None)
        if own:
            br = next((b for b in bridges if own["identifier"] in b["members"]), None)
            if br:
                return next((r for r in ifaces if r.get("device") == br["bridgeif"] and r.get("identifier")), None)
        return own

    def desired_version(self, dev: dict) -> str | None:
        trunk, nets = self._wanted(dev)
        plan = {"trunk": trunk, "nets": {vid: [n["name"], n["subnet"], n["dhcp"]] + (["guest"] if n.get("guest") else [])
                                         + ([n["reservations"]] if n.get("reservations") else [])
                                         for vid, n in nets.items()}}
        unt = self._untagged()
        if unt:
            plan["untagged"] = [unt["subnet"], unt["dhcp"]] + ([unt["reservations"]] if unt.get("reservations")
                                                               else [])
        backend = self.backend(dev)
        if backend != "dnsmasq":
            plan["dhcp_server"] = backend
        if self.store.get_setting(f"dhcp_takeover:{dev['mac']}"):
            plan["takeover"] = self.store.get_setting(f"dhcp_takeover:{dev['mac']}")
        return hashlib.sha256(json.dumps(plan, sort_keys=True).encode()).hexdigest()[:16]

    def apply(self, dev: dict) -> None:
        trunk, nets = self._wanted(dev)
        unt = self._untagged()
        if (nets or unt) and not trunk:
            raise OPNsenseError("no trunk port set: unicli config set ROUTER trunk=<port>")
        api = self.api(dev["ip"])
        # 1. VLAN devices
        vlans = _vlan_rows(api)
        added = False
        for vid, n in nets.items():
            if not any(v["if"] == trunk and str(v["tag"]) == vid for v in vlans):
                api.change("interfaces/vlan_settings/addItem", {"vlan": {
                    "if": trunk, "tag": vid, "pcp": "0", "proto": "", "descr": f"{MARK} {n['name']}", "vlanif": ""}})
                added = True
        if added:
            api.change("interfaces/vlan_settings/reconfigure")
            vlans = _vlan_rows(api)
        vdev = {vid: next(v["vlanif"] for v in vlans if v["if"] == trunk and str(v["tag"]) == vid) for vid in nets}
        # 2. assignment and address
        ifaces = api.rows("interfaces/overview/interfacesInfo")
        ifname: dict[str, str] = {}
        for vid, n in nets.items():
            want = ipaddress.IPv4Interface(n["subnet"])
            row = next((r for r in ifaces if r.get("device") == vdev[vid]), None)
            have = {str(a.get("ipaddr")) for a in (row or {}).get("ipv4", [])}
            if row and row.get("identifier") and str(want) in have:
                ifname[vid] = row["identifier"]
                continue
            ifname[vid] = api.assign(vdev[vid], _ifdescr(n["name"]), str(want.ip), want.network.prefixlen)
        # the untagged network: its interface and address are checked, not changed
        dnets = dict(nets)
        if unt:
            try:
                bridges = [{"bridgeif": b.get("bridgeif"), "members": (b.get("members") or "").split(",")}
                           for b in api.rows("interfaces/bridge_settings/searchItem")]
            except OPNsenseError:
                bridges = []
            row = self.untagged_if(trunk, ifaces, bridges)
            if not row:
                raise OPNsenseError(f"no interface gets the untagged traffic of {trunk}: assign it (or a bridge "
                                    f"with it) in OPNsense")
            have = {str(a.get("ipaddr")) for a in row.get("ipv4") or []}
            if unt["subnet"] and unt["subnet"] not in have:
                raise OPNsenseError(f"the untagged network is {unt['subnet']}, but {row['identifier']} has "
                                    f"{', '.join(sorted(have)) or 'no address'}; UniCLI does not change it")
            ifname["0"] = row["identifier"]
            dnets["0"] = unt
        # 3. DHCP (dnsmasq or Kea, see dhcp.py)
        want = {vid: {"interface": ifname[vid],
                      "network": str(ipaddress.IPv4Interface(n["subnet"]).network),
                      "router": str(ipaddress.IPv4Interface(n["subnet"]).ip),
                      "start": n["dhcp"]["start"], "end": n["dhcp"]["end"],
                      "reservations": n.get("reservations") or []}
                for vid, n in dnets.items() if n["dhcp"]}
        tkey, skey = f"dhcp_takeover:{dev['mac']}", f"kea_state:{dev['mac']}"
        takeover = self.store.get_setting(tkey) or {}
        state = dhcp.apply(api, self.backend(dev), want, takeover, self.store.get_setting(skey) or {})
        self.store.set_setting(skey, state)
        if takeover:
            self.store.set_setting(tkey, None)
            self.store.event(dev["mac"], "dhcp", "took over the router's DHCP for " +
                             ", ".join(("untagged" if v == "0" else f"VLAN {v}") for v in sorted(takeover)))
        # 4. firewall
        rules = [r for r in api.rows("firewall/filter/searchRule") if r.get("description", "").startswith(MARK)]
        fdirty = False
        want, want_nat = {}, {}
        for vid, n in nets.items():
            want.update(firewall_rules(vid, n, ifname[vid]))
        for vid, n in dnets.items():
            hr, hn = host_rules(n, ifname[vid])
            want.update(hr)
            want_nat.update(hn)
        nat = self._nat_rows(api)
        nat_dirty = False
        for desc, rule in want_nat.items():
            if desc not in {r["descr"] for r in nat}:
                api.change("firewall/d_nat/addRule", {"rule": rule})
                fdirty = nat_dirty = True
        for r in nat:
            if r["descr"] not in want_nat:
                api.change(f"firewall/d_nat/delRule/{r['uuid']}")
                fdirty = nat_dirty = True
        # a host rule whose settings changed (its place, what it lets through) is replaced
        stale = {r["uuid"] for r in rules if r["description"] in want and " no-internet " in r["description"]
                 and any(str(r.get(k, "")) != want[r["description"]][k] for k in HOST_RULE_KEYS)}
        have = {r["description"] for r in rules if r["uuid"] not in stale}
        for r in rules:
            if r["description"] not in want or r["uuid"] in stale:
                api.change(f"firewall/filter/delRule/{r['uuid']}")
                fdirty = True
        for desc, rule in want.items():
            if desc not in have:
                api.change("firewall/filter/addRule", {"rule": rule})
                fdirty = True
        if nat_dirty:
            api.change("firewall/d_nat/apply")
        if fdirty:
            api.change("firewall/filter/apply")
        # 5. take down networks no longer on the site (our VLAN devices only)
        gone = [v for v in vlans if v.get("descr", "").startswith(MARK)
                and not (v["if"] == trunk and str(v["tag"]) in nets)]
        if gone:  # dnsmasq refers to the interfaces; OPNsense refuses to delete them until it no longer does
            gone_if = {v["vlanif"] for v in gone}
            ids = {r.get("identifier") for r in api.rows("interfaces/overview/interfacesInfo")
                   if r.get("device") in gone_if and r.get("identifier")}
            listen = [k for k, x in api.call("dnsmasq/settings/get")["dnsmasq"]["interface"].items()
                      if x.get("selected")]
            keep = [k for k in listen if k not in ids]
            if keep and keep != listen:
                api.change("dnsmasq/settings/set", {"dnsmasq": {"interface": ",".join(keep)}})
                api.change("dnsmasq/service/reconfigure")
        for v in gone:
            api.unassign(v["vlanif"])
            api.change(f"interfaces/vlan_settings/delItem/{v['uuid']}")
        if gone:
            api.change("interfaces/vlan_settings/reconfigure")

    def _untagged_state(self, dev: dict, raw: dict, trunk: str, n: dict) -> tuple[str, str]:
        if not (n.get("subnet") or n.get("dhcp")):
            return "n/a", "no subnet or DHCP: the router is not involved"
        if not trunk:
            return "error", "no trunk port set"
        row = self.untagged_if(trunk, raw.get("interfaces", []), raw.get("bridges", []))
        if not row:
            return "error", f"no interface gets the untagged traffic of {trunk}"
        have = {str(a.get("ipaddr")) for a in row.get("ipv4") or []}
        if n["subnet"] and n["subnet"] not in have:
            return "error", f"{row['identifier']} has {', '.join(sorted(have)) or 'no address'}, not {n['subnet']}"
        parts = [f"{row['identifier']} ({row.get('device')}) {n['subnet'] or ''}".strip()]
        if n["dhcp"]:
            bad = self._dhcp_state(dev, raw, "0", n)
            if bad:
                return bad
            parts.append(self._dhcp_label(dev, n))
        return "ok", ", ".join(parts)

    def _dhcp_label(self, dev: dict, n: dict) -> str:
        r = len(n.get("reservations") or [])
        return (f"DHCP {n['dhcp']['start']}-{n['dhcp']['end']} ({self.backend(dev)}"
                + (f", {r} fixed" if r else "") + ")")

    # ------------------------------------------------------------------
    # site network status
    # ------------------------------------------------------------------
    def drift(self, dev: dict) -> list[str] | None:
        from ...networks import label
        nets = self.ctl.networks()
        return [f"{label(vid)}: {detail}" for vid, (st, detail) in sorted(self.network_state(dev, nets).items(),
                                                                          key=lambda kv: int(kv[0]))
                if st not in ("ok", "n/a")]

    def network_state(self, dev: dict, nets: dict) -> dict[str, tuple[str, str]]:
        raw = self.raw(dev)
        trunk = self.ctl.cfg(dev).get("trunk") or ""
        out = self._network_state(dev, raw, trunk, nets)
        rules = {r["description"] for r in raw.get("rules", [])}
        nat = {r.get("descr") for r in raw.get("nat", [])}
        for vid, n in nets.items():
            if not blocked_hosts(n) or out.get(vid, ("",))[0] != "ok":
                continue
            hr, hn = host_rules(n, "")
            missing = sorted({d.split()[3] for d in (set(hr) - rules) | (set(hn) - nat)})
            v6 = [x for x in raw.get("ndp", []) if x.get("mac") in {r["mac"] for r in blocked_hosts(n)}]
            if missing:
                out[vid] = ("pending", "internet block missing for " + ", ".join(missing))
            elif v6:
                out[vid] = ("error", "; ".join(f"{x['mac']} has IPv6 {x.get('ip')}: its internet block covers "
                                               "IPv4 only" for x in v6))
            else:
                out[vid] = ("ok", out[vid][1] + f", {len(blocked_hosts(n))} host(s) without internet")
        return out

    def _network_state(self, dev: dict, raw: dict, trunk: str, nets: dict) -> dict[str, tuple[str, str]]:
        out = {}
        for vid, n in nets.items():
            if vid == "0":
                out[vid] = self._untagged_state(dev, raw, trunk, n)
                continue
            if not n["subnet"]:
                out[vid] = ("n/a", "no subnet: the router is not involved")
                continue
            if not trunk:
                out[vid] = ("error", "no trunk port set")
                continue
            v = next((v for v in raw.get("vlans", []) if v["if"] == trunk and str(v["tag"]) == vid), None)
            if not v:
                out[vid] = ("missing", f"no VLAN {vid} on {trunk}")
                continue
            row = next((r for r in raw.get("interfaces", []) if r.get("device") == v["vlanif"]), None)
            want = ipaddress.IPv4Interface(n["subnet"])
            have = {str(a.get("ipaddr")) for a in (row or {}).get("ipv4", [])}
            if not row or not row.get("identifier"):
                out[vid] = ("missing", f"{v['vlanif']} not assigned")
                continue
            if str(want) not in have:
                out[vid] = ("pending", f"{row['identifier']} has {', '.join(sorted(have)) or 'no address'}")
                continue
            parts = [f"{v['vlanif']}={row['identifier']} {want}"]
            if n["dhcp"]:
                bad = self._dhcp_state(dev, raw, vid, n)
                if bad:
                    out[vid] = bad
                    continue
                parts.append(self._dhcp_label(dev, n))
            have = {r["description"] for r in raw.get("rules", [])}
            missing = [d for d in firewall_rules(vid, n, row["identifier"]) if d not in have]
            if missing:
                out[vid] = ("pending", "firewall rules missing: " + ", ".join(missing))
                continue
            if n.get("guest"):
                parts.append("guest: internet only")
            out[vid] = ("ok", ", ".join(parts))
        return out
