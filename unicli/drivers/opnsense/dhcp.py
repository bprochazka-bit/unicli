"""DHCP on OPNsense: dnsmasq or Kea, chosen per router (config dhcp_server).

What UniCLI makes is marked: dnsmasq ranges and hosts, Kea subnets and
reservations with the description "unicli vlan N".  Everything else is
the router's own and is only read: every scope, ours or not, is reported
(scopes()) so UniCLI can tell which networks have a DHCP server, and a
UniCLI scope is refused on an interface that already has one of the
router's own (unless a take-over names exactly those objects: they are
then removed and replaced by UniCLI's, in one step).

Switching backend saves UniCLI's scopes on the new backend first (not yet
applied: if the router refuses them, the old one keeps serving), then
removes them from the old one and applies it, then applies the new one:
two servers never hand out the same pool, and the gap is seconds.  Kea is
enabled when UniCLI first gives it a subnet, on the interfaces UniCLI
serves; UniCLI turns it off again only if it turned it on and no subnet is
left.  Kea picks a subnet by the address of the interface a request comes
in on, so UniCLI's subnets name no interface (on OPNsense that field is
for client matching); the router address and DNS are the
interface's address in the subnet: UniCLI sets the router and DNS options
to it explicitly (OPNsense's autocollect needs the interface field), as
dnsmasq hands them out, and turns on Kea's ping check, so an address a
client still holds from the previous server is not offered again.
"""

from __future__ import annotations

import ipaddress
import re

from .client import OPNsenseError

MARK = "unicli"
BACKENDS = ("dnsmasq", "kea")


def desc(vid) -> str:
    return f"{MARK} vlan {vid}"


def _ours(row: dict, key: str = "description") -> bool:
    return str(row.get(key) or "").startswith(MARK + " ")


def _selected(opts: dict) -> list[str]:
    return [k for k, v in (opts or {}).items() if isinstance(v, dict) and str(v.get("selected")) == "1"]


def _pool(s: str) -> tuple[str, str] | None:
    """First pool of a Kea subnet: "a - b" or a CIDR."""
    line = (s or "").replace(",", "\n").splitlines()
    for p in line:
        p = p.strip()
        if "-" in p:
            a, b = (x.strip() for x in p.split("-", 1))
            return a, b
        if "/" in p:
            try:
                n = ipaddress.IPv4Network(p, strict=False)
            except ValueError:
                continue
            return str(n.network_address), str(n.broadcast_address)
    return None


def read(api) -> dict:
    """Every DHCP object on the router (for the poll's raw state)."""
    dm = api.call("dnsmasq/settings/get").get("dnsmasq", {})
    out = {"dnsmasq": {
        "running": api.call("dnsmasq/service/status").get("status") == "running",
        "ranges": [{k: r.get(k) for k in ("uuid", "interface", "start_addr", "end_addr", "domain_type",
                                          "description")}
                   for r in api.rows("dnsmasq/settings/searchRange")
                   if "." in str(r.get("start_addr") or "")],                 # IPv4 ranges only
        "hosts": [{k: h.get(k) for k in ("uuid", "host", "ip", "hwaddr", "descr", "domain", "cnames", "aliases",
                                         "client_id", "lease_time", "set_tag", "ignore")}
                  for h in api.rows("dnsmasq/settings/searchHost")],
        "listen": _selected(dm.get("interface")),
    }, "kea": None}
    try:
        g = api.call("kea/dhcpv4/get")["dhcpv4"]["general"]
    except (OPNsenseError, KeyError, TypeError):
        return out  # no Kea on this router
    out["kea"] = {
        "enabled": str(g.get("enabled")) == "1",
        "running": api.call("kea/service/status").get("status") == "running",
        "interfaces": _selected(g.get("interfaces")),
        "subnets": [{k: s.get(k) for k in ("uuid", "subnet", "pools", "interface", "description")}
                    for s in api.rows("kea/dhcpv4/searchSubnet")],
        "reservations": [{k: r.get(k) for k in ("uuid", "subnet", "ip_address", "hw_address", "hostname",
                                                "description")}
                         for r in api.rows("kea/dhcpv4/searchReservation")],
    }
    return out


def iface_nets(rows: list[dict]) -> dict[str, list[ipaddress.IPv4Network]]:
    """Interface identifier -> its IPv4 networks (interfacesInfo rows)."""
    out: dict = {}
    for r in rows:
        for a in r.get("ipv4") or []:
            try:
                out.setdefault(r.get("identifier"), []).append(ipaddress.IPv4Interface(str(a.get("ipaddr"))).network)
            except ValueError:
                continue
    return {k: v for k, v in out.items() if k}


def kea_interface(s: dict, nets: dict) -> str | None:
    """The interface a Kea subnet serves: its own, else the one whose
    address is in the subnet."""
    if s.get("interface"):
        return s["interface"]
    try:
        n = ipaddress.IPv4Network(str(s.get("subnet")), strict=False)
    except ValueError:
        return None
    return next((i for i, ns in nets.items() if any(x.overlaps(n) for x in ns)), None)


def scopes(d: dict, nets: dict | None = None) -> list[dict]:
    """[{backend, interface, start, end, ours, active, uuid, why}] from read();
    nets: iface_nets(), to place Kea subnets that name no interface."""
    out = []
    dm = d.get("dnsmasq") or {}
    for r in dm.get("ranges", []):
        out.append({"backend": "dnsmasq", "interface": r.get("interface"), "start": r.get("start_addr"),
                    "end": r.get("end_addr"), "ours": _ours(r), "uuid": r.get("uuid"),
                    "active": bool(dm.get("running")), "why": "" if dm.get("running") else "dnsmasq is not running"})
    kea = d.get("kea")
    for s in (kea or {}).get("subnets", []):
        p = _pool(s.get("pools")) or (None, None)
        ifn = kea_interface(s, nets or {})
        why = ("Kea is disabled" if not kea["enabled"] else "Kea is not running" if not kea["running"]
               else "no interface has an address in it" if not ifn
               else f"Kea does not listen on {ifn}" if ifn not in kea["interfaces"]
               else "no pool" if not p[0] else "")
        out.append({"backend": "kea", "interface": ifn, "start": p[0], "end": p[1],
                    "subnet": s.get("subnet"), "ours": _ours(s), "uuid": s.get("uuid"), "active": not why,
                    "why": why})
    return out


def host_reservations(d: dict, network: ipaddress.IPv4Network) -> list[dict]:
    """The router's fixed addresses inside a network: [{backend, uuid, mac,
    ip, name, ours, extra}]; extra: settings UniCLI does not model (such a
    dnsmasq host is left alone by a take-over)."""
    out = []
    for h in (d.get("dnsmasq") or {}).get("hosts", []):
        try:
            ip = ipaddress.IPv4Address(str(h.get("ip") or "").split(",")[0].strip())
        except ValueError:
            continue
        if not h.get("hwaddr") or ip not in network:
            continue
        extra = [k for k in ("domain", "cnames", "aliases", "client_id", "lease_time", "set_tag")
                 if str(h.get(k) or "").strip()] + (["ignore"] if str(h.get("ignore")) == "1" else [])
        if "," in str(h.get("hwaddr")):
            extra.append("several MACs")
        out.append({"backend": "dnsmasq", "uuid": h["uuid"], "mac": str(h["hwaddr"]).lower(), "ip": str(ip),
                    "name": h.get("host") or "", "ours": _ours(h, "descr"), "extra": extra})
    for r in ((d.get("kea") or {}).get("reservations") or []):
        try:
            ip = ipaddress.IPv4Address(r.get("ip_address"))
        except ValueError:
            continue
        if ip in network and r.get("hw_address"):
            out.append({"backend": "kea", "uuid": r["uuid"], "mac": str(r["hw_address"]).lower(), "ip": str(ip),
                        "name": r.get("hostname") or "", "ours": _ours(r), "extra": []})
    return out


def apply(api, backend: str, want: dict, takeover: dict, state: dict) -> dict:
    """Converge UniCLI's DHCP scopes.

    want: {vid: {"interface", "network" (CIDR), "router" (address), "start", "end",
    "reservations"}}
    for every site network that has DHCP; takeover: {vid: {"dnsmasq_ranges",
    "dnsmasq_hosts", "kea_subnets", "kea_reservations"}} objects of the
    router's own to replace; state: what UniCLI did to Kea's general
    settings ({"enabled_by_us", "interfaces"}), returned updated."""
    if backend not in BACKENDS:
        raise OPNsenseError(f"dhcp_server must be one of {', '.join(BACKENDS)}")
    d = read(api)
    nets = iface_nets(api.rows("interfaces/overview/interfacesInfo"))
    state = {"enabled_by_us": bool(state.get("enabled_by_us")), "interfaces": list(state.get("interfaces") or [])}
    if backend == "kea" and d["kea"] is None:
        raise OPNsenseError("Kea is not installed on this router (or its API is not open to UniCLI's key)")
    # 1. the router's own scopes on the networks we serve: refuse, or take over
    gone = {"dnsmasq_ranges": set(), "dnsmasq_hosts": set(), "kea_subnets": set(), "kea_reservations": set()}
    for vid, w in want.items():
        t = takeover.get(vid) or {}
        for k in gone:
            gone[k] |= set(t.get(k) or [])
        wn = ipaddress.IPv4Network(w["network"])
        for sc in scopes(d, nets):
            if sc["ours"]:
                continue
            hit = sc["interface"] == w["interface"]
            if sc["backend"] == "kea" and not hit:
                try:
                    hit = ipaddress.IPv4Network(str(sc.get("subnet")), strict=False).overlaps(wn)
                except ValueError:
                    pass
            if not hit:
                continue
            key = "dnsmasq_ranges" if sc["backend"] == "dnsmasq" else "kea_subnets"
            if sc["uuid"] not in gone[key]:
                raise OPNsenseError(f"{w['interface']} already has a DHCP range UniCLI did not make "
                                    f"({sc['backend']} {sc['start']}-{sc['end']}); remove it, leave dhcp off on "
                                    f"this network, or take it over: unicli dhcp takeover")
    old = "dnsmasq" if backend == "kea" else "kea"

    def drop_gone(which: str) -> bool:
        dirty = False
        paths = {"dnsmasq": (("dnsmasq_hosts", "dnsmasq/settings/delHost/"),
                             ("dnsmasq_ranges", "dnsmasq/settings/delRange/")),
                 "kea": (("kea_reservations", "kea/dhcpv4/delReservation/"),
                         ("kea_subnets", "kea/dhcpv4/delSubnet/"))}[which]
        for key, path in paths:
            for u in sorted(gone[key]):
                api.change(path + u)
                dirty = True
        return dirty

    # 2. save the chosen backend's new state (not applied yet): if the router
    # refuses it, the old server goes on serving as before
    if backend == "kea":
        new_dirty = drop_gone("kea")  # first: a subnet is unique in Kea
        new_dirty |= _kea(api, d, want, state, gone, nets)
    else:
        new_dirty = _dnsmasq(api, d, want, gone["dnsmasq_ranges"], gone["dnsmasq_hosts"])
        new_dirty |= drop_gone("dnsmasq")
    # 3. the other backend: the router's own objects taken over, and ours
    if old == "kea":
        old_dirty = drop_gone("kea")
        if d["kea"] is not None:
            old_dirty |= _kea(api, d, {}, state, gone, nets)
    else:
        old_dirty = drop_gone("dnsmasq")
        old_dirty |= _dnsmasq(api, d, {}, gone["dnsmasq_ranges"], gone["dnsmasq_hosts"])
    # 4. apply: the old server stops serving, then the new one starts
    if old_dirty:
        api.change(f"{old}/service/reconfigure")
    if new_dirty:
        api.change(f"{backend}/service/reconfigure")
    return state


def _dnsmasq(api, d: dict, want: dict, gone_ranges: set, gone_hosts: set) -> bool:
    dm, dirty = d["dnsmasq"], False
    listen = dm["listen"]
    ifs = sorted({w["interface"] for w in want.values()})
    if want and listen and set(ifs) - set(listen):  # empty list: dnsmasq listens everywhere
        api.change("dnsmasq/settings/set", {"dnsmasq": {"interface": ",".join(listen + sorted(set(ifs)
                                                                                     - set(listen)))}})
        dirty = True
    ranges = [r for r in dm["ranges"] if _ours(r) and r["uuid"] not in gone_ranges]
    for vid, w in want.items():
        mine = [r for r in ranges if r["description"] == desc(vid)]
        body = {"range": {"interface": w["interface"], "start_addr": w["start"], "end_addr": w["end"],
                          "domain_type": "range", "description": desc(vid)}}
        if not mine:
            api.change("dnsmasq/settings/addRange", body)
            dirty = True
        elif (mine[0].get("interface"), mine[0].get("start_addr"), mine[0].get("end_addr")) != \
                (w["interface"], w["start"], w["end"]):
            api.change(f"dnsmasq/settings/setRange/{mine[0]['uuid']}", body)
            dirty = True
        for r in mine[1:]:
            api.change(f"dnsmasq/settings/delRange/{r['uuid']}")
            dirty = True
    for r in ranges:
        if r["description"].split()[-1] not in want:
            api.change(f"dnsmasq/settings/delRange/{r['uuid']}")
            dirty = True
    hosts = [h for h in dm["hosts"] if _ours(h, "descr") and h["uuid"] not in gone_hosts]
    have = {(h["descr"], str(h.get("hwaddr") or "").lower(), h.get("ip"), h.get("host") or ""): h for h in hosts}
    wanted = {(desc(vid), r["mac"], r["ip"], r["name"]) for vid, w in want.items() for r in w["reservations"]}
    for k, h in have.items():
        if k not in wanted:
            api.change(f"dnsmasq/settings/delHost/{h['uuid']}")
            dirty = True
    for k in sorted(wanted - set(have)):
        api.change("dnsmasq/settings/addHost", {"host": {"host": k[3], "ip": k[2], "hwaddr": k[1],
                                                          "descr": k[0]}})
        dirty = True
    return dirty


def _kea(api, d: dict, want: dict, state: dict, gone: dict, nets: dict) -> bool:
    kea, dirty = d["kea"], False
    if want:  # Kea must listen on an interface before a subnet there is saved
        dirty |= _kea_general(api, kea, want, state, gone, nets)
    subnets = [s for s in kea["subnets"] if _ours(s) and s["uuid"] not in gone["kea_subnets"]]
    res = [r for r in kea["reservations"] if _ours(r) and r["uuid"] not in gone["kea_reservations"]]
    keep_sub: dict = {}
    for s in subnets:
        vid = s["description"].split()[-1]
        w = want.get(vid)
        if w and s.get("subnet") == w["network"] and not s.get("interface"):
            keep_sub.setdefault(vid, s)
    # reservations first: they refer to their subnet
    wanted_res = {(desc(vid), r["mac"], r["ip"], r["name"]) for vid, w in want.items() for r in w["reservations"]}
    have_res = {}
    for r in res:
        k = (r["description"], str(r.get("hw_address") or "").lower(), r.get("ip_address"), r.get("hostname") or "")
        vid = r["description"].split()[-1]
        if k in wanted_res and vid in keep_sub and k not in have_res:
            have_res[k] = r
        else:
            api.change(f"kea/dhcpv4/delReservation/{r['uuid']}")
            dirty = True
    for s in subnets:
        if keep_sub.get(s["description"].split()[-1]) is not s:
            api.change(f"kea/dhcpv4/delSubnet/{s['uuid']}")
            dirty = True
    uuid = {vid: s["uuid"] for vid, s in keep_sub.items()}
    for vid, w in want.items():
        body = {"subnet4": {"subnet": w["network"], "pools": f"{w['start']}-{w['end']}",
                            "option_data_autocollect": "0", "ping_check": "1",
                            "option_data": {"routers": w["router"], "domain_name_servers": w["router"]},
                            "description": desc(vid)}}
        if vid not in uuid:
            r = api.change("kea/dhcpv4/addSubnet", body)
            uuid[vid] = r.get("uuid") or next(
                s["uuid"] for s in api.rows("kea/dhcpv4/searchSubnet") if s.get("description") == desc(vid))
            dirty = True
        elif _pool(keep_sub[vid].get("pools")) != (w["start"], w["end"]) or \
                _kea_options(api, uuid[vid]) != (w["router"], w["router"], "1"):
            api.change(f"kea/dhcpv4/setSubnet/{uuid[vid]}", body)
            dirty = True
    for k in sorted(wanted_res - set(have_res)):
        vid = k[0].split()[-1]
        api.change("kea/dhcpv4/addReservation", {"reservation": {
            "subnet": uuid[vid], "ip_address": k[2], "hw_address": k[1], "hostname": k[3], "description": k[0]}})
        dirty = True
    if not want:
        dirty |= _kea_general(api, kea, want, state, gone, nets)
    return dirty


def _kea_options(api, uuid: str) -> tuple:
    """(routers, dns, ping_check) of a Kea subnet."""
    s = api.call(f"kea/dhcpv4/getSubnet/{uuid}").get("subnet4") or {}
    od = s.get("option_data") or {}

    def val(v):
        if isinstance(v, dict):  # a list field: the selected options
            return ",".join(k for k, x in v.items() if isinstance(x, dict) and str(x.get("selected")) == "1" and k)
        return str(v or "")
    return val(od.get("routers")), val(od.get("domain_name_servers")), str(s.get("ping_check") or "0")


def _kea_general(api, kea: dict, want: dict, state: dict, gone: dict, nets: dict) -> bool:
    """Kea enabled, and listening on the interfaces UniCLI serves (and on
    those it added only while it serves them)."""
    ifs = {w["interface"] for w in want.values()}
    others = {kea_interface(s, nets) for s in kea["subnets"]
              if not _ours(s) and s["uuid"] not in gone["kea_subnets"]}
    sel = set(kea["interfaces"])
    added = set(state["interfaces"])
    new_sel = (sel - (added - ifs - others)) | ifs
    state["interfaces"] = sorted((added & new_sel) | (ifs - sel))
    enable = kea["enabled"]
    if want and not kea["enabled"]:
        enable, state["enabled_by_us"] = True, True
    elif not want and kea["enabled"] and state["enabled_by_us"] and not others:
        enable, state["enabled_by_us"] = False, False
    if new_sel != sel or enable != kea["enabled"]:
        api.change("kea/dhcpv4/set", {"dhcpv4": {"general": {"enabled": "1" if enable else "0",
                                                            "interfaces": ",".join(sorted(new_sel))}}})
        return True
    return False


# ----------------------------------------------------------------------
# leases and activity (read on demand, not polled)
# ----------------------------------------------------------------------
LEASES = {"dnsmasq": "dnsmasq/leases/search", "kea": "kea/leases4/search"}
LOGS = {"dnsmasq": "diagnostics/log/core/dnsmasq", "kea": "diagnostics/log/core/kea"}

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
_MAC = r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
_DM_LINE = re.compile(r"^(?:\d+\s+)?DHCP([A-Z]+)\(([^)]*)\)\s*(.*)$")
_KEA_EVENTS = {"DHCP4_LEASE_OFFER": "offer", "DHCP4_LEASE_ADVERT": "offer", "DHCP4_LEASE_ALLOC": "ack",
               "DHCP4_LEASE_REUSE": "ack", "DHCP4_INIT_REBOOT": "request", "DHCP4_RELEASE": "release",
               "DHCP4_RELEASE_DELETED": "release", "DHCP4_RELEASE_EXPIRED": "release",
               "DHCP4_DECLINE_LEASE": "decline", "DHCP4_PACKET_NAK_0001": "nak", "DHCP4_PACKET_NAK_0002": "nak",
               "DHCP4_PACKET_NAK_0003": "nak", "DHCP4_PACKET_NAK_0004": "nak", "DHCP4_NO_LEASE_INIT_REBOOT": "nak",
               "DHCP4_LEASE_ALLOC_FAIL": "no lease", "DHCP4_PACKET_DROP_0001": "dropped"}


def lease_rows(backend: str, rows: list[dict]) -> list[dict]:
    """leases/search rows (dnsmasq or Kea: same fields) -> IPv4 leases."""
    out = []
    for r in rows:
        ip = str(r.get("address") or "")
        if not re.fullmatch(_IP, ip):
            continue
        try:
            exp = int(float(r.get("expire") or 0)) or None
        except (TypeError, ValueError):
            exp = None
        state = str(r.get("state", "0"))
        out.append({"backend": backend, "ip": ip, "mac": str(r.get("hwaddr") or "").lower() or None,
                    "hostname": "" if r.get("hostname") in (None, "*") else r["hostname"], "expire": exp, "interface": r.get("if_name") or None,
                    "fixed": r.get("lease_type") == "static" or bool(r.get("is_reserved") not in (None, "", "[]", [])),
                    "active": state in ("0", ""), "client_id": r.get("client_id") or "",
                    "vendor": None if str(r.get("mac_info") or "").startswith("IEEE Registration")
                    else (r.get("mac_info") or None)})
    return out


def parse_log(backend: str, row: dict) -> dict | None:
    """One log row (diagnostics/log/core/...) -> a DHCP event, or None.
    {event (discover, offer, request, ack, nak, release, decline, inform,
    ...), ip, mac, hostname, interface, detail, when (the router's text)}"""
    line = str(row.get("line") or "").strip()
    ev = {"backend": backend, "when": row.get("timestamp"), "ip": None, "mac": None, "hostname": "",
          "interface": None, "detail": ""}
    if backend == "dnsmasq":
        if not str(row.get("process_name") or "").startswith("dnsmasq-dhcp"):
            return None
        m = _DM_LINE.match(line)
        if not m:
            return None
        ev["event"], ev["interface"] = m.group(1).lower(), m.group(2) or None
        extra = []
        for t in m.group(3).split():
            if ev["ip"] is None and re.fullmatch(_IP, t):
                ev["ip"] = t
            elif ev["mac"] is None and re.fullmatch(_MAC, t.lower()):
                ev["mac"] = t.lower()
            else:
                extra.append(t)
        if ev["event"] in ("ack", "request", "offer", "inform") and len(extra) == 1:
            ev["hostname"] = extra[0]
        else:
            ev["detail"] = " ".join(extra)
        return ev
    if not str(row.get("process_name") or "").startswith("kea-dhcp4"):
        return None
    m = re.search(r"\b(DHCP4_[A-Z0-9_]+)\b", line)
    if not m or m.group(1) not in _KEA_EVENTS:
        return None
    ev["event"] = _KEA_EVENTS[m.group(1)]
    mm = re.search(rf"hwtype=\d+ ({_MAC})", line, re.I)
    ev["mac"] = mm.group(1).lower() if mm else None
    mm = re.search(rf"(?:lease|address) ({_IP})", line)
    ev["ip"] = mm.group(1) if mm else None
    mm = re.search(r"for (\d+) seconds", line)
    ev["detail"] = f"lease {mm.group(1)} s" if mm else ""
    return ev
