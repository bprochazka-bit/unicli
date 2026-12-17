"""UniFi access points: their configuration model and its rendering into
system.cfg.

An access point's configuration is small; its SSIDs come mainly from the
site networks (unicli/networks.py), each on its network's VLAN::

    {"name": "ap-hall",
     "led": true,
     "network": {"mode": "dhcp"},                 # as for switches (devcfg)
     "ntp": ["0.ubnt.pool.ntp.org"],
     "syslog": {"host": "", "port": 514},
     "radios": {"2g": {"channel": "auto", "power": "auto", "width": "auto"},
                "5g": {"channel": 36, "power": 20, "width": 80}},   # dBm, MHz
     "ssids": [...],                              # extra SSIDs for this AP only
     "site_networks": false}                      # or true, or [VLAN ids] to serve (unicli serve)

Extra SSIDs are {"name", "passphrase", "vlan", "bands", "hidden",
"security", "isolation"}; vlan 1 (the default) is untagged.  security is
wpa2 (default), wpa2/wpa3 (transition: WPA3 clients use SAE, others WPA2)
or wpa3; or, with "radius": PROFILE and no passphrase, wpa2-enterprise,
wpa2/wpa3-enterprise or wpa3-enterprise (see unicli/radius.py; radius_vlan
off/optional/required lets the server assign the client's VLAN).  "mac_auth":
true, with "radius", has the AP check each client's MAC with the server
first (hostapd macaddr_acl=2), on WPA-Personal SSIDs too.
isolation keeps the SSID's clients from reaching each other through the AP.
Channel width "auto" keeps the model's factory setting (U6-Pro: 20 MHz
on 2.4 GHz, 40 MHz on 5 GHz); the firmware runs HE (Wi-Fi 6) modes at
the given width on 11ax radios.  They suit a lab AP or an untagged SSID, which
the site networks (VLAN 2 and up) cannot express.

The firmware (ubntconf) builds everything from system.cfg: VAPs from
wireless.N (parent = radio), hostapd from aaa.N, tagged SSIDs from an
eth0.VID VLAN device bridged with the VAP in br0.VID.  Management stays
on br0, untagged.
"""

from __future__ import annotations

import copy
import hashlib
import ipaddress
import re

from ... import radius
from ...devcfg import ConfigError, _validate_network

BANDS = ("2g", "5g")
SECURITY = ("wpa2", "wpa2/wpa3", "wpa3") + radius.ENTERPRISE
WIDTHS = {"2g": (20, 40), "5g": (20, 40, 80, 160)}
_MODE = {"2g": "11nght{}", "5g": "11naht{}"}  # system.cfg radio.N.ieee_mode
RADIO_BAND = {"ng": "2g", "na": "5g", "6e": "6g"}
MAX_SSIDS_PER_RADIO = 8
POWER_RANGE = (1, 30)

# Multicast group of UniFi's AP-to-AP protocol (as UniFi Network sets it).
PEER_MCAST = "233.89.188.1"

AP_KEYS = {"name", "led", "network", "ntp", "syslog", "radios", "ssids", "site_networks", "mesh", "mesh_parent"}

# Factory keys rebuilt by render_ap_cfg; the rest of the factory config
# (radio tuning per model, services) is kept.
_REBUILT = ("mgmt.is_default", "users.", "aaa.", "wireless.", "bridge.", "vlan.", "netconf.",
            "connectivity.", "mesh.", "unifi.", "ntpclient.", "syslog.remote.", "resolv.", "sshd.", "dhcpc.", "route.")
_RADIO_OWN = re.compile(r"^radio\.\d+\.(mode|devname|channel|txpower|txpower_mode|status|ieee_mode|virtual\.)")


def default_config(name: str) -> dict:
    return {"name": name or "ap", "led": True, "network": {"mode": "dhcp"},
            "ntp": ["0.ubnt.pool.ntp.org"], "syslog": {"host": "", "port": 514},
            "radios": {b: {"channel": "auto", "power": "auto", "width": "auto"} for b in BANDS}, "ssids": [],
            "site_networks": False}


def validate(cfg: dict) -> dict:
    if not isinstance(cfg, dict):
        raise ConfigError("access point configuration must be an object")
    unknown = set(cfg) - AP_KEYS
    if unknown:
        raise ConfigError(f"access points have no setting {', '.join(sorted(unknown))} "
                          f"(settings: {', '.join(sorted(AP_KEYS))})")
    out = default_config("")
    out.update(copy.deepcopy(cfg))
    name = str(out.get("name") or "")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", name):
        raise ConfigError("name may contain letters, digits, '.', '_' and '-' only")
    out["name"] = name
    out["led"] = bool(out["led"])
    _validate_network(out)
    ntp = out.get("ntp") or []
    if isinstance(ntp, str):
        ntp = [s for s in ntp.split(",") if s]
    if any(not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", str(s)) for s in ntp):
        raise ConfigError("ntp: host names or addresses only")
    out["ntp"] = [str(s) for s in ntp]
    sl = out.get("syslog") or {}
    host = str(sl.get("host") or "")
    if host and not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}", host):
        raise ConfigError("syslog.host: a host name or address")
    out["syslog"] = {"host": host, "port": int(sl.get("port") or 514)}

    radios = out.get("radios") or {}
    if not isinstance(radios, dict) or set(radios) - set(BANDS):
        raise ConfigError(f"radios are {', '.join(BANDS)}")
    rout = {}
    for b in BANDS:
        r = {"channel": "auto", "power": "auto", "width": "auto", **(radios.get(b) or {})}
        if set(r) - {"channel", "power", "width"}:
            raise ConfigError(f"radios.{b}: settings are channel, power and width")
        w = r["width"]
        if w not in (None, "auto"):
            try:
                w = int(w)
            except (TypeError, ValueError):
                raise ConfigError(f"radios.{b}.width: 'auto' or MHz") from None
            if w not in WIDTHS[b]:
                raise ConfigError(f"radios.{b}.width: one of auto, {', '.join(map(str, WIDTHS[b]))}")
        else:
            w = "auto"
        ch = r["channel"]
        if ch not in (None, "auto", 0, "0"):
            try:
                ch = int(ch)
            except (TypeError, ValueError):
                raise ConfigError(f"radios.{b}.channel: 'auto' or a channel number") from None
            ok = 1 <= ch <= 14 if b == "2g" else 32 <= ch <= 177
            if not ok:
                raise ConfigError(f"radios.{b}.channel: {ch} is not a {b} channel")
        else:
            ch = "auto"
        pw = r["power"]
        if pw not in (None, "auto"):
            try:
                pw = int(pw)
            except (TypeError, ValueError):
                raise ConfigError(f"radios.{b}.power: 'auto' or dBm") from None
            if not POWER_RANGE[0] <= pw <= POWER_RANGE[1]:
                raise ConfigError(f"radios.{b}.power: {POWER_RANGE[0]}-{POWER_RANGE[1]} dBm")
        else:
            pw = "auto"
        rout[b] = {"channel": ch, "power": pw, "width": w}
    out["radios"] = rout

    ssids, seen = [], set()
    for s in out.get("ssids") or []:
        ssids.append(validate_ssid(s, "ssids"))
        if ssids[-1]["name"] in seen:
            raise ConfigError(f"SSID {ssids[-1]['name']!r} is listed twice")
        seen.add(ssids[-1]["name"])
    out["ssids"] = ssids
    sn = out.get("site_networks", False)   # serve site networks only when told to (unicli serve)
    if isinstance(sn, list):
        try:
            sn = sorted({int(v) for v in sn})
        except (TypeError, ValueError):
            raise ConfigError("site_networks: true, false or a list of VLAN ids") from None
    elif not isinstance(sn, bool):
        raise ConfigError("site_networks: true, false or a list of VLAN ids")
    out["site_networks"] = sn
    if not isinstance(out.get("mesh", True), bool):
        raise ConfigError("mesh: true (take part in the site's wireless mesh) or false")
    out["mesh"] = out.get("mesh", True)
    mp = out.get("mesh_parent")
    if mp is not None:
        if not isinstance(mp, str) or not re.match(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$", mp):
            raise ConfigError("mesh_parent: the preferred parent access point's MAC, or null")
        out["mesh_parent"] = mp.lower()
    return out


def serves(cfg: dict, vid) -> bool:
    sn = cfg.get("site_networks", False)
    return sn if isinstance(sn, bool) else int(vid) in sn


def validate_ssid(s: dict, where: str) -> dict:
    keys = {"name", "passphrase", "vlan", "bands", "hidden", "security", "isolation", "radius", "radius_vlan",
            "mac_auth"}
    if not isinstance(s, dict) or set(s) - keys:
        raise ConfigError(f"{where}: an SSID is {{{', '.join(sorted(keys))}}}")
    sec = s.get("security") or "wpa2"
    if sec not in SECURITY:
        raise ConfigError(f"SSID {s.get('name')}: security is one of {', '.join(SECURITY)}")
    name = str(s.get("name") or "")
    if not 1 <= len(name.encode()) <= 32 or any(c in name for c in "\n\r\t\"\\="):
        raise ConfigError(f"{where}: SSID name must be 1-32 bytes, without quotes, '=' or '\\'")
    prof, rv = radius.check_ssid(s, name, None, ConfigError)
    pw = s.get("passphrase")
    if sec in radius.ENTERPRISE:
        pw = None
    elif not isinstance(pw, str) or not 8 <= len(pw) <= 63 or not pw.isprintable() or not pw.isascii():
        raise ConfigError(f"SSID {name}: passphrase must be 8-63 printable ASCII characters")
    try:
        vlan = int(s.get("vlan") or 1)
    except (TypeError, ValueError):
        raise ConfigError(f"SSID {name}: vlan must be a number") from None
    if not 1 <= vlan <= 4094:
        raise ConfigError(f"SSID {name}: vlan {vlan} out of range 1-4094")
    bands = s.get("bands") or list(BANDS)
    if isinstance(bands, str):
        bands = [b.strip() for b in bands.split(",") if b.strip()]
    if not bands or any(b not in BANDS for b in bands):
        raise ConfigError(f"SSID {name}: bands are {', '.join(BANDS)}")
    out = {"name": name, "passphrase": pw, "vlan": vlan, "bands": sorted(set(bands)),
           "hidden": bool(s.get("hidden")), "security": sec, "isolation": bool(s.get("isolation"))}
    if prof:
        out.update(radius=prof, radius_vlan=rv)
    if s.get("mac_auth"):
        out["mac_auth"] = True
    return out


def _enterprise(n: int, s: dict, nas_id: str) -> list[str]:
    """aaa.N lines of a WPA-Enterprise SSID: 802.1X against the profile's
    RADIUS servers.  WPA3-Enterprise is EAP with SHA-256 key management
    and required management frame protection; transition mode offers both
    with PMF optional."""
    sec, srv = s["security"], s.get("servers")
    if not srv or not srv.get("auth"):
        raise ConfigError(f"SSID {s['name']}: RADIUS profile {s.get('radius')!r} not found")
    out = []
    if sec == "wpa2-enterprise":
        out += [f"aaa.{n}.wpa.key.1.mgmt=WPA-EAP", f"aaa.{n}.wpa3.support=disabled"]
    elif sec == "wpa2/wpa3-enterprise":
        out += [f"aaa.{n}.wpa.key.1.mgmt=WPA-EAP", f"aaa.{n}.wpa.key.2.mgmt=WPA-EAP-SHA256",
                f"aaa.{n}.wpa3.support=enabled", f"aaa.{n}.wpa3.transition=enabled",
                f"aaa.{n}.pmf.status=enabled", f"aaa.{n}.pmf.mode=1"]
    else:
        # the firmware writes the 802.1X and RADIUS lines only when key 1 is
        # WPA-EAP; with transition off and PMF required it then offers
        # WPA-EAP-SHA256 alone (WPA-EAP-SHA256 as key 1: no 802.1X at all)
        out += [f"aaa.{n}.wpa.key.1.mgmt=WPA-EAP", f"aaa.{n}.wpa.key.2.mgmt=WPA-EAP-SHA256",
                f"aaa.{n}.wpa3.support=enabled", f"aaa.{n}.wpa3.transition=disabled",
                f"aaa.{n}.pmf.status=enabled", f"aaa.{n}.pmf.mode=2"]
    return out + _radius_servers(n, s, nas_id)


def _radius_servers(n: int, s: dict, nas_id: str) -> list[str]:
    """aaa.N lines for the SSID's RADIUS servers (802.1X and/or MAC
    authentication), the RADIUS-assigned VLAN mode and MAC authentication."""
    srv = s.get("servers")
    if not srv or not srv.get("auth"):
        raise ConfigError(f"SSID {s['name']}: RADIUS profile {s.get('radius')!r} not found")
    out = []
    for kind in ("auth", "acct"):
        for m, x in enumerate(srv.get(kind) or [], 1):
            out += [f"aaa.{n}.radius.{kind}.{m}.status=enabled", f"aaa.{n}.radius.{kind}.{m}.ip={x['ip']}",
                    f"aaa.{n}.radius.{kind}.{m}.port={x['port']}", f"aaa.{n}.radius.{kind}.{m}.secret={x['secret']}"]
    out.append(f"aaa.{n}.dynamic_vlan={RADIUS_VLAN_MODE[s.get('radius_vlan') or 'off']}")
    if s.get("mac_auth"):
        # hostapd macaddr_acl=2: every client's MAC is checked with the RADIUS
        # server (user name and password: the MAC, aabbccddeeff) before it
        # may associate; the answer can carry a VLAN
        out.append(f"aaa.{n}.radius.macacl.status=enabled")
    if nas_id:
        out.append(f"aaa.{n}.nas_identifier={nas_id}")
    return out


RADIUS_VLAN_MODE = {"off": 0, "optional": 1, "required": 2}  # hostapd dynamic_vlan


def radios_of(raw: dict, baseline: str | None) -> list[dict]:
    """The AP's radios: [{"index": N in radio.N, "phy": "wifi0", "band": "2g"}].
    Bands come from the inform radio_table, indexes from the factory config."""
    band = {r.get("name"): RADIO_BAND.get(r.get("radio")) for r in raw.get("radio_table") or []}
    out = []
    for line in (baseline or "").splitlines():
        m = re.match(r"^radio\.(\d+)\.phyname=(\S+)$", line.strip())
        if m and band.get(m.group(2)):
            out.append({"index": int(m.group(1)), "phy": m.group(2), "band": band[m.group(2)]})
    return sorted(out, key=lambda r: r["index"])


def render(cfg: dict, baseline: str, radios: list[dict], ssids: list[dict],
           ssh_user: str, ssh_hash: str, mesh: dict | None = None,
           peer_key: str | None = None) -> str:
    """system.cfg for an access point.  ssids: every SSID to serve (site
    networks and the AP's own), validated, with "vlan"; enterprise ones
    also with "servers", their RADIUS profile ({auth, acct}).

    mesh: the site's wireless mesh ({essid, psk}), if this AP takes part.
    On its 5 GHz radio the AP then offers a hidden backhaul ("vwire",
    usage downlink, WPA2-PSK with the site key) and keeps a station
    ("vport", usage uplink) that the firmware's uplink-monitor uses when
    the Ethernet link is down: it joins another AP's backhaul with the
    mesh.* keys (UniFi's meshv3). As the factory configuration and
    UniFi Network's own leaf configurations have it.

    peer_key: the site's key (32 hex digits) for UniFi's AP-to-AP
    multicast protocol (unifi.key / unifi.mcip). wevent, which reports
    roaming and mesh events, needs both: without them it exits and init
    respawns it every second."""
    lines = []
    factory_mode = {}
    for line in baseline.splitlines():
        m = re.match(r"^radio\.(\d+)\.ieee_mode=(\S+)$", line.strip())
        if m:
            factory_mode[int(m.group(1))] = m.group(2)
    for line in baseline.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith(_REBUILT) or _RADIO_OWN.match(line):
            continue
        lines.append(line)

    out = lines + [
        "users.status=enabled", "users.1.status=enabled", f"users.1.name={ssh_user}",
        f"users.1.password={ssh_hash}",
        "sshd.status=enabled", "sshd.auth.passwd=enabled",
        "resolv.status=enabled", "resolv.host.1.status=enabled", f"resolv.host.1.name={cfg['name']}",
    ]
    if peer_key:
        if not re.fullmatch(r"[0-9a-f]{32}", peer_key):
            raise ConfigError("the AP peer key must be 32 hex digits")
        out += [f"unifi.key={peer_key}", f"unifi.mcip={PEER_MCAST}"]
    ntp = cfg.get("ntp") or []
    out.append(f"ntpclient.status={'enabled' if ntp else 'disabled'}")
    for i, server in enumerate(ntp, 1):
        out += [f"ntpclient.{i}.status=enabled", f"ntpclient.{i}.server={server}"]
    sl = cfg.get("syslog") or {}
    if sl.get("host"):
        out += ["syslog.remote.status=enabled", f"syslog.remote.ip={sl['host']}",
                f"syslog.remote.port={int(sl.get('port') or 514)}"]
    else:
        out.append("syslog.remote.status=disabled")

    # VAPs: athN numbered in radio order, then SSID order
    vaps = []  # (devname, radio, ssid)
    for r in radios:
        here = [s for s in ssids if r["band"] in s["bands"]]
        if len(here) > MAX_SSIDS_PER_RADIO:
            raise ConfigError(f"{len(here)} SSIDs on the {r['band']} radio; at most {MAX_SSIDS_PER_RADIO}")
        for s in here:
            vaps.append((f"ath{len(vaps)}", r, s))
    mradio = next((r for r in radios if r["band"] == "5g"), None) if mesh else None
    mesh_down = mesh_sta = None
    if mradio:
        if sum(1 for v in vaps if v[1] is mradio) + 1 > MAX_SSIDS_PER_RADIO:
            raise ConfigError(f"the mesh backhaul needs one of the {MAX_SSIDS_PER_RADIO} SSIDs of the 5g radio")
        mesh_down, mesh_sta = f"vwireap{len(vaps)}", f"vwiresta{len(vaps) + 1}"

    # radios: AP mode; the first VAP is the radio's main device
    for r in radios:
        i = r["index"]
        rc = (cfg.get("radios") or {}).get(r["band"]) or {}
        mine = [v[0] for v in vaps if v[1] is r]
        if r is mradio:
            mine.append(mesh_down)
        ch = rc.get("channel", "auto")
        pw = rc.get("power", "auto")
        w = rc.get("width", "auto")
        mode = factory_mode.get(i) if w == "auto" else _MODE[r["band"]].format(w)
        out += [f"radio.{i}.status={'enabled' if mine else 'disabled'}", f"radio.{i}.mode=master",
                f"radio.{i}.channel={0 if ch == 'auto' else int(ch)}"]
        if mode:
            out.append(f"radio.{i}.ieee_mode={mode}")
        if mine:
            # the first VAP is the radio's own device, the others "virtual"
            out.append(f"radio.{i}.devname={mine[0]}")
            for m, dev in enumerate(mine[1:], 1):
                out += [f"radio.{i}.virtual.{m}.status=enabled", f"radio.{i}.virtual.{m}.devname={dev}",
                        f"radio.{i}.virtual.{m}.mode=master"]
            if r is mradio:   # the uplink station: always a virtual device
                m = len(mine)
                out += [f"radio.{i}.virtual.{m}.status=enabled", f"radio.{i}.virtual.{m}.devname={mesh_sta}",
                        f"radio.{i}.virtual.{m}.mode=managed"]
        if pw == "auto":
            out += [f"radio.{i}.txpower_mode=auto", f"radio.{i}.txpower=auto"]
        else:
            out += [f"radio.{i}.txpower_mode=custom", f"radio.{i}.txpower={int(pw)}"]

    out.append(f"wireless.status={'enabled' if vaps or mradio else 'disabled'}")
    out.append(f"aaa.status={'enabled' if vaps or mradio else 'disabled'}")
    for n, (dev, r, s) in enumerate(vaps, 1):
        br = "br0" if s["vlan"] == 1 else f"br0.{s['vlan']}"
        out += [
            f"wireless.{n}.mode=master", f"wireless.{n}.devname={dev}", f"wireless.{n}.status=enabled",
            f"wireless.{n}.authmode=1",
            f"wireless.{n}.l2_isolation={'enabled' if s.get('isolation') else 'disabled'}", f"wireless.{n}.is_guest=false",
            f"wireless.{n}.security=none", f"wireless.{n}.addmtikie=disabled", f"wireless.{n}.ssid={s['name']}",
            f"wireless.{n}.hide_ssid={'true' if s['hidden'] else 'false'}",
            f"wireless.{n}.mac_acl.status=enabled", f"wireless.{n}.mac_acl.policy=deny",
            f"wireless.{n}.wmm=enabled", f"wireless.{n}.uapsd=disabled", f"wireless.{n}.parent={r['phy']}",
            f"wireless.{n}.usage=user", f"wireless.{n}.wds=disabled", f"wireless.{n}.autowds=disabled",
            f"wireless.{n}.vport=disabled", f"wireless.{n}.vwire=disabled",
            f"wireless.{n}.schedule_enabled=disabled", f"wireless.{n}.bga_filter=disabled",
            f"aaa.{n}.br.devname={br}", f"aaa.{n}.devname={dev}", f"aaa.{n}.driver=madwifi",
            f"aaa.{n}.ssid={s['name']}", f"aaa.{n}.status=enabled", f"aaa.{n}.verbose=2",
            f"aaa.{n}.wpa=2", f"aaa.{n}.eapol_version=2", f"aaa.{n}.wpa.group_rekey=0",
            f"aaa.{n}.wpa.1.pairwise=CCMP",
        ]
        # WPA3 (SAE) needs protected management frames: optional in
        # transition mode, required in WPA3-only mode
        sec = s.get("security", "wpa2")
        if sec in radius.ENTERPRISE:
            out += _enterprise(n, s, cfg.get("name") or "")
        elif sec == "wpa2":
            out.append(f"aaa.{n}.wpa.psk={s['passphrase']}")
            out += [f"aaa.{n}.wpa.key.1.mgmt=WPA-PSK", f"aaa.{n}.wpa3.support=disabled"]
        else:
            only = sec == "wpa3"
            out += [f"aaa.{n}.wpa.psk={s['passphrase']}", f"aaa.{n}.wpa.key.1.mgmt={'SAE' if only else 'WPA-PSK'}", f"aaa.{n}.wpa3.support=enabled",
                    f"aaa.{n}.wpa3.transition={'disabled' if only else 'enabled'}",
                    f"aaa.{n}.pmf.status=enabled", f"aaa.{n}.pmf.mode={2 if only else 1}"]
        if s.get("mac_auth") and sec not in radius.ENTERPRISE:
            out += _radius_servers(n, s, cfg.get("name") or "")

    if mradio:
        n = len(vaps) + 1
        for k, (dev, mode, usage) in enumerate(((mesh_down, "master", "downlink"), (mesh_sta, "managed", "uplink"))):
            w = n + k
            out += [
                f"wireless.{w}.mode={mode}", f"wireless.{w}.devname={dev}", f"wireless.{w}.status=enabled",
                f"wireless.{w}.authmode=1", f"wireless.{w}.l2_isolation=disabled", f"wireless.{w}.is_guest=false",
                f"wireless.{w}.security=none", f"wireless.{w}.addmtikie=disabled", f"wireless.{w}.ssid={mesh['essid']}",
                f"wireless.{w}.hide_ssid=true", f"wireless.{w}.mac_acl.status=enabled",
                f"wireless.{w}.mac_acl.policy=deny", f"wireless.{w}.wmm=enabled", f"wireless.{w}.uapsd=disabled",
                f"wireless.{w}.parent={mradio['phy']}", f"wireless.{w}.usage={usage}", f"wireless.{w}.wds=enabled",
                f"wireless.{w}.autowds=disabled", f"wireless.{w}.vport={'enabled' if usage == 'uplink' else 'disabled'}",
                f"wireless.{w}.vwire={'enabled' if usage == 'downlink' else 'disabled'}",
                f"wireless.{w}.schedule_enabled=disabled", f"wireless.{w}.bga_filter=disabled",
            ]
        out += [f"aaa.{n}.br.devname=br0", f"aaa.{n}.devname={mesh_down}", f"aaa.{n}.driver=madwifi",
                f"aaa.{n}.ssid={mesh['essid']}", f"aaa.{n}.status=enabled", f"aaa.{n}.verbose=2",
                f"aaa.{n}.wpa=2", f"aaa.{n}.eapol_version=2", f"aaa.{n}.wpa.group_rekey=0",
                f"aaa.{n}.wpa.1.pairwise=CCMP", f"aaa.{n}.wpa.psk={mesh['psk']}",
                f"aaa.{n}.wpa.key.1.mgmt=WPA-PSK", f"aaa.{n}.wpa3.support=disabled", f"aaa.{n}.hide_ssid=true"]

    # bridges: br0 (management, untagged SSIDs) and br0.VID per tagged VLAN.
    # Meshing, the mesh devices carry every tagged VLAN of the mesh (a
    # parent passes on what its children serve): a VLAN device on each, in
    # br0.VID like eth0.VID, since tagged frames go to those, not to br0
    mesh_vids = sorted({int(v) for v in (mesh or {}).get("vlans") or ()} - {0, 1}) if mradio else []
    vids = sorted({s["vlan"] for _, _, s in vaps if s["vlan"] != 1} | set(mesh_vids))
    out += ["bridge.status=enabled", "bridge.1.devname=br0", "bridge.1.fd=1", "bridge.1.stp.status=disabled",
            "bridge.1.port.1.devname=eth0"]
    k = 1
    for dev in [d for d, _, s in vaps if s["vlan"] == 1] + ([mesh_down, mesh_sta] if mradio else []):
        k += 1
        out.append(f"bridge.1.port.{k}.devname={dev}")
    out.append(f"vlan.status={'enabled' if vids else 'disabled'}")
    vl = 0
    for b, vid in enumerate(vids, 2):
        trunks = ["eth0"] + ([mesh_down, mesh_sta] if vid in mesh_vids else [])
        for t in trunks:
            vl += 1
            out += [f"vlan.{vl}.status=enabled", f"vlan.{vl}.devname={t}", f"vlan.{vl}.id={vid}"]
        out += [f"bridge.{b}.devname=br0.{vid}", f"bridge.{b}.fd=1", f"bridge.{b}.stp.status=disabled"]
        ports = [f"{t}.{vid}" for t in trunks] + [dev for dev, _, s in vaps if s["vlan"] == vid]
        for k, dev in enumerate(ports, 1):
            out.append(f"bridge.{b}.port.{k}.devname={dev}")

    # interfaces: management address on br0
    net = cfg.get("network") or {"mode": "dhcp"}
    out += ["netconf.status=enabled", "netconf.1.status=enabled", "netconf.1.devname=br0",
            "netconf.1.autoip.status=disabled", "netconf.1.up=enabled"]
    if net.get("mode") == "static":
        iface = ipaddress.IPv4Interface(net["ip"])
        out += [f"netconf.1.ip={iface.ip}", f"netconf.1.netmask={iface.netmask}",
                "dhcpc.status=disabled", "dhcpc.1.status=disabled", "dhcpc.1.devname=br0",
                "route.status=enabled", "route.1.status=enabled", "route.1.devname=br0",
                "route.1.ip=0.0.0.0", "route.1.netmask=0", f"route.1.gateway={net['gateway']}"]
        for i, d in enumerate(net.get("dns") or [], 1):
            out += [f"resolv.nameserver.{i}.status=enabled", f"resolv.nameserver.{i}.ip={d}"]
    else:
        out += ["netconf.1.ip=0.0.0.0", "dhcpc.status=enabled", "dhcpc.1.status=enabled",
                "dhcpc.1.devname=br0", "route.status=enabled", "route.1.status=enabled",
                "route.1.devname=br0", "route.1.ip=224.0.0.0", "route.1.netmask=3"]
    ifs = (["eth0"] + [f"eth0.{v}" for v in vids] + [f"{d}.{v}" for v in mesh_vids for d in (mesh_down, mesh_sta)]
           + [f"br0.{v}" for v in vids])
    for n, dev in enumerate(ifs, 2):
        out += [f"netconf.{n}.status=enabled", f"netconf.{n}.devname={dev}", f"netconf.{n}.ip=0.0.0.0",
                f"netconf.{n}.autoip.status=disabled", f"netconf.{n}.promisc=enabled", f"netconf.{n}.up=enabled"]
    devs = [d for d, _, _ in vaps] + ([mesh_down, mesh_sta] if mradio else [])
    for n, dev in enumerate(devs, len(ifs) + 2):
        out += [f"netconf.{n}.status=enabled", f"netconf.{n}.devname={dev}", f"netconf.{n}.ip=0.0.0.0",
                f"netconf.{n}.autoip.status=disabled", f"netconf.{n}.promisc=enabled", f"netconf.{n}.up=disabled"]

    out += ["connectivity.status=enabled", "connectivity.uplink_eth=eth0", "connectivity.uplink_bridge=br0"]
    if mradio:
        out += [f"connectivity.uplink_wds={mesh_sta}",
                "mesh.status=enabled", "mesh.version=3", f"mesh.essid={mesh['essid']}", f"mesh.psk={mesh['psk']}"]
        if cfg.get("mesh_parent"):
            # preferred parent: tried first; any other parent still serves when it is gone
            out.append(f"mesh.serial1={cfg['mesh_parent']}")
    return "\n".join(out) + "\n"


def cfg_version(system_cfg: str, cfg: dict) -> str:
    h = hashlib.sha256(system_cfg.encode())
    h.update(b"led=%d" % bool(cfg.get("led", True)))
    return h.hexdigest()[:16]
