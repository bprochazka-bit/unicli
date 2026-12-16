"""What UniCLI sends an Omada AP it adopts as its controller: the
SYSTEM_NEGOTIATION keys and the full configuration (first SET_REQUEST),
built from the site networks and RADIUS profiles.

Shapes and defaults follow TP-Link's controller (Omada Network Application
6.4.0.53) for an AP with the EAP670's components (ssid 2.16, userAcnt 1.0):
RADIUS servers go inline in each SSID (no radiusProfile component), and
the device account uses the MD5 form. Values TP-Link's code does not pin
down are kept to what the controller always sends, or left out.

Security mapping (site network SSID -> SsidC):

    wpa2                 WPA-Personal  pskVer 2, AES, PMF off
    wpa2/wpa3            WPA-Personal  pskVer 4 (WPA2/WPA3-SAE), AES, PMF capable
    wpa2-enterprise      WPA-Enterprise wpaVer 2, AES, PMF off
    wpa2/wpa3-enterprise WPA-Enterprise wpaVer 4, AES, PMF capable
    wpa3-enterprise      WPA-Enterprise wpaVer 4, CCMP-128, PMF required (WPA3-only)

wpa3 (SAE only) has no setting in this firmware and is refused.
radius_vlan optional -> dyVlanMode 1 (the client lands on the SSID's VLAN
when the server names none); required cannot be expressed and is refused.
mac_auth -> RADIUS MAC authentication against the SSID's profile.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any

from ...errors import APIError
from . import ecsp

PORTAL_HTTP_PORT, PORTAL_HTTPS_PORT = 8088, 8843
LOGOUT_DOMAIN = "portal.tplink.net"

# The component maps TP-Link's controller announces (6.4.0.53).
COMPONENTS_V1 = {"acl": 2, "bandSteer": 1, "binVlan": 1, "channelDeploy": 1, "clientAct": 1,
                 "clientConnectionInform": 1, "clientInform": 2, "clientRateLimit": 1, "configVersion": 1,
                 "controllerInfo": 1, "devInform": 1, "dst": 1, "facebookV2": 1, "greTunnel": 1, "ipGroup": 1,
                 "ipPortGroup": 1, "lan": 1, "lanInform": 2, "lanPort": 1, "lb": 1, "led": 1, "log": 1,
                 "logInform": 2, "mVlan": 1, "macfilter": 2, "mesh": 1, "meshInform": 2, "pfp": 1, "portal": 2,
                 "portalAct": 2, "powerControl": 1, "qos": 1, "rfScan": 1, "roaming": 1, "roamingInform": 2,
                 "rogueAp": 3, "rogueApInform": 2, "rssiFilter": 1, "scheduler": 2, "service": 1,
                 "smartAntenna": 1, "ssh": 1, "ssid": 2, "ssidInform": 2, "ssidRateLimit": 2, "system": 2,
                 "time": 1, "upgrade": 1, "urlFiltering": 1, "userAcnt": 1, "wlanAdv": 1, "wlanBasic": 2,
                 "wlanInform": 2}
COMPONENTS_V2 = {"abnormalDetect": "1.3", "acl": "2.1", "afc": "1.0", "aiQos": "1.0", "alertInform": "1.0",
                 "alignment": "1.0", "anteGain": "1.0", "antennaSwitch": "1.0", "arptable": "1.0",
                 "bandSteer": "1.1", "binVlan": "1.1", "bridgeNotify": "1.0", "bridgeSetting": "1.0",
                 "callBlocking": "1.0", "callLog": "1.0", "cert": "1.0", "channelDeploy": "1.6", "clientAct": "1.2",
                 "clientConnectionInform": "1.0", "clientInform": "2.0", "clientRateLimit": "1.0", "common": "1.1",
                 "configVersion": "1.0", "controllerInfo": "1.1", "customScanParams": "1.0", "devInform": "2.0",
                 "deviceDebugInfo": "1.0", "deviceMonitor": "1.2", "dhcpSrvChanged": "1.0", "digitMap": "1.0",
                 "dnslookup": "1.0", "dot1x": "1.4", "dst": "1.0", "effectSsid": "1.0", "emergencyNumber": "1.0",
                 "energySaving": "1.0", "facebookV2": "1.1", "fullChanDetect": "1.0", "gpiod": "1.0", "gps": "1.0",
                 "greTunnel": "1.1", "informInterval": "1.2", "informSubscribe": "1.0", "iotConfig": "1.2",
                 "ipGroup": "1.0", "ipPortGroup": "1.0", "ipv6Group": "1.0", "ipv6PortGroup": "1.0",
                 "l3Access": "1.0", "lagSetting": "1.0", "lan": "1.0", "lanInform": "2.0",
                 "lanMCastStatInform": "1.0", "lanMutilTrafficInform": "1.0", "lanPort": "1.2", "lanPortV2": "1.0",
                 "lanv6": "1.0", "lb": "1.0", "ldap": "1.0", "led": "1.0", "lldp": "1.0", "lldpInform": "1.0",
                 "loadBalance": "1.0", "log": "1.0", "logInform": "2.1", "logNotification": "1.0", "loopback": "1.0",
                 "loopbackInform": "1.0", "mVlan": "1.0", "macfilter": "2.2", "managementSsid": "1.0", "mdns": "1.2",
                 "mesh": "1.2", "meshInform": "2.2", "monitorInform": "1.0", "multicastFilter": "1.0",
                 "multicastRateLimit": "1.0", "natTraversal": "1.1", "ouiBasedVlan": "1.2", "p2pSetting": "1.1",
                 "packageCapture": "1.2", "pfp": "1.0", "ping": "1.0", "poeInputStatusInform": "1.0",
                 "portBandwidthControl": "1.0", "portStatus": "1.1", "portal": "2.1", "portalAct": "2.0",
                 "powerControl": "1.1", "powerSaving": "1.0", "ppsk": "1.0", "ppskV3": "1.1",
                 "privacyPolicy": "1.0", "qos": "1.0", "radiusProfile": "1.1", "remoteReset": "1.0",
                 "rfScan": "1.1", "roaming": "1.4", "roamingInform": "2.1", "rogueAp": "3.0",
                 "rogueApInform": "2.2", "rrm": "1.1", "rssiFilter": "1.0", "rssiLeds": "1.0", "scheduler": "2.0",
                 "service": "1.1", "sideParams": "1.1", "smartAntenna": "1.1", "spectralScan": "1.0",
                 "speedTest": "1.2", "ssh": "1.0", "ssid": "2.22", "ssidInform": "2.0", "ssidRateLimit": "2.1",
                 "standaloneMgmt": "1.0", "system": "2.0", "telephoneBook": "1.0", "telephoneNumber": "1.0",
                 "telephoneNumberAdvancedSettings": "1.0", "terminalSetting": "1.2", "time": "1.0",
                 "topology": "1.0", "traceroute": "1.0", "transferChannel": "1.1", "trunkSetting": "1.0",
                 "uiConfigSync": "1.1", "upgrade": "1.0", "uplinkPort": "1.0", "uplinkPortStatus": "1.0",
                 "urlFiltering": "1.0", "userAcnt": "1.2", "voipDeviceSettings": "1.0", "voipVlanSetting": "1.0",
                 "widsInform": "1.1", "widsWips": "1.0", "wifiCallingProfile": "1.0", "wifiLedCtrl": "1.0",
                 "wipsInform": "1.0", "wlanAdv": "1.2", "wlanBasic": "2.2", "wlanInform": "2.1"}

# The inform sections and their intervals (s), as TP-Link subscribes them.
INFORM_SECTIONS = (
    ("deviceInfo", 3), ("clients", 3), ("portalAuthClients", 3), ("rogueApList", 3),
    ("radioTraffic_2G", 15), ("radioTraffic_5G", 15), ("radioTraffic_5G2", 15), ("radioTraffic_6G", 15),
    ("wSettings_2G", 15), ("wSettings_5G", 15), ("wSettings_5G2", 15), ("wSettings_6G", 15),
    ("lanTraffic", 15), ("lanInfo", 3), ("lldp", 3), ("loopback", 30), ("log", 3),
    ("ssidStats_2G", 15), ("ssidStats_5G", 15), ("ssidStats_5G2", 15), ("ssidStats_6G", 15),
    ("mesh", 3), ("mesh.isolatedAPs", 3), ("mesh.childAPs", 3), ("mesh.childAPRec", 3),
    ("mesh.candidateParents", 3), ("roaming", 3), ("roaming.probeClients", 3), ("roaming.neighborList", 3),
    ("roaming.neighborListV2", 30), ("roaming.pat", 30), ("roaming.patNew", 30), ("clientConnection", 15),
    ("connRec", 15), ("connRec.bssidTbl", 15), ("connRec.ssidTbl", 15), ("connRec.record", 15),
    ("radioAccess", 3), ("bSteerRec", 30), ("roamRec", 15), ("intfRec", 90), ("widsInform", 15),
    ("wipsInform", 15), ("chanRec", 6), ("time", 30), ("wiredClients", 3), ("portStatus", 3),
    ("uplinkPortStatus", 3), ("lanMCastStat", 3), ("callLogInform", 3), ("portTraffics", 3), ("monitor", 3),
    ("gps", 3), ("poeInform", 3), ("poeInputStatus", 3))

PSK_VER = {"wpa2": 2, "wpa2/wpa3": 4}
ENT = {"wpa2-enterprise": (2, 3, 3), "wpa2/wpa3-enterprise": (4, 3, 2), "wpa3-enterprise": (4, 6, 1)}  # ver, cipher, pmf


def prune(o: Any) -> Any:
    """Jackson NON_EMPTY: no None, "", [] or {} (0 and False stay)."""
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            v = prune(v)
            if v is None or v == "" or v == [] or v == {}:
                continue
            out[k] = v
        return out
    if isinstance(o, list):
        return [prune(x) for x in o]
    return o


def md5_upper(s: str) -> str:
    return hashlib.md5(s.encode()).hexdigest().upper()


def user_account(user: str, password: str, current: tuple[str, str] | None = None) -> dict:
    """userAcnt 1.0, MD5. current: the login the AP has now (the one it
    proved in verification); TP-Link's controller sends the factory
    admin/admin for a new AP, and the AP refuses a current login it does not have."""
    cu, cp = current or ("admin", "admin")
    return {"curUsername": cu, "curPassword": md5_upper(cp),
            "newUsername": user, "newPassword": md5_upper(password)}


def time_setting(now: float | None = None) -> dict:
    """The AP's clock: local wall time, and the standard offset from UTC
    (timeZone = 720 + minutes east); daylight saving comes in dst."""
    t = time.localtime(now)
    return {"timeZone": 720 - time.timezone // 60, "date": time.strftime("%Y/%m/%d", t),
            "time": time.strftime("%H:%M:%S", t)}


def _dst_transitions(t0: float, t1: float) -> list[tuple[int, bool]]:
    """(epoch, DST from then on) for every change of local DST in [t0, t1]."""
    def isdst(t):
        return time.localtime(t).tm_isdst > 0
    out, day = [], 86400
    t, cur = int(t0), isdst(t0)
    while t < t1:
        n = t + day
        if isdst(n) != cur:
            lo, hi = t, n                       # bisect to the second
            while hi - lo > 1:
                mid = (lo + hi) // 2
                lo, hi = (mid, hi) if isdst(mid) == cur else (lo, mid)
            cur = not cur
            out.append((hi, cur))
        t = n
    return out


def dst_setting(now: float | None = None) -> dict:
    """Daylight saving as the AP takes it (all four fields, or it refuses
    the message): the current DST period, else the next one, in epoch
    seconds, and its offset in seconds. As TP-Link's controller sends it."""
    now = time.time() if now is None else now
    if not time.daylight:
        return {"enable": 0, "start": 0, "end": 0, "offset": 0}
    tr = _dst_transitions(now - 370 * 86400, now + 740 * 86400)
    offset = time.timezone - time.altzone
    periods = [(s, e) for (s, on), (e, _) in zip(tr, tr[1:]) if on]
    for s, e in periods:
        if e > now:
            return {"enable": 1, "start": s, "end": e, "offset": offset}
    return {"enable": 0, "start": 0, "end": 0, "offset": 0}


def inform_subscribe() -> dict:
    m: dict[str, Any] = {k: {"enable": True, "intv": v} for k, v in INFORM_SECTIONS}
    m["roaming.probeClients"] = {"enable": False}
    m["base"] = 3
    return {k: m[k] for k in sorted(m)}


def negotiation(omadac_id: str, account: tuple[str, str], now: float | None = None,
                current: tuple[str, str] | None = None) -> dict:
    """The SYSTEM_NEGOTIATION keys (sequenceId and configVersion are the
    session's). current: the AP's login now (see user_account); when it
    already is the account, userAccount is left out (the AP refuses a
    change to the password it has)."""
    return prune({
        "timeSetting": time_setting(now), "dst": dst_setting(now),
        "userAccount": None if current == tuple(account) else user_account(*account, current=current),
        "controllerSetting": {"controllerId": omadac_id, "acceptCompress": [ecsp.LZO],
                              "managePort": ecsp.MANAGE_PORT, "portalHttpPort": PORTAL_HTTP_PORT,
                              "portalHttpsPort": PORTAL_HTTPS_PORT, "logoutDomain": LOGOUT_DOMAIN,
                              "destOmadacId": omadac_id},
        "components": COMPONENTS_V1, "components_v2": COMPONENTS_V2,
        "informSubscribe": inform_subscribe(),
    })


def _server(s: dict) -> dict:
    return {"ip": s["ip"], "port": s["port"], "pwd": s["secret"]}


def ssid_entry(s: dict, vid: int, profile: dict | None, ssid_id: int, index: int, guest: bool = False) -> dict:
    """One SSID of a site network (on VLAN vid, 0: untagged; guest: the network's guest flag) as the AP's SsidC."""
    name, sec = s["name"], s.get("security") or "wpa2"
    c: dict[str, Any] = {
        "id": ssid_id, "index": index, "operation": 1, "ssidName": name,
        "vlanId": vid, "ssidBcast": not s.get("hidden"),  # vlanId 0: untagged
        "portal": False, "ssidIsolation": bool(s.get("isolation") or guest), "rateCtl": 0,
        "multiCast": {"multiCastEn": True, "chUtil": 100, "arpCastEn": True, "ipv6CastEn": True, "mode": 1},
        "greEn": False,
    }
    rv = s.get("radius_vlan") or "off"
    if rv == "required":
        raise APIError(f"SSID {name}: Omada access points cannot reject clients the RADIUS server gives no "
                       f"VLAN (radius_vlan required); use optional")
    if sec in PSK_VER:
        if not s.get("passphrase"):
            raise APIError(f"SSID {name}: an adopted Omada AP needs the passphrase of every PSK SSID")
        ver = PSK_VER[sec]
        c.update(securityMode=3, pskVer=ver, pskCipher=3, pskKey=s["passphrase"], pskKeyUpdate=0,
                 pmfMode=2 if ver == 4 else 3)
    elif sec in ENT:
        if not profile or not profile.get("auth"):
            raise APIError(f"SSID {name}: no RADIUS servers for {sec}")
        ver, cipher, pmf = ENT[sec]
        auth = profile["auth"][0]
        acct = (profile.get("acct") or [None])[0]
        c.update(securityMode=2, wpaVer=ver, wpaCipher=cipher, wpaServer=auth["ip"], wpaPort=auth["port"],
                 wpaKey=auth["secret"], wpaKeyUpdate=0,
                 radiusAuth={"servers": [_server(x) for x in profile["auth"]]},
                 radiusAccounting=({"enable": True, "ip": acct["ip"], "port": acct["port"], "pwd": acct["secret"],
                                    "updateEnable": True, "updateInterval": 600,
                                    "servers": [_server(x) for x in profile["acct"]]}
                                   if acct else {"enable": False}),
                 dyVlanMode=1 if rv != "off" else 0, wpaEntNasid={"mode": 0}, pmfMode=pmf)
    else:
        raise APIError(f"SSID {name}: security {sec} has no setting on Omada access points (wpa3 personal: "
                       f"use wpa2/wpa3)")
    ma: dict[str, Any] = {"enable": False}
    if s.get("mac_auth"):
        if not profile or not profile.get("auth"):
            raise APIError(f"SSID {name}: mac_auth needs RADIUS servers")
        auth = profile["auth"][0]
        ma = {"enable": True, "requireMessageAuthenticator": 1, "ip": auth["ip"], "port": auth["port"],
              "pwd": auth["secret"], "acctEnable": False, "emptyPwd": False, "macFmt": 0, "macFailOver": False,
              "authType": 0, "radiusServer": [_server(x) for x in profile["auth"]]}
        c["dyVlanMode"] = 1 if rv != "off" else 0
    c["macAuth"] = ma
    return c


def wireless_adv(radio_id: int) -> dict:
    return {"radioId": radio_id, "beaconInterval": 300, "beaconIntvMode": 0, "dtimPeriod": 1,
            "rtsThreshold": 2347, "fragThreshold": 2346, "airtimeFairness": False,
            "maxProbeRespTimes": 1, "probeRespMode": 1, "probeRespThres": -95}


def radio_caps(negotiation_body: dict) -> dict[int, dict]:
    return {int(r.get("radioId", i)): r for i, r in enumerate(negotiation_body.get("radioCap") or [])}


SSID_KEYS = ("ssid_2G", "ssid_5G", "ssid_5G2", "ssid_6G")
CLOCK_KEYS = ("timeSetting", "dst", "userAccount")   # not configuration changes (see check_clock)
ADD, DELETE, EDIT = 1, 2, 3                         # SsidC.operation


def increment(old: dict, new: dict) -> dict | None:
    """The incremental SET that takes an AP from configuration old to new, as
    TP-Link's controller sends changes: changed keys whole, except SSID
    lists, which carry only the entries that changed, each with its
    operation (deletes first, so the AP's SSID limit holds). {} for no
    change; None when it cannot be said this way (a key gone)."""
    out: dict = {}
    for k in sorted(set(old) | set(new)):
        if k in CLOCK_KEYS or old.get(k) == new.get(k):
            continue
        if k not in new:
            return None
        if k in SSID_KEYS and k in old:
            o = {e["id"]: e for e in old[k].get("ssid") or []}
            n = {e["id"]: e for e in new[k].get("ssid") or []}
            ch = ([{**o[i], "operation": DELETE} for i in sorted(set(o) - set(n))]
                  + [{**n[i], "operation": EDIT} for i in sorted(set(o) & set(n)) if o[i] != n[i]]
                  + [{**n[i], "operation": ADD} for i in sorted(set(n) - set(o))])
            rest = {x: y for x, y in new[k].items() if x != "ssid"}
            if ch or rest != {x: y for x, y in old[k].items() if x != "ssid"}:
                out[k] = {**rest, "ssid": ch}
        else:
            out[k] = new[k]
    return out


def no_dfs_channels(negotiation_body: dict, radio_id: int) -> list[int]:
    """The frequencies (MHz) of a radio that need no radar detection, from the
    channel list the AP reported (a nonzero dFlag marks a DFS channel)."""
    for r in negotiation_body.get("channelInfo") or []:
        if r.get("radioId") == radio_id:
            return [c["fr"] for c in r.get("channelList") or [] if c.get("fr") and not c.get("dFlag")]
    return []


def full_config(networks: dict, profile, omadac_id: str, account: tuple[str, str],
                negotiation_body: dict, lan: dict | None = None, now: float | None = None,
                current: tuple[str, str] | None = None, radios: dict | None = None) -> dict:
    """The keys of the first SET_REQUEST: everything the AP runs.
    networks: the site networks ({vid: {"ssids": [...]}}); profile(name) ->
    RADIUS profile or None. current: the AP's login now, when the account
    goes with the configuration (a rebuild: there was no negotiation)."""
    caps = radio_caps(negotiation_body)
    bands: dict[str, list] = {"2g": [], "5g": []}
    ssid_id = 0
    for vid, n in sorted(networks.items(), key=lambda kv: int(kv[0])):
        for s in n.get("ssids", []):
            ssid_id += 1
            prof = profile(s["radius"]) if s.get("radius") else None
            for b in s.get("bands") or ("2g", "5g"):
                bands[b].append(ssid_entry(s, int(vid), prof, ssid_id, len(bands[b]), bool(n.get("guest"))))
    for b, lst in bands.items():
        limit = (caps.get(0 if b == "2g" else 1) or {}).get("supportSsidNum", 8)
        if len(lst) > limit:
            raise APIError(f"{len(lst)} SSIDs on {b}; the access point takes at most {limit}")

    def basic(radio_id: int) -> dict:
        cap = caps.get(radio_id) or {}
        b = {"radioId": radio_id, "radioEnable": True, "chanWidth": 4 if radio_id == 0 else 6,  # 20/40 MHz auto; 80 MHz
             "channel": 0, "txPower": cap.get("maxPow", 20), "freq": 0}
        opts = (radios or {}).get("2g" if radio_id == 0 else "5g") or {}
        if opts.get("dfs") is False:
            rng = no_dfs_channels(negotiation_body, radio_id)
            if not rng:
                raise APIError("the access point reported no channels without radar detection (DFS)")
            b["channelRange"] = rng   # automatic choice among these only
        return b

    nego = negotiation(omadac_id, account, now, current=current or account)
    cfg = prune({
        "userAccount": nego.get("userAccount"),   # only when it is to change
        "timeSetting": nego["timeSetting"], "dst": nego["dst"],
        "lanSetting": lan or negotiation_body.get("lanSetting"),
        "managementVlan": {"managementVlanEnable": "off"},
        "ssh": {"sshenable": "off", "sshserverPort": 22},   # a managed AP keeps SSH closed
        "wirelessBasic_2G": basic(0), "wirelessBasic_5G": basic(1),
        "wirelessAdv_2G": wireless_adv(0), "wirelessAdv_5G": wireless_adv(1),
        "ssid_2G": {"radioId": 0, "ssid": bands["2g"]},
        "ssid_5G": {"radioId": 1, "ssid": bands["5g"]},
    })
    # ControllerInfo drops only nulls: TP-Link sends ip "" (no host override)
    cfg["controllerInfo"] = {"ip": "", "discoverPort": ecsp.DISCOVERY_PORT, "destOmadacId": omadac_id}
    return cfg
