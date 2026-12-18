"""Cloud-free setup of a factory-fresh Tapo camera, from inside the network
namespace whose Wi-Fi card has joined the camera's setup network
(Tapo_Cam_XXXX, the camera at 192.168.191.1).

Run by the driver as  ip netns exec NS python3 -I -c '...main()'  with the
plan as JSON on stdin (passwords never on the command line):

  {"host", "admin_password", "rtsp_user", "rtsp_password", "ssid", "psk"}

Steps (as the Tapo app does them, minus binding to the TP-Link cloud):
log in with the factory password, read the device, scan for the target
SSID, create the RTSP/ONVIF account, set UniCLI's admin password, log in
with it, and join the target Wi-Fi. Progress lines go to stdout as JSON
({"step", ...}); the last one is {"done": true, "device": {...}} or
{"error": "..."}. Secrets are never printed.
"""
from __future__ import annotations

import json
import sys

from .client import FACTORY_PASSWORD, SETUP_HOST, Tapo, TapoError


def say(**kw) -> None:
    print(json.dumps(kw), flush=True)


def run(plan: dict, tapo_cls=Tapo) -> dict:
    host = plan.get("host") or SETUP_HOST
    t = tapo_cls(host, FACTORY_PASSWORD)
    if not t.password_ok():
        raise TapoError("the camera does not take the factory password: it is not factory-fresh (reset it: "
                        "hold its reset button ~5 s), or its firmware uses the newer cloud login")
    t.login()
    say(step="login", detail="factory password accepted")
    info = ((t.call("getDeviceInfo", {"device_info": {"name": ["basic_info"]}}).get("device_info") or {})
            .get("basic_info") or {})
    dev = {k: info.get(k) for k in ("device_model", "device_type", "hw_version", "sw_version", "mac", "dev_id")}
    say(step="device", device=dev)
    aps, key = t.scan()
    ap = next((a for a in aps if a.get("ssid") == plan["ssid"]), None)
    if ap is None:
        seen = sorted({a.get("ssid") for a in aps if a.get("ssid")})
        raise TapoError(f"the camera does not see {plan['ssid']!r} (it sees {len(seen)} networks; it must "
                        "be on 2.4 GHz and in range)")
    say(step="scan", detail=f"target network seen (signal level {ap.get('rssi', '?')} of 4)")
    t.set_third_account(plan["rtsp_user"], plan["rtsp_password"])
    say(step="rtsp", detail=f"RTSP/ONVIF account {plan['rtsp_user']} created")
    t.change_admin_password(plan["admin_password"], key)
    t.login()
    say(step="admin", detail="admin password changed to UniCLI's")
    t.connect_ap(ap, plan["psk"], key)
    say(step="wifi", detail="told to join the network")
    return {"done": True, "device": dev, "cert": t.cert}


def main() -> None:
    try:
        plan = json.loads(sys.stdin.read())
        say(**run(plan))
    except (TapoError, KeyError, ValueError) as e:
        say(error=str(e))
        sys.exit(1)


if __name__ == "__main__":
    main()
