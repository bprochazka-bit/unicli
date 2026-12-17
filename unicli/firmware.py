"""Firmware update check: is newer firmware out for a device?

Each driver answers for its devices (Driver.firmware_check):
  UniFi       Ubiquiti's public firmware list (fw-update.ubnt.com), release
              channel, one request for all models, kept 6 hours
  OPNsense    the router's own update status (its API; the router checks
              its mirror itself)
  others      no online source (TP-Link publishes no machine-readable list;
              RTLPlayground runs a local build)

Nothing is installed: `unicli upgrade DEVICE --url URL` does that.  The
lookups send no details of the network: a plain GET of the public list.
"""
from __future__ import annotations

import json
import re
import threading
import time
import urllib.request

UNIFI_URL = ("https://fw-update.ubnt.com/api/firmware-latest?filter=eq~~product~~unifi-firmware"
             "&filter=eq~~channel~~release")
UNIFI_TTL = 6 * 3600
_unifi: dict = {"at": 0.0, "by_model": {}}
_lock = threading.Lock()


class FirmwareError(Exception):
    pass


def version_key(v: str) -> tuple:
    """'v7.6.11+17272', '7.6.11.17272', '26.7.11p1' -> comparable tuple."""
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


def newer(latest: str, current: str) -> bool:
    a, b = version_key(latest), version_key(current)
    return bool(a) and bool(b) and a > b


def fetch_json(url: str, timeout: float = 20):
    req = urllib.request.Request(url, headers={"User-Agent": "UniCLI", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())
    except (OSError, ValueError) as e:
        raise FirmwareError(f"{url.split('/')[2]}: {getattr(e, 'reason', e)}") from None


def unifi_latest(model: str, fresh: bool = False) -> dict | None:
    """The latest release firmware for a UniFi model code (e.g. USL8LPB):
    {"version", "url", "sha256", "size", "date"}, or None if the list has
    no such model."""
    with _lock:
        if fresh or time.time() - _unifi["at"] > UNIFI_TTL:
            d = fetch_json(UNIFI_URL)
            by = {}
            for f in d.get("_embedded", {}).get("firmware", []):
                try:
                    by[f["platform"].upper()] = {
                        "version": f["version"].lstrip("v").replace("+", "."),
                        "url": f["_links"]["data"]["href"], "sha256": f.get("sha256_checksum"),
                        "size": f.get("file_size"), "date": (f.get("updated") or f.get("created") or "")[:10]}
                except (KeyError, AttributeError):
                    continue
            if not by:
                raise FirmwareError("fw-update.ubnt.com: an empty firmware list")
            _unifi.update(at=time.time(), by_model=by)
        return _unifi["by_model"].get((model or "").upper())
