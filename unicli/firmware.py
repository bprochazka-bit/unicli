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


# ----------------------------------------------------------------------
# Controller-side downloads ("firmware fetch controller"): the controller
# downloads an image once, checks it, and serves it to every device it
# upgrades, so ten identical access points cost one download upstream.
FETCH_DEFAULTS = {"fetch": "controller", "keep": 5}
MAX_IMAGE = 512 << 20


def fetch_config(stored: dict | None) -> dict:
    c = {**FETCH_DEFAULTS, **(stored or {})}
    return check_fetch_config(c)


def check_fetch_config(c: dict) -> dict:
    if c.get("fetch") not in ("controller", "device"):
        raise FirmwareError("fetch is controller or device")
    try:
        c["keep"] = int(c["keep"])
    except (TypeError, ValueError):
        raise FirmwareError("keep is a number of images") from None
    if not 1 <= c["keep"] <= 100:
        raise FirmwareError("keep is 1 to 100 images")
    return {k: c[k] for k in FETCH_DEFAULTS}


def cache_name(url: str, sha256: str) -> str:
    """The served file name: the SHA-256 (so identical images share one
    file) plus the URL's file name (some devices check its extension)."""
    import os
    import urllib.parse
    base = os.path.basename(urllib.parse.urlparse(url).path) or "firmware.bin"
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)[-80:].lstrip(".") or "firmware.bin"
    return f"{sha256[:16]}-{base}"


def download(url: str, dest_dir: str, sha256: str | None = None, timeout: float = 60,
             max_bytes: int = MAX_IMAGE, progress=None) -> dict:
    """Download url into dest_dir; returns {"name", "sha256", "md5", "size"}.
    The file appears only once complete and (when sha256 is given) checked."""
    import hashlib
    import os
    import tempfile
    if not url.startswith(("http://", "https://")):
        raise FirmwareError("the firmware URL must start with http:// or https://")
    os.makedirs(dest_dir, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": "UniCLI"})
    md5, sha, size = hashlib.md5(), hashlib.sha256(), 0
    fd, tmp = tempfile.mkstemp(dir=dest_dir, prefix=".download-")
    try:
        with os.fdopen(fd, "wb") as out, urllib.request.urlopen(req, timeout=timeout) as r:
            total = int(r.headers.get("Content-Length") or 0) or None
            while chunk := r.read(1 << 20):
                size += len(chunk)
                if size > max_bytes:
                    raise FirmwareError(f"{url}: larger than {max_bytes >> 20} MB, not a firmware image")
                md5.update(chunk)
                sha.update(chunk)
                out.write(chunk)
                if progress:
                    progress(size, total)
        if not size:
            raise FirmwareError(f"{url}: an empty file")
        got = sha.hexdigest()
        if sha256 and sha256.lower() != got:
            raise FirmwareError(f"{url}: SHA-256 mismatch (downloaded {got}, expected {sha256.lower()})")
        name = cache_name(url, got)
        os.chmod(tmp, 0o644)       # served to the devices over HTTP anyway
        os.replace(tmp, os.path.join(dest_dir, name))
        tmp = None
        return {"name": name, "sha256": got, "md5": md5.hexdigest(), "size": size}
    except OSError as e:
        raise FirmwareError(f"firmware download {url.split('/')[2] if '//' in url else url}: "
                            f"{getattr(e, 'reason', e)}") from None
    finally:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
