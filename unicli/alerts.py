"""Alerts: rules that turn things UniCLI notices into alerts, kept until
acknowledged, and notifiers that send them on (webhook, command).

Kinds (ALERT_KINDS) are raised by the controller through Controller.alert();
each has a rule in the "alerts" setting:

    {"rules":  {"new-host": {"enabled": true, "random": true, "networks": null}, ...},
     "notify": [{"type": "webhook", "url": "...", "format": "json"},
                {"type": "command", "path": "/usr/local/bin/x"}]}

The same unacknowledged alert (kind and MAC) is not raised twice, except
camera-motion: every motion is news (its rule has a cooldown instead).
"""
from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request

from .errors import APIError

log = logging.getLogger("unicli.alerts")

ALERT_KINDS = {
    "new-host": "a host UniCLI has never seen joins, and nothing makes it known: no friendly name, "
                "DHCP reservation or MAC authentication entry",
    "device-offline": "a device UniCLI manages stops reporting; with recovery on (default) the notifiers "
                      "also hear when it is back, and the alert is acknowledged by itself",
    "rogue-dhcp": "a DHCP server UniCLI does not know answers on a site network (checked every few minutes "
                  "with unicli dhcp probe)",
    "dhcp-down": "the DHCP server a site network should have stops answering (same check)",
    "backup-failed": "a configuration backup (scheduled or unicli backup now) could not save everything",
    "firmware-available": "newer firmware is out for a device (checked daily while this rule is on)",
    "host-moved": "a known host changes network (VLAN), or a wired host moves to another switch port; "
                  "options: wifi (access point roaming, off), wired, network, settle (minutes at the old "
                  "place before a move counts, 60)",
    "config-drift": "a device's running configuration no longer matches UniCLI's (changed on the device "
                    "itself); checked every 'interval' minutes (60); with fix on UniCLI re-sends its own",
    "camera-motion": "a camera records a new motion clip (checked every 30 seconds; the camera must record on "
                     "motion); at most one alert per camera every 'cooldown' minutes (10)",
    "archive-failed": "the clip archive (unicli camera archive) cannot save a recording, or the disk is full",
}
DEFAULT_RULES = {"new-host": {"enabled": False, "random": True, "networks": None},
                 "device-offline": {"enabled": True, "recovery": True},    # UniCLI's own devices, not clients
                 "rogue-dhcp": {"enabled": False, "interval": 15},
                 "dhcp-down": {"enabled": False, "interval": 15},
                 "backup-failed": {"enabled": True},
                 "firmware-available": {"enabled": True},
                 "host-moved": {"enabled": True, "wired": True, "wifi": False, "network": True, "settle": 60},
                 "config-drift": {"enabled": True, "interval": 60, "fix": False},
                 "camera-motion": {"enabled": True, "cooldown": 10},
                 "archive-failed": {"enabled": True}}    # a daily lookup online (unicli/firmware.py)
DHCP_KINDS = ("rogue-dhcp", "dhcp-down")
NOTIFY_TYPES = ("webhook", "command")


def config(store) -> dict:
    c = store.get_setting("alerts") or {}
    rules = {k: {**v, **(c.get("rules") or {}).get(k, {})} for k, v in DEFAULT_RULES.items()}
    return {"rules": rules, "notify": list(c.get("notify") or [])}


def save(store, cfg: dict) -> None:
    store.set_setting("alerts", {"rules": cfg["rules"], "notify": cfg["notify"]})


def mask_url(url: str) -> str:
    """A webhook URL without what may be a secret (path, query, user)."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    if u.port:
        host += f":{u.port}"
    return f"{u.scheme}://{host}/…" if u.path not in ("", "/") or u.query else f"{u.scheme}://{host}/"


def subscribe(n: dict) -> dict | None:
    """For a webhook to an ntfy-style server (POST to https://SERVER/TOPIC): what a
    phone subscribes to ({"server", "topic"}); None for anything else."""
    if n.get("type") != "webhook":
        return None
    u = urllib.parse.urlsplit(n["url"])
    topic = u.path.strip("/")
    if not topic or "/" in topic or u.query or u.username:
        return None
    if n.get("format") != "text" and "ntfy" not in (u.hostname or ""):
        return None
    return {"server": f"{u.scheme}://{u.netloc}", "topic": topic}


def describe(n: dict) -> str:
    if n["type"] == "webhook":
        return f"webhook {mask_url(n['url'])}" + (" (text)" if n.get("format") == "text" else "")
    return f"command {n['path']}"


def check_notifier(kind: str, target: str, fmt: str = "json") -> dict:
    if kind == "webhook":
        u = urllib.parse.urlsplit(target)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise APIError(f"{target!r} is not an http(s) URL")
        if fmt not in ("json", "text"):
            raise APIError("the format is json or text")
        return {"type": "webhook", "url": target, "format": fmt}
    if kind == "command":
        if not os.path.isabs(target):
            raise APIError("give the command's absolute path (it runs without a shell, as root)")
        if not (os.path.isfile(target) and os.access(target, os.X_OK)):
            raise APIError(f"{target} is not an executable file")
        st = os.stat(target)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise APIError(f"{target} must belong to root and not be writable by group or others "
                           "(the service runs it as root)")
        return {"type": "command", "path": target}
    raise APIError(f"notifier type is one of {', '.join(NOTIFY_TYPES)}")


# how each kind shows on a phone: title, ntfy priority (1 min .. 5 max; 3 default), ntfy tags (emoji)
STYLE = {
    "new-host": ("New device on the network", 3, "new"),
    "device-offline": ("Device offline", 4, "warning"),
    "device-online": ("Device back online", 3, "white_check_mark"),
    "rogue-dhcp": ("Unknown DHCP server", 5, "rotating_light"),
    "dhcp-down": ("DHCP server not answering", 4, "warning"),
    "backup-failed": ("Backup incomplete", 3, "floppy_disk"),
    "firmware-available": ("Firmware update available", 2, "package"),
    "host-moved": ("Device moved", 3, "twisted_rightwards_arrows"),
    "config-drift": ("Configuration changed on a device", 3, "wrench"),
    "camera-motion": ("Camera: motion", 4, "movie_camera"),
    "archive-failed": ("Clip archive problem", 3, "warning"),
}


def style(a: dict) -> tuple[str, int, str]:
    t, prio, tags = STYLE.get(a["kind"], (f"UniCLI {a['kind']}", 3, "bell"))
    if a["kind"] == "camera-motion" and ": person at " in a.get("message", ""):
        t, prio = "Camera: person", 5
    return t, prio, tags


def payload(a: dict) -> dict:
    return {"id": a.get("id"), "kind": a["kind"], "message": a["message"], "mac": a.get("mac"),
            "time": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(a["ts"])), "data": a.get("data") or {},
            "controller": socket.gethostname(), "text": f"UniCLI: {a['message']}", "title": style(a)[0]}


def is_ntfy(n: dict) -> bool:
    """A webhook to an ntfy server (it takes a picture as an attachment)."""
    return n.get("type") == "webhook" and subscribe(n) is not None and "ntfy" in (urllib.parse.urlsplit(
        n["url"]).hostname or "")


def _header(v: str) -> str:
    """An HTTP header value: RFC 2047 when it is not plain ASCII (ntfy decodes it)."""
    if v.isascii():
        return v
    import base64
    return "=?UTF-8?B?" + base64.b64encode(v.encode()).decode() + "?="


def _post(url: str, body: bytes, headers: dict, timeout: float, method: str = "POST") -> None:
    req = urllib.request.Request(url, data=body, method=method, headers={"User-Agent": "UniCLI-alerts", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 -- the admin's URL
        if r.status >= 300:
            raise OSError(f"HTTP {r.status}")


def send(n: dict, a: dict, timeout: float = 10.0) -> None:
    """Deliver one alert through one notifier; raises on failure. An alert with a
    picture (a["image"], JPEG): ntfy gets it as an attachment, JSON webhooks as
    base64 in "image", commands as a file (UNICLI_ALERT_IMAGE); when sending the
    picture fails, the alert goes without it."""
    p = payload(a)
    img = a.get("image")
    title, prio, tags = style(a)
    look = {"Title": _header(title)}
    if is_ntfy(n):
        look.update({"Priority": str(prio), "Tags": tags})
    if n["type"] == "webhook":
        if img and is_ntfy(n):
            try:
                _post(n["url"], img, {**look, "Message": _header(p["text"]), "Content-Type": "image/jpeg",
                                      "Filename": f"{a['kind']}-{a.get('id') or 0}.jpg"}, timeout * 3, "PUT")
                return
            except Exception as e:  # noqa: BLE001
                log.warning("alert picture via %s refused (%s): sending the text", describe(n), e)
        if n.get("format") == "text":
            body, ctype = p["text"].encode(), "text/plain; charset=utf-8"
        else:
            if img:
                import base64
                p["image"] = {"type": "image/jpeg", "base64": base64.b64encode(img).decode()}
            body, ctype = json.dumps(p).encode(), "application/json"
        _post(n["url"], body, {"Content-Type": ctype, **look}, timeout)
        return
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "UNICLI_ALERT_KIND": a["kind"],
           "UNICLI_ALERT_MESSAGE": a["message"], "UNICLI_ALERT_MAC": a.get("mac") or "",
           "UNICLI_ALERT_JSON": json.dumps(p)}
    path = None
    try:
        if img:
            import tempfile
            fd, path = tempfile.mkstemp(prefix="unicli-alert-", suffix=".jpg")
            with os.fdopen(fd, "wb") as f:
                f.write(img)
            env["UNICLI_ALERT_IMAGE"] = path
        r = subprocess.run([n["path"]], env=env, input=json.dumps(p), text=True, capture_output=True,
                           timeout=30, check=False)
    finally:
        if path:
            os.unlink(path)
    if r.returncode:
        raise OSError(f"exit {r.returncode}: {(r.stderr or r.stdout).strip()[:200]}")


def dispatch(store, a: dict, notifiers: list[dict]) -> None:
    """Send in the background; a failure becomes an event (never an alert)."""
    def run():
        for n in notifiers:
            try:
                send(n, a)
            except Exception as e:  # noqa: BLE001
                log.warning("alert notification via %s failed: %s", describe(n), e)
                store.event(a.get("mac"), "alert", f"notification via {describe(n)} failed: {e}")
    if notifiers:
        threading.Thread(target=run, name="alert-notify", daemon=True).start()
