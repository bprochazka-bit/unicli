"""Camera watch (service mode): motion alerts and the clip archive.

Every 30 seconds the service reads each camera's recordings list:

  camera-motion   a new motion clip raises an alert (rule in unicli alerts;
                  at most one per camera every 'cooldown' minutes). Clips
                  already there when UniCLI first looks are not news.
  archive         (setting "camera_archive", off by default) every finished
                  clip is downloaded to DIR/CAMERA/YYYY-MM-DD/ and deleted
                  again after keep_days; it stops while the disk has less
                  than min_free_gb free. A clip that fails 3 times is given
                  up (archive-failed alert).

State per camera (setting "camera_watch:MAC"): seen (newest clip start
looked at), alerted (time of the last motion alert). The archive's index
(setting "camera_archive:MAC"): {clip start: file, or "" if given up}.
"""
from __future__ import annotations

import os
import re

from .errors import APIError

DEFAULTS = {"enabled": False, "dir": "/var/lib/unicli/clips", "keep_days": 30, "min_free_gb": 2, "since": None}
EVERY = 30            # seconds between two looks at the cameras
SETTLE = 90           # a clip is archived once it ended this long ago (the camera may still write it)
BACK = 7 * 86400      # how far back the archive catches up (after the service was down)
FRESH = 900           # a motion clip older than this when first seen is not alerted
TRIES = 3


def config(store) -> dict:
    return {**DEFAULTS, **(store.get_setting("camera_archive") or {})}


def check(c: dict) -> dict:
    c = {k: c.get(k, v) for k, v in DEFAULTS.items()}
    c["enabled"] = bool(c["enabled"])
    try:
        c["keep_days"] = int(c["keep_days"])
        c["min_free_gb"] = float(c["min_free_gb"])
    except (TypeError, ValueError):
        raise APIError("keep_days and min_free_gb are numbers") from None
    if not 1 <= c["keep_days"] <= 3650:
        raise APIError("keep_days: 1 to 3650")
    if not 0 <= c["min_free_gb"] <= 100000:
        raise APIError("min_free_gb: 0 or more")
    if not isinstance(c["dir"], str) or not os.path.isabs(c["dir"]) or os.path.normpath(c["dir"]) == "/":
        raise APIError("dir: an absolute path (not /)")
    c["dir"] = os.path.normpath(c["dir"])
    return c


def safe_name(d: dict) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", d.get("name") or d["mac"].replace(":", "")).strip("._") or "camera"


def under(path: str, top: str) -> bool:
    top = os.path.realpath(top)
    return os.path.commonpath([os.path.realpath(path), top]) == top
