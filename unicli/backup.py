"""Configuration backups: on a schedule the user sets, or on demand.

A backup run writes a directory DIR/YYYYmmdd-HHMMSS/ holding, per device,
UniCLI's configuration of it (<name>.unicli.json: what `unicli config
load` restores) and what the device itself gives (the router's
config.xml, a UniFi device's system.cfg), plus UniCLI's own database
(unicli-state.db.gz, a consistent sqlite copy, gzipped) and manifest.json.
Directories are 0700, files 0600: they hold keys and secrets.

Settings (setting "backup"):
    schedule  off | daily | hourly
    at        daily: "HH:MM" local time
    every     hourly: hours between runs
    keep      runs kept (older ones are removed)
    dir       where (only root may change it: the service writes as root)
    devices   null (all adopted) or [names or MACs]
    state     include UniCLI's database
"""
from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import sqlite3
import time

from .errors import APIError

DEFAULTS = {"schedule": "daily", "at": "03:30", "every": 6, "keep": 14, "dir": "/var/lib/unicli/backups",
            "devices": None, "state": True}
RUN_RE = re.compile(r"^\d{8}-\d{6}$")


def config(store) -> dict:
    return {**DEFAULTS, **(store.get_setting("backup") or {})}


def check(c: dict) -> dict:
    if c["schedule"] not in ("off", "daily", "hourly"):
        raise APIError("schedule is off, daily or hourly")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(c["at"])):
        raise APIError("--at is HH:MM (24 h, local time)")
    try:
        c["every"], c["keep"] = int(c["every"]), int(c["keep"])
    except (TypeError, ValueError):
        raise APIError("--every and --keep are numbers") from None
    if not 1 <= c["every"] <= 168:
        raise APIError("--every is 1 to 168 hours")
    if not 1 <= c["keep"] <= 1000:
        raise APIError("--keep is 1 to 1000 runs")
    if not os.path.isabs(c["dir"]) or os.path.normpath(c["dir"]) in ("/", "/etc", "/usr", "/bin", "/var"):
        raise APIError("--dir must be an absolute path of its own (not / or a system directory)")
    return c


def due(c: dict, last: float, now: float) -> bool:
    """Is a scheduled run due?  last: when the last scheduled run started."""
    if c["schedule"] == "hourly":
        return now - last >= c["every"] * 3600
    if c["schedule"] == "daily":
        h, m = map(int, c["at"].split(":"))
        t = time.localtime(now)
        slot = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, h, m, 0, 0, 0, -1))
        if now < slot:
            slot -= 86400          # today's time is still ahead: yesterday's slot counts
        return last < slot <= now and now - slot < 6 * 3600   # not hours late after downtime: next day
    return False


def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._") or "device"


def write(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def copy_db(src: str, dst: str) -> None:
    """A consistent copy of a live sqlite database, gzipped (dst ends in .gz;
    restore: gunzip, stop the service, put it in place of state.db)."""
    tmp = dst[:-3] + ".tmp"
    s = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    try:
        d = sqlite3.connect(tmp)
        with d:
            s.backup(d)
        d.close()
        os.chmod(tmp, 0o600)
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with open(tmp, "rb") as fin, os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb",
                                                                               filename="state.db") as fout:
            shutil.copyfileobj(fin, fout, 1 << 20)
    finally:
        s.close()
        if os.path.exists(tmp):
            os.unlink(tmp)


def runs(c: dict) -> list[dict]:
    """The backup runs in the directory, newest first."""
    out = []
    try:
        names = sorted((n for n in os.listdir(c["dir"]) if RUN_RE.match(n)), reverse=True)
    except OSError:
        return []
    for n in names:
        try:
            with open(os.path.join(c["dir"], n, "manifest.json")) as f:
                m = json.load(f)
        except (OSError, ValueError):
            m = {"id": n, "incomplete": True, "devices": []}
        out.append(m)
    return out


def prune(c: dict) -> list[str]:
    gone = []
    for m in runs(c)[c["keep"]:]:
        p = os.path.join(c["dir"], m["id"])
        if RUN_RE.match(m["id"]) and os.path.isdir(p):
            shutil.rmtree(p, ignore_errors=True)
            gone.append(m["id"])
    return gone
