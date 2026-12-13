#!/usr/bin/env python3
"""Ask a device how it would translate a config change, without applying it.

Uploads <running.cfg + edits> to /tmp/dryrun.cfg on the device and runs
`ubntconf -c /tmp/dryrun.cfg -p /tmp/running.cfg -d /tmp/dryrun.sh`, then
prints the generated apply script and CLI scripts. The device's own
/tmp/.*.scr files are saved and restored around the run.

usage: sudo tools/ubntconf_dryrun.py DEVICE_IP EDIT...
       sudo tools/ubntconf_dryrun.py DEVICE_IP --config PATCH
  --config renders the controller's desired configuration for the device,
           deep-merged with PATCH (inline JSON or @file.json), exactly as
           the controller would send it, and dry-runs that.
  EDIT is  key=value   set (or add) a key
           -key        delete a key
           -prefix.*   delete every key starting with prefix.
           @file       read edits from a file, one per line
Credentials come from the controller's state database (device_ssh).
"""

import json
import os
import sqlite3
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from unicli import devcfg, sshutil  # noqa: E402
from unicli.drivers.unifi import syscfg  # noqa: E402

BOILER = ("IS_UBNTCONF_FAST_APPLY", "FAST_KILL_LIST", "REDIRECTOR_UPDATE_INITTAB", "plugin.funcs")


def load_edits(args):
    out = []
    for a in args:
        if a.startswith("@"):
            out += [ln.strip() for ln in open(a[1:]) if ln.strip() and not ln.startswith("#")]
        else:
            out.append(a)
    return out


def apply_edits(cfg: str, edits) -> str:
    lines = [ln for ln in cfg.splitlines() if "=" in ln]
    kv = {ln.split("=", 1)[0]: ln.split("=", 1)[1] for ln in lines}
    for e in edits:
        if e.startswith("-"):
            k = e[1:]
            if k.endswith("*"):
                for key in [x for x in kv if x.startswith(k[:-1])]:
                    del kv[key]
            else:
                kv.pop(k, None)
        else:
            k, _, v = e.partition("=")
            kv[k] = v
    return "".join(f"{k}={v}\n" for k, v in kv.items())


def merge(a, b):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            merge(a[k], v)
        else:
            a[k] = v
    return a


def render(db, ip: str, patch: str, creds: dict) -> str:
    db.row_factory = sqlite3.Row
    dev = db.execute("SELECT * FROM devices WHERE ip=?", (ip,)).fetchone()
    if dev is None or not dev["desired_cfg"]:
        raise SystemExit(f"no adopted device with a configuration at {ip}")
    patch = json.load(open(patch[1:])) if patch.startswith("@") else json.loads(patch)
    cfg = merge(json.loads(dev["desired_cfg"]), patch)
    return syscfg.render_system_cfg(cfg, dev["baseline_cfg"], creds["username"],
                                     sshutil.sha512_crypt(creds["password"]))


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    ip = sys.argv[1]
    db = sqlite3.connect(os.environ.get("UNICLI_DB", "/var/lib/unicli/state.db"))
    c = json.loads(db.execute("SELECT value FROM settings WHERE key='device_ssh'").fetchone()[0])
    try:
        full = render(db, ip, sys.argv[3], c) if sys.argv[2] == "--config" else None
    except devcfg.ConfigError as e:
        print(f"config error: {e}", file=sys.stderr)
        return 1
    with sshutil.DeviceSSH(ip, c["username"], c["password"]) as s:
        _, running = s.run("cat /tmp/running.cfg")
        new = full if full is not None else apply_edits(running, load_edits(sys.argv[2:]))
        ch = s.client.get_transport().open_session()
        ch.exec_command("cat > /tmp/dryrun.cfg")
        ch.sendall(new.encode())
        ch.shutdown_write()
        ch.recv_exit_status()
        _, out = s.run(
            "mkdir -p /tmp/dryrun.bak; cp /tmp/.*.scr /tmp/dryrun.bak/ 2>/dev/null; rm -f /tmp/.*.scr; "
            "ubntconf -c /tmp/dryrun.cfg -p /tmp/running.cfg -d /tmp/dryrun.sh 2>&1; echo \"## ubntconf rc=$?\"; "
            "echo '## apply script'; cat /tmp/dryrun.sh; "
            "for f in /tmp/.*.scr; do [ -f \"$f\" ] && { echo \"## $f\"; cat \"$f\"; }; done; "
            "rm -f /tmp/.*.scr /tmp/dryrun.cfg /tmp/dryrun.sh; cp /tmp/dryrun.bak/.*.scr /tmp/ 2>/dev/null; "
            "rm -rf /tmp/dryrun.bak; true")
    for ln in out.splitlines():
        if not any(b in ln for b in BOILER) and ln.strip() not in ("!", ""):
            print(ln)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
