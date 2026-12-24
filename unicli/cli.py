"""UniCLI command line client (`unicli`).

If the uniclid service is running, requests go over its control socket.
Otherwise (or with --mode on-demand) the controller runs inside this
process for the duration of the command: it listens for informs, delivers
queued changes and commands, refreshes device data, and exits.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import shlex
import shutil
import socket
import sys
import threading
import time

from . import __version__
from .controller import APIError
from .settings import load


# Exit status: 0 success, 1 error, 2 bad usage, 3 the change or command was
# accepted but the device did not confirm it within --timeout (it stays
# queued), 130 interrupted.
EXIT_ERROR, EXIT_USAGE, EXIT_UNCONFIRMED = 1, 2, 3


# ----------------------------------------------------------------------
# backends
# ----------------------------------------------------------------------
class ServiceBackend:
    mode = "service"

    def __init__(self, path: str):
        self.path = path
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(path)
        self.f = self.sock.makefile("rwb")
        self.lock = threading.Lock()

    def call(self, method: str, **params):
        with self.lock:
            self.f.write(json.dumps({"method": method, "params": params}).encode() + b"\n")
            self.f.flush()
            line = self.f.readline()
        if not line:
            raise APIError("service closed the connection")
        resp = json.loads(line)
        if not resp["ok"]:
            raise APIError(resp["error"])
        return resp["result"]

    def close(self):
        self.sock.close()


class OnDemandBackend:
    mode = "on-demand"

    def __init__(self, settings):
        from .server import Runtime, dispatch
        self.rt = Runtime(settings, service=False)
        self._dispatch = dispatch

    def call(self, method: str, **params):
        res = self._dispatch(self.rt.controller, method, params)
        return json.loads(json.dumps(res, default=str))

    def close(self):
        self.rt.close()


def connect(settings, mode: str):
    if mode in ("auto", "service"):
        try:
            return ServiceBackend(settings.socket)
        except FileNotFoundError:
            if mode == "service":
                raise APIError(f"service is not running (no {settings.socket})") from None
        except ConnectionRefusedError:
            if mode == "service":
                raise APIError("service is not running (stale socket)") from None
        except PermissionError:
            if settings.readonly_socket:
                try:
                    return ServiceBackend(settings.readonly_socket)   # look, but not change
                except OSError:
                    pass
            g = settings.socket_group
            raise APIError(f"permission denied on {settings.socket}: use sudo" + (
                f", or join the {g} group (sudo usermod -aG {g} $USER, then log in again)" if g else "")) from None
    from .server import Busy
    from .sitekey import SiteKeyError
    try:
        return OnDemandBackend(settings)
    except (SiteKeyError, ValueError) as e:
        raise APIError(str(e)) from None
    except Busy as e:
        raise APIError(f"{e}; is the service running? (use --mode service)") from None
    except PermissionError as e:
        raise APIError(f"{e.filename}: permission denied (on-demand mode needs root "
                       f"or write access to {settings.state_dir})") from None


# ----------------------------------------------------------------------
# formatting
# ----------------------------------------------------------------------
def fmt_bytes(n) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "K", "M", "G", "T"):
        if abs(n) < 1024 or unit == "T":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024


def fmt_rate(bps) -> str:
    if bps is None:
        return "-"
    for unit in ("bps", "Kbps", "Mbps", "Gbps"):
        if bps < 1000 or unit == "Gbps":
            return f"{bps:.0f}{unit}" if unit == "bps" else f"{bps:.1f}{unit}"
        bps /= 1000


def fmt_ago(ts) -> str:
    if not ts:
        return "never"
    d = time.time() - ts
    if d < 90:
        return f"{d:.0f}s ago"
    if d < 5400:
        return f"{d / 60:.0f}m ago"
    if d < 172800:
        return f"{d / 3600:.0f}h ago"
    return f"{d / 86400:.0f}d ago"


def fmt_dur(s) -> str:
    if s is None:
        return "-"
    s = int(s)
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, s = divmod(s, 60)
    return f"{d}d{h:02d}h" if d else f"{h}h{m:02d}m" if h else f"{m}m{s:02d}s"


def table(rows: list[list], header: list[str]) -> None:
    rows = [["-" if c is None else str(c) for c in r] for r in rows]
    w = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h) for i, h in enumerate(header)]
    print("  ".join(h.ljust(w[i]) for i, h in enumerate(header)).rstrip())
    for r in rows:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip())


def parse_since(s: str) -> float:
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if s[-1] in units:
        return float(s[:-1]) * units[s[-1]]
    return float(s)


def parse_bool(s: str) -> bool:
    if s.lower() in ("1", "on", "yes", "true", "enable", "enabled"):
        return True
    if s.lower() in ("0", "off", "no", "false", "disable", "disabled"):
        return False
    raise argparse.ArgumentTypeError(f"expected on/off, got {s!r}")


def _check(fn, what: str):
    """argparse type: validate with fn, keep the text (errors are usage errors)."""
    def t(s: str) -> str:
        try:
            fn(s)
        except (ValueError, TypeError, AssertionError):
            raise argparse.ArgumentTypeError(f"invalid {what}: {s!r}") from None
        return s
    t.__name__ = what
    return t


def _vid(s: str) -> int:
    v = int(s)
    assert 1 <= v <= 4094
    return v


arg_vlan_or_none = _check(lambda s: s == "none" or _vid(s), "VLAN id (1-4094 or 'none')")
arg_vlan_list = _check(lambda s: s in ("all", "none") or [_vid(x) for x in s.split(",") if x],
                       "VLAN list ('all', 'none' or e.g. 10,20)")
arg_ports = _check(lambda s: _ports_list(s), "port list (e.g. 2,3 or 5-8)")


def _radius(s: str) -> None:
    ip, _, rest = s.partition(",")
    assert ip
    kv = dict(x.split("=", 1) for x in rest.split(",") if x)
    assert set(kv) <= {"secret", "auth_port", "acct_port"}
    int(kv.get("auth_port", 1812)), int(kv.get("acct_port", 1813))


arg_radius = _check(_radius, "RADIUS server (IP,secret=S[,auth_port=N][,acct_port=N])")


def parse_value(s: str):
    try:
        return json.loads(s)
    except ValueError:
        return s


# ----------------------------------------------------------------------
# helpers that make on-demand mode behave like a live controller
# ----------------------------------------------------------------------
class App:
    def __init__(self, args, be, settings=None):
        self.a = args
        self.be = be
        self.settings = settings
        self.rc = 0  # becomes EXIT_UNCONFIRMED when a change is not confirmed in time

    @property
    def ondemand(self) -> bool:
        return self.be.mode == "on-demand"

    def note(self, msg: str) -> None:
        if not self.a.json:
            print(msg, file=sys.stderr)

    def refresh(self, devices: list[dict]) -> None:
        """On-demand: get a fresh inform from each adopted device."""
        if not self.ondemand or self.a.cached:
            return
        targets = [d for d in devices if d["state"] == "adopted"]
        if not targets:
            return
        self.note(f"on-demand: collecting fresh data from {len(targets)} device(s)...")
        now = time.time()
        results = {}

        def one(d):
            results[d["mac"]] = self.be.call("wait", device=d["mac"], timeout=self.a.timeout,
                                             inform_after=now, kick=True)
        th = [threading.Thread(target=one, args=(d,)) for d in targets]
        for t in th:
            t.start()
        for t in th:
            t.join()
        for d in targets:
            if not results.get(d["mac"], {}).get("ok"):
                self.note(f"  {d['name'] or d['mac']}: no response, showing data from {fmt_ago(d['last_seen'])}")

    def deliver(self, mac: str, what: str, timeout: float | None = None, done: str = "done") -> str:
        """Wait until the device has received queued work.

        Returns "done", "queued" (--no-wait) or "unconfirmed"; the last
        also sets the exit status to EXIT_UNCONFIRMED."""
        if self.a.no_wait and not self.ondemand:
            self.note(f"{what}: queued")
            return "queued"
        timeout = timeout or self.a.timeout
        self.note(f"{what}: waiting for device {mac} (up to {timeout:.0f}s)...")
        r = self.be.call("wait", device=mac, timeout=timeout, kick=True)
        if r["ok"]:
            self.note(f"{what}: {done}")
            return "done"
        self.rc = EXIT_UNCONFIRMED
        if self.ondemand:
            self.note(f"{what}: device did not confirm ({r['status']}); the change stays queued and will be "
                      f"delivered the next time the controller runs")
        else:
            self.note(f"{what}: still {r['status']}; the service will keep trying")
        return "unconfirmed"

    def finish(self, r: dict, what: str, timeout: float | None = None) -> str:
        """Deliver a change or command; with --json print one result object."""
        res = self.deliver(r["mac"], what, timeout)
        if self.a.json:
            print(json.dumps({**r, "result": res}, indent=2, default=str))
        return res

    def out(self, data) -> bool:
        if self.a.json:
            print(json.dumps(data, indent=2, default=str))
            return True
        return False


# ----------------------------------------------------------------------
# commands
# ----------------------------------------------------------------------
def cmd_status(app: App):
    st = app.be.call("status")
    if app.out(st):
        return
    for k, v in st.items():
        print(f"{k:18} {fmt_dur(v) if k == 'uptime' else v}")


def _site_converge(app: App, what: str) -> None:
    """Wait for every device with a part in the site networks."""
    devs = [d for d in app.be.call("devices") if d["state"] == "adopted"]
    roles = {x["name"]: x["role"] for x in app.be.call("drivers")}
    devs = [d for d in devs if roles.get(d["driver"])]
    if app.a.no_wait and not app.ondemand:
        app.note(f"{what}: queued")
        return
    app.note(f"{what}: applying to {len(devs)} device(s)...")
    end = time.time() + max(app.a.timeout, 180)
    res = {d["mac"]: app.be.call("wait", device=d["mac"], timeout=max(5, end - time.time()), kick=True)
           for d in devs}
    for d in devs:
        r = res.get(d["mac"]) or {}
        if not r.get("ok"):
            app.rc = EXIT_UNCONFIRMED
            app.note(f"  {d['name'] or d['mac']}: {r.get('status', 'no answer')}")


def _site_status(app: App, only: str | None = None) -> None:
    st = app.be.call("network_status")
    if only is not None:
        st = {k: v for k, v in st.items() if k == str(only)}
    if app.out(st):
        return
    if not st:
        print("no site networks; add one with: unicli site add VLAN NAME --subnet ADDRESS/PREFIX", file=sys.stderr)
        return
    for vid, n in st.items():
        mark = "converged" if n["converged"] else "NOT converged"
        print(f"{'untagged' if vid == '0' else 'VLAN ' + vid} {n['name']}: {mark}")
        table([["", d["role"], d["name"] or d["mac"], d["state"], d["detail"]] for d in n["devices"]],
              ["", "ROLE", "DEVICE", "STATE", "DETAIL"])
        if n.get("paths"):
            table([["", "path", p["path"] or "-", p["state"], p["detail"]] for p in n["paths"]],
                  ["", "", "ROUTER → ACCESS POINT", "STATE", "DETAIL"])
        for w in n.get("dhcp_warnings") or []:
            print(f"  warning: {w}")
    if any(not n["converged"] for n in st.values()):
        app.rc = app.rc or EXIT_UNCONFIRMED


def _speed(mbps) -> str:
    if not mbps:
        return "-"
    return f"{mbps / 1000:g}G" if mbps >= 1000 else f"{mbps}M"


VIA = {"manual": "declared", "lldp": "LLDP", "fdb": "MAC table", "counters": "traffic match",
       "speed": "guess (speed)"}


def cmd_topology(app: App):
    t = app.be.call("topology")
    if app.out(t):
        return
    if app.a.map:
        from . import topomap
        width = app.a.width or (shutil.get_terminal_size((0, 0)).columns if sys.stdout.isatty() else 0)
        lines, _ = topomap.render(t, app.be.call("devices"), app.be.call("hosts")["hosts"], width=width or None,
                                  layout=app.a.layout)
        print("\n".join(lines) if lines else "no devices placed yet")
        return
    if t["links"]:
        table([[lk["a"]["label"], "──", lk["b"]["label"], _speed(lk["speed"]), VIA.get(lk["via"], lk["via"]),
                lk["note"] or ""] for lk in t["links"]], ["DEVICE PORT", "", "DEVICE PORT", "SPEED", "FROM", "NOTE"])
    else:
        print("no links found yet", file=sys.stderr)
    for sg in t["segments"]:
        print(f"unmanaged switch on {sg['at']['label']}: {', '.join(sg['devices'])}"
              + (f" and {sg['hosts']} other hosts" if sg["hosts"] else ""))
    print()
    tree = t["tree"]

    def last(i):  # no later sibling before the branch closes
        for m in tree[i + 1:]:
            if m["island"] != tree[i]["island"] or m["depth"] < tree[i]["depth"]:
                return True
            if m["depth"] == tree[i]["depth"]:
                return False
        return True
    for i, n in enumerate(tree):
        if n["depth"] == 0:
            if n["island"]:
                print("\nnot connected to the router as far as UniCLI can tell:")
            print(f"  {n['name']} ({n['role']})")
            continue
        via = "" if n["via"] in ("manual", "lldp", "fdb", "counters") else f"   [{VIA.get(n['via'], n['via'])}]"
        port = f" {n['port'].split(' ', 1)[1] if n['port'] and n['port'].startswith(n['name']) else n['port'] or ''}"
        print(f"  {'    ' * (n['depth'] - 1)}{'└─' if last(i) else '├─'} {n['from']} ── {n['name']}{port.rstrip()} "
              f"({n['role']}){via}")
    for n in t["unplaced"]:
        print(f"  ?  {n['name']} ({n['role']}): not placed yet "
              f"(traffic matching needs ~10 minutes of counters, or: unicli link add)")
    hosts = [h for h in t["hosts"] if h["count"]]
    if hosts:
        print()
        print("other hosts: " + ", ".join(f"{h['at']['label']}: {h['count']}" for h in hosts))


def _port_ref(s: str) -> tuple[str, str]:
    dev, sep, port = s.rpartition(":")
    if not sep or not dev or not port:
        raise APIError(f"{s!r}: give DEVICE:PORT, e.g. USW-Lite-8-PoE:1 or OPNsense:igc1 or controller:enp1s0")
    return dev, port


def cmd_link(app: App):
    a = app.a
    if a.action == "list":
        t = app.be.call("topology")
        rows = [lk for lk in t["links"] if lk["via"] == "manual"]
        if app.out(rows):
            return
        table([[lk["a"]["label"], "──", lk["b"]["label"]] for lk in rows], ["DEVICE PORT", "", "DEVICE PORT"])
        return
    if a.action == "add":
        if not a.b:
            raise APIError("link add A:PORT B:PORT")
        (da, pa), (db, pb) = _port_ref(a.a), _port_ref(a.b)
        r = app.be.call("link_add", a=da, a_port=pa, b=db, b_port=pb)
        if not app.out(r):
            print(f"link {r['a']} ── {r['b']}")
        return
    if a.action == "probe":
        if not a.a:
            sys.exit("usage: unicli link probe IFACE [--target IP] [--dry-run]   (an interface of this host)")
        print(f"probing {a.a}: reading port counters, then a burst of pings (takes about a minute)...",
              file=sys.stderr, flush=True)
        r = app.be.call("link_probe", interface=a.a, target=a.target, dry_run=a.dry_run)
        if app.out(r):
            return
        print(f"sent ~{r['rate']} pings/s to {r['target']} from {r['interface']}; the burst crossed:")
        if r["path"]:
            table([[x["label"], f"{x['score']:.2f}", "known link" if x["linked"] else "unexplained",
                    "-" if x["linked"] else f"{x['other_traffic']:.0f}/s"] for x in r["path"]],
                  ["PORT", "MATCH", "", "OTHER TRAFFIC"])
        else:
            print("  no managed port")
        if r["silent"]:
            print("no fresh counters from: " + ", ".join(r["silent"]))
        if r["attach"]:
            print(f"\n{r['interface']} is cabled to {r['attach']['label']}")
            if r["added"]:
                print(f"link {r['added']['a']} ── {r['added']['b']} declared")
            elif a.dry_run:
                print(f"(dry run; to declare it: unicli link add controller:{r['interface']} "
                      f"{r['attach']['device']}:{r['attach']['port']})")
        if r["note"]:
            sys.stdout.flush()
            app.note(r["note"])
        if not r["attach"]:
            sys.exit(3)
        return
    d, p = _port_ref(a.a)
    r = app.be.call("link_remove", device=d, port=p)
    if not app.out(r):
        print(f"removed the declared link on {r['removed']}")


def _read_secret(prompt: str) -> str:
    import getpass
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    pw = getpass.getpass(prompt)
    if getpass.getpass("again: ") != pw:
        raise APIError("the two entries differ")
    return pw


def _radius_server(app: App):
    a = app.a
    sub = a.name or "status"
    if sub not in ("status", "enable", "disable", "new-cert"):
        raise APIError("unicli radius server [status|enable|disable|new-cert] [--listen IP,...] "
                       "[--cert F --key F --ca F]")
    kw = {}
    if a.listen:
        kw["listen"] = [x for x in a.listen.split(",") if x.strip()]
    if a.cert or a.key or a.ca:
        def read(f):
            if not f:
                raise APIError("give --cert, --key and --ca together")
            with open(f) as fh:
                return fh.read()
        kw.update(cert=read(a.cert), key=read(a.key), ca=read(a.ca))
    if sub in ("enable", "disable"):
        kw["enable"] = sub == "enable"
    if sub == "new-cert":
        kw["new_certs"] = True
    r = app.be.call("radius_server", **kw)
    if app.out(r):
        return
    state = ("enabled" if r["enabled"] else "disabled") + (", running" if r["running"] else ", not running")
    print(f"built-in RADIUS server: {state}")
    if r["enabled"]:
        print(f"listening on:  {', '.join(r['listen'])} (UDP 1812 auth, 1813 accounting)")
        print("profile:       local (--radius local on an SSID or a switch's dot1x)")
        print(f"users:         {r['users']} (unicli radius user list)")
        print(f"MAC addresses: {r.get('macs', 0)} (unicli radius mac list)")
        print(f"certificates:  {r.get('certs', 0)} (unicli radius cert list)")
        if r["used_by"]:
            print(f"used by:       {', '.join(r['used_by'])}")
    if r.get("certificate"):
        print(f"certificate:   {r['certificate']['subject']}, expires {r['certificate']['expires']}")
        print(f"CA:            {r['ca']['subject']}, SHA-256 {r['ca']['sha256']}")
    if r["clients"]:
        print("clients:")
        table([[c["name"], c["ip"], c["server"] or "-",
                "ok" if c["reachable"] else "not listening on " + (c["server"] or "a route to it")]
               for c in r["clients"]], ["DEVICE", "ADDRESS", "SERVER ADDRESS", "STATE"])
    if r["recent"]:
        print("recent:")
        for e in r["recent"]:
            print(f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['ts']))}  {e['message']}")


def _radius_user(app: App):
    a = app.a
    sub = a.name or "list"
    if sub == "list":
        r = app.be.call("radius_user_list")
        if app.out(r):
            return
        if not r:
            print("no users; add one with: unicli radius user add NAME [--vlan N]", file=sys.stderr)
            return
        table([[n, u["vlan"] or "-"] for n, u in r.items()], ["USER", "VLAN"])
        return
    if sub not in ("add", "set", "remove") or not a.arg:
        raise APIError("unicli radius user list | add NAME [--vlan N] | set NAME [--vlan N|none] [--password] "
                       "| remove NAME")
    since = time.time() - 1
    if sub == "remove":
        r = app.be.call("radius_user_remove", name=a.arg)
        if not app.out(r):
            print(f"removed user {a.arg}")
        _session_notes(app, since)
        return
    kw = {"name": a.arg, "create": sub == "add"}
    if a.vlan is not None:
        kw["vlan"] = None if a.vlan == "none" else a.vlan
    if sub == "add" or a.password:
        kw["password"] = _read_secret(f"password for {a.arg}: ")
    r = app.be.call("radius_user_set", **kw)
    if not app.out(r):
        u = r[a.arg]
        print(f"user {a.arg}: " + (f"VLAN {u['vlan']}" if u["vlan"] else "the port's or SSID's own VLAN"))
    _session_notes(app, since)


def _session_notes(app: App, since: float) -> None:
    """Print what happened to the sessions of a removed / changed login."""
    sys.stdout.flush()
    for e in app.be.call("events", limit=50):
        m = e["message"] or ""
        if e["kind"] == "radius" and e["ts"] >= since and (
                m.startswith(("ended the session", "could not end", "no session")) or "cannot end" in m):
            app.note(m)


def _radius_mac(app: App):
    a = app.a
    sub = a.name or "list"
    if sub == "list":
        r = app.be.call("radius_mac_list")
        if app.out(r):
            return
        if not r:
            print("no MAC addresses; add one with: unicli radius mac add MAC [--name NAME] [--vlan N]",
                  file=sys.stderr)
            return
        table([[m, x["name"] or "-", x["vlan"] or "-"] for m, x in r.items()], ["MAC", "NAME", "VLAN"])
        return
    if sub not in ("add", "set", "remove") or not a.arg:
        raise APIError("unicli radius mac list | add MAC [--name NAME] [--vlan N] | set MAC [--name NAME] "
                       "[--vlan N|none] | remove MAC")
    since = time.time() - 1
    if sub == "remove":
        r = app.be.call("radius_mac_remove", mac=a.arg)
        if not app.out(r):
            print(f"removed MAC {a.arg}")
        _session_notes(app, since)
        return
    kw = {"mac": a.arg, "create": sub == "add"}
    if a.vlan is not None:
        kw["vlan"] = None if a.vlan == "none" else a.vlan
    if a.mac_name is not None:
        kw["name"] = a.mac_name or None
    r = app.be.call("radius_mac_set", **kw)
    if not app.out(r):
        m = next(k for k in r if k.replace(":", "") == a.arg.lower().replace(":", "").replace("-", "").replace(".", ""))
        x = r[m]
        print(f"MAC {m}" + (f" ({x['name']})" if x["name"] else "") + ": "
              + (f"VLAN {x['vlan']}" if x["vlan"] else "the port's or SSID's own VLAN"))
    _session_notes(app, since)


def _radius_cert(app: App):
    a = app.a
    sub = a.name or "list"
    if sub == "list":
        r = app.be.call("radius_cert_list")
        if app.out(r):
            return
        if not r["certs"]:
            print("no certificates; issue one with: unicli radius cert issue NAME [--vlan N]", file=sys.stderr)
        else:
            table([[n, time.strftime("%Y-%m-%d", time.localtime(c["expires"])), c["vlan"] or "-", c["serial"][:16]]
                   for n, c in r["certs"].items()], ["NAME", "EXPIRES", "VLAN", "SERIAL"])
        if r["revoked"]:
            print(f"{r['revoked']} revoked", file=sys.stderr)
        return
    if sub not in ("issue", "set", "revoke") or not a.arg:
        raise APIError("unicli radius cert list | issue NAME [--vlan N] [--days N] [--format p12|pem] [-o FILE] "
                       "| set NAME --vlan N|none | revoke NAME")
    since = time.time() - 1
    if sub == "revoke":
        r = app.be.call("radius_cert_revoke", name=a.arg)
        if not app.out(r):
            print(f"certificate for {a.arg} revoked")
        _session_notes(app, since)
        return
    if sub == "set":
        if a.vlan is None:
            raise APIError("give --vlan N or --vlan none")
        r = app.be.call("radius_cert_set", name=a.arg, vlan=None if a.vlan == "none" else a.vlan)
        if not app.out(r):
            print(f"certificate for {a.arg}: " + (f"VLAN {a.vlan}" if a.vlan != "none" else "the port's or SSID's own VLAN"))
        _session_notes(app, since)
        return
    import base64
    fmt = a.format or "p12"
    out = a.output or f"{a.arg}.{fmt}"
    if os.path.exists(out):
        raise APIError(f"{out} exists; give another file with -o")
    kw = {"name": a.arg, "format": fmt, "days": a.days or 730}
    if a.vlan is not None and a.vlan != "none":
        kw["vlan"] = a.vlan
    r = app.be.call("radius_cert_issue", **kw)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(base64.b64decode(r["data"]))
    if app.out({k: v for k, v in r.items() if k != "data"} | {"file": out}):
        return
    print(f"certificate for {a.arg} written to {out} (expires "
          f"{time.strftime('%Y-%m-%d', time.localtime(r['expires']))})")
    if r.get("password"):
        print(f"its password: {r['password']}")
    print(f"the device logs in with EAP-TLS, identity {a.arg}; it holds the only copy of the private key")


def cmd_radius(app: App):
    a = app.a
    if a.action == "server":
        return _radius_server(app)
    if a.action == "user":
        return _radius_user(app)
    if a.action == "mac":
        return _radius_mac(app)
    if a.action == "cert":
        return _radius_cert(app)
    if a.action == "ca":
        r = app.be.call("radius_ca")
        if not app.out(r):
            print(r["ca"], end="")
            print(f"# {r['subject']}, expires {r['expires']}, SHA-256 {r['sha256']}", file=sys.stderr)
        return
    if a.action == "list":
        ps = app.be.call("radius_list")
        if app.out(ps):
            return
        if not ps:
            print("no RADIUS profiles; add one with: unicli radius add NAME --auth IP[:PORT] --secret -",
                  file=sys.stderr)
            return
        table([[name, ", ".join(f"{s['ip']}:{s['port']}" for s in p["auth"]),
                ", ".join(f"{s['ip']}:{s['port']}" for s in p["acct"]) or "-"] for name, p in ps.items()],
              ["PROFILE", "AUTHENTICATION", "ACCOUNTING"])
        return
    if not a.name:
        raise APIError(f"give a profile name: unicli radius {a.action} NAME")
    if a.action == "remove":
        r = app.be.call("radius_remove", name=a.name)
        if not app.out(r):
            print(f"removed RADIUS profile {a.name}")
        return
    if a.action == "add" and not a.auth:
        raise APIError("give the authentication server: --auth IP[:PORT]")
    secret = a.secret
    if (a.auth or a.acct) and not secret:
        raise APIError("give the shared secret: --secret SECRET, or --secret - to type it")
    if secret == "-":
        import getpass
        secret = getpass.getpass("shared secret: ")

    def servers(lst, port):
        if lst is None:
            return None
        out = []
        for x in lst:
            ip, _, p = x.partition(":")
            out.append({"ip": ip, "port": int(p) if p.isdigit() else port, "secret": secret})
        return out
    r = app.be.call("radius_set", name=a.name, auth=servers(a.auth, 1812),
                    acct=servers(a.acct if a.acct is None or a.acct != ["none"] else [], 1813))
    if not app.out(r):
        p = r[a.name]
        auth = ", ".join(f"{s['ip']}:{s['port']}" for s in p["auth"])
        acct = ", ".join(f"{s['ip']}:{s['port']}" for s in p["acct"]) or "none"
        print(f"RADIUS profile {a.name}: authentication {auth}; accounting {acct}")


def cmd_site(app: App):
    a = app.a
    if a.action == "list":
        nets = app.be.call("networks")
        if app.out(nets):
            return
        rows = []
        for vid, n in nets.items():
            d = n["dhcp"]
            ss = ", ".join(f"{s['name']}({'+'.join(s['bands'])}"
                           f"{', ' + s['security'] if s.get('security', 'wpa2') != 'wpa2' else ''}"
                           f"{', radius ' + s['radius'] if s.get('radius') else ''}"
                           f"{', vlan from radius ' + s['radius_vlan'] if s.get('radius_vlan', 'off') != 'off' else ''}"
                           f"{', MAC auth' if s.get('mac_auth') else ''}"
                           f"{', hidden' if s['hidden'] else ''})"
                           for s in n["ssids"])
            rows.append(["untagged" if vid == "0" else vid, n["name"] + (" (guest)" if n.get("guest") else ""), n["subnet"] or "-", f"{d['start']}-{d['end']}" if d else "-", ss or "-"])
        table(rows, ["VLAN", "NAME", "ROUTER", "DHCP", "SSIDS"])
        return
    if a.action == "status":
        _site_status(app, a.vid)
        return
    if a.vid is None:
        raise APIError("give a VLAN id or untagged")
    if a.action == "remove":
        if a.ssid:
            r = app.be.call("network_remove_ssid", vlan=a.vid, ssid=a.ssid)
        else:
            r = app.be.call("network_remove", vlan=a.vid)
    else:
        if a.action == "add" and not a.name:
            raise APIError("give a name: unicli site add VLAN|untagged NAME ...")
        dhcp = None
        if a.dhcp is not None:
            if a.dhcp in ("off", "no", "none"):
                dhcp = False
            elif a.dhcp in ("on", "yes", "auto"):
                dhcp = True
            else:
                lo, _, hi = a.dhcp.partition("-")
                dhcp = {"start": lo, "end": hi}
        ssids = None
        if a.ssid:
            pw = a.passphrase
            if pw == "-":
                import getpass
                pw = getpass.getpass(f"passphrase for {a.ssid}: ")
            ssids = [{"name": a.ssid, "passphrase": pw, "bands": a.bands, "hidden": a.hidden or None,
                      "security": a.security, "radius": a.radius, "radius_vlan": a.radius_vlan,
                      "mac_auth": None if a.mac_auth is None else a.mac_auth == "on",
                      "isolation": None if a.isolation is None else a.isolation == "on"}]
        r = app.be.call("network_set", vlan=a.vid, name=a.name, subnet=a.subnet, dhcp=dhcp, ssids=ssids,
                        guest=None if a.guest is None else a.guest == "on")
    _site_converge(app, f"VLAN {a.vid}")
    if app.a.json:
        print(json.dumps({**r, "status": app.be.call("network_status")}, indent=2, default=str))
        return
    _site_status(app, a.vid if a.action != "remove" or a.ssid else None)


def cmd_drivers(app: App):
    ds = app.be.call("drivers")
    if app.out(ds):
        return
    table([[d["name"], d["title"], d["role"] or "-", "yes" if d["discovering"] else "no",
            " ".join(d["capabilities"])] for d in ds], ["DRIVER", "DEVICES", "SITE ROLE", "LISTENING", "CAPABILITIES"])


def _device_rows(devs):
    return [[d["mac"], d["name"], d["model_display"] or d["model"], d["ip"], d["version"],
             d["state"] + ("" if d["in_sync"] in (None, True) else "*"),
             "online" if d["online"] else ("seen " + fmt_ago(d["last_discovered"]) if d["last_discovered"]
                                           and not d["last_seen"] else "offline"),
             fmt_dur(d["uptime"]) if d["online"] else "-"] for d in devs]


def cmd_devices(app: App):
    devs = app.be.call("devices")
    if app.ondemand and not app.a.cached:
        app.refresh(devs)
        devs = app.be.call("devices")
    if app.out(devs):
        return
    if not devs:
        print("no devices known; try 'unicli discover'", file=sys.stderr)
        return
    table(_device_rows(devs), ["MAC", "NAME", "MODEL", "IP", "FIRMWARE", "STATE", "STATUS", "UPTIME"])
    if any(d["in_sync"] is False for d in devs):
        print("* configuration not yet applied", file=sys.stderr)


def cmd_discover(app: App):
    devs = app.be.call("discover", timeout=app.a.wait)
    if app.out(devs):
        return
    if not devs:
        print("no devices answered", file=sys.stderr)
        return
    table(_device_rows(devs), ["MAC", "NAME", "MODEL", "IP", "FIRMWARE", "STATE", "STATUS", "UPTIME"])
    for d in devs:
        if d["state"] == "pending":
            print(f"\nadopt with: unicli adopt {d['mac']}", file=sys.stderr)
            break


def cmd_show(app: App):
    d = app.be.call("device", device=app.a.device)
    app.refresh([d])
    d = app.be.call("device", device=app.a.device)
    if app.out(d):
        return
    order = ["mac", "name", "hostname", "driver", "role", "model_display", "model", "serial", "ip", "netmask",
             "version", "state", "online", "uptime", "cpu", "mem", "ports", "total_max_power", "locating",
             "in_sync", "cfgversion", "desired_cfgversion", "pending_commands", "inform_url",
             "first_seen", "adopted_at", "provisioned_at", "last_seen", "last_discovered"]
    if d.get("role") == "ap":
        order = [k for k in order if k not in ("ports", "total_max_power")]
    for k in order:
        v = d.get(k)
        if k == "role" and v is None:
            continue
        if k in ("first_seen", "adopted_at", "provisioned_at", "last_seen", "last_discovered"):
            v = fmt_ago(v) if v else "-"
        elif k == "uptime":
            v = fmt_dur(v)
        print(f"{k:20} {'-' if v is None else v}")
    u = d.get("uplink")
    if isinstance(u, dict):
        print(f"{'uplink':20} port {u.get('port_idx')} {u.get('speed', '')}Mbps "
              f"{'up' if u.get('up') else 'down'}")
    elif u:
        print(f"{'uplink':20} {u}")
    if d.get("provision_error"):
        print(f"{'provision_error':20} {d['provision_error']}")
    if d.get("login"):  # how UniCLI logs in, where a driver has more than one way
        print(f"{'login':20} {d['login']}")
    if d.get("capabilities"):
        print(f"{'capabilities':20} {' '.join(d['capabilities'])}")
    radios = d.get("radios") or []
    if isinstance(radios, dict):  # Omada: band -> settings
        radios = [{"band": b, **r} for b, r in radios.items()]
    for r in radios:
        if not isinstance(r, dict):
            continue
        extra = [f"channel {r.get('channel') or '-'}"]
        if r.get("clients") is not None:
            extra.append(f"{r['clients']} clients")
        if r.get("max_txpower") is not None:
            extra.append(f"max {r['max_txpower']} dBm")
        if r.get("tx_power") is not None:
            extra.append(f"power {r['tx_power']}")
        if r.get("enabled") is False:
            extra.append("off")
        print(f"{'radio':20} {r.get('band')}{' (' + r['radio'] + ')' if r.get('radio') else ''}: {', '.join(extra)}")
    for v in d.get("ssids") or []:
        if not isinstance(v, dict):
            continue
        if "ssid" in v:  # UniFi: one entry per VAP
            print(f"{'ssid':20} {v.get('ssid')} on {v.get('band')} channel {v.get('channel')}, "
                  f"{v.get('clients') or 0} clients{'' if v.get('up') else ' (down)'}")
        else:
            print(f"{'ssid':20} {v.get('name')} on {'+'.join(v.get('bands') or [])}"
                  + (f", VLAN {v['vlan']}" if v.get("vlan") else ""))
    for n in d.get("lldp") or []:
        print(f"{'lldp neighbor':20} port {n.get('local_port_idx')}: {n.get('chassis_id')} "
              f"{n.get('port_id', '')} {n.get('system_name', '')}")


def cmd_ports(app: App):
    d = app.be.call("device", device=app.a.device)
    app.refresh([d])
    ports = app.be.call("ports", device=app.a.device)
    if app.out(ports):
        return

    def vl(p):
        if p["native_vlan"] is None and not p["vlans"]:
            return "-"
        t = p["tagged"]
        tag = "all" if t == "all" else "none" if t in ("none", [], None) else ",".join(map(str, t))
        return f"{p['native_vlan']}/{tag}"

    rows = []
    for p in ports:
        link = "disabled" if p["enabled"] is False else (
            f"{p['speed']}{'FD' if p['full_duplex'] else 'HD'}" if p["up"] else "down")
        poe = "-"
        if p["poe_capable"]:
            poe = p["poe_mode"] or "?"
            if p["poe_enable"] and p["poe_power"] not in (None, "0.00"):
                poe += f" {float(p['poe_power']):.1f}W"
        rows.append([p["port"], p["name"], link + (" (uplink)" if p["uplink"] else ""), p["stp_state"], poe,
                     vl(p), p["macs"], fmt_bytes(p["rx_bytes"]), fmt_bytes(p["tx_bytes"]),
                     (p["rx_errors"] or 0) + (p["tx_errors"] or 0), p.get("role") or ""])
    table(rows, ["PORT", "NAME", "LINK", "STP", "POE", "VLAN(nat/tag)", "MACS", "RX", "TX", "ERR", "MODE"])


HOST_SORT = {
    "ip": lambda h: ipaddress.IPv4Address(h["ip"]) if h["ip"] else None,
    "mac": lambda h: h["mac"], "name": lambda h: (h["name"] or "").lower() or None,
    "vendor": lambda h: (h["vendor"] or "").lower() or None,
    "vlan": lambda h: int(h["vlan"]) if h["vlan"] is not None else None, "network": lambda h: h["network"],
    "where": lambda h: (h["where"] or "").lower() or None, "link": lambda h: h["link"],
    "signal": lambda h: h["signal"], "dhcp": lambda h: h["dhcp"] or ("reserved" if h["reserved"] else None),
    "seen": lambda h: -(h["last_seen"] or 0) if h["last_seen"] else None,
    "first": lambda h: h["first_seen"], "expire": lambda h: h["expire"]}


def _sort_hosts(hosts: list[dict], keys: str, reverse: bool) -> list[dict]:
    """Stable sort by each key, last key first; hosts without a value go last
    (also when reversed)."""
    out = list(hosts)
    for k in reversed([k.strip().lower() for k in keys.split(",") if k.strip()]):
        if k not in HOST_SORT:
            sys.exit(f"unicli: no sort key {k!r} (one of: {', '.join(HOST_SORT)})")
        f = HOST_SORT[k]
        have = [h for h in out if f(h) is not None]
        have.sort(key=f, reverse=reverse)
        out = have + [h for h in out if f(h) is None]
    return out


CLIENT_ACTIONS = ("reserve", "unreserve", "internet", "mac-auth", "no-mac-auth", "history", "new", "name", "unname")
HISTORY_TEXT = {"new": "first seen", "ip": "address", "moved": "moved", "network": "network", "name": "name",
                "online": "online", "offline": "offline"}


def _history_detail(e: dict) -> str:
    if e["old"] and e["new"]:
        return f"{e['old']} → {e['new']}"
    return e["new"] or e["old"] or ""


def _client_history(app: App) -> None:
    a = app.a
    if len(a.rest) > 1:
        sys.exit("usage: unicli clients history [MAC] [--days N]")
    days = a.days if a.days is not None else (365 if a.rest else 1)
    r = app.be.call("host_history", mac=a.rest[0] if a.rest else None, since=time.time() - days * 86400,
                    limit=a.limit or 500)
    if app.out(r):
        return
    if not r:
        print(f"no recorded changes in the last {fmt_dur(days * 86400)}", file=sys.stderr)
        return
    table([[time.strftime("%Y-%m-%d %H:%M", time.localtime(e["ts"])), e["mac"], e["name"] or "-",
            HISTORY_TEXT.get(e["kind"], e["kind"]), _history_detail(e)] for e in r],
          ["TIME", "MAC", "NAME", "EVENT", "DETAIL"])


def _clients_new(app: App) -> None:
    days = app.a.days if app.a.days is not None else 7
    r = app.be.call("hosts_new", days=days)
    if app.out(r):
        return
    if not r:
        print(f"no new hosts in the last {fmt_dur(days * 86400)}", file=sys.stderr)
        return
    table([[time.strftime("%Y-%m-%d %H:%M", time.localtime(h["first_seen"])), h["mac"], h["ip"] or "-",
            h["name"] or "-", h["vendor"] or ("(random MAC)" if int(h["mac"][:2], 16) & 2 else "-"),
            (f"{h['at']} port {h['port']}" if h["port"] is not None else h["at"] or "-")
            + (f" {h['ssid']}" if h["ssid"] else ""), "yes" if h["online"] else "no"] for h in r],
          ["FIRST SEEN", "MAC", "IP", "NAME", "VENDOR", "WHERE", "ONLINE"])


def _client_action(app: App) -> None:
    """unicli clients reserve|unreserve|mac-auth|no-mac-auth MAC ..."""
    a = app.a
    act, args = a.device, a.rest
    if act == "history":
        return _client_history(app)
    if act == "new":
        return _clients_new(app)
    if act in ("name", "unname"):
        if len(args) < (2 if act == "name" else 1) or (act == "unname" and len(args) > 1):
            sys.exit('usage: unicli clients name MAC "FRIENDLY NAME" | unicli clients unname MAC')
        r = app.be.call("host_label", mac=args[0], label=" ".join(args[1:]) if act == "name" else None)
        if not app.out(r):
            if r["label"]:
                print(f"{r['mac']}: friendly name {r['label']!r}" + (f" (was {r['old']!r})" if r["old"] else "")
                      + (f"; {r['acked']} new-device alert(s) acknowledged" if r.get("acked") else ""))
            else:
                print(f"{r['mac']}: " + ("friendly name removed" if r["old"] else "had no friendly name"))
        return
    if act == "internet":
        if len(args) != 2 or args[1] not in ("on", "off"):
            sys.exit("usage: unicli clients internet MAC on|off   (off: the router blocks it beyond its own "
                     "network; needs a reservation)")
        r = app.be.call("host_internet", mac=args[0], allow=args[1] == "on")
        if not app.out(r):
            print(f"{r['mac']}" + (f" ({r['ip']})" if r.get("ip") else "") + ": "
                  + ("may reach the internet" if r["internet"] else "no internet (DNS, DHCP and the time from the "
                                                                     "router only)")
                  + ("" if r["changed"] else " (already)"))
        if r["changed"]:
            _site_converge(app, "the router's rules")
        return
    usage = {"reserve": "reserve MAC [IP] [--name NAME] [-n VLAN|untagged]", "unreserve": "unreserve MAC",
             "mac-auth": "mac-auth MAC [--vlan N|none] [--name NAME]", "no-mac-auth": "no-mac-auth MAC"}[act]
    if not args or len(args) > (2 if act == "reserve" else 1):
        sys.exit(f"usage: unicli clients {usage}")
    since = time.time() - 1
    if act == "reserve":
        try:
            r = app.be.call("host_reserve", mac=args[0], ip=args[1] if len(args) > 1 else None,
                            name=a.host_name, network=a.network)
        except APIError as e:
            if "name a site network" in str(e):
                raise APIError(f"{e} with -n VLAN|untagged") from None
            raise
        label = "untagged" if r["network"] == "0" else f"VLAN {r['network']}"
        if not app.out(r):
            print(f"{r['mac']}: {r['ip']} reserved on {label}" + (f" as {r['name']}" if r["name"] else ""))
        _site_converge(app, f"DHCP of {label}")
    elif act == "unreserve":
        r = app.be.call("host_unreserve", mac=args[0])
        if not app.out(r):
            print(f"{r['mac']}: reservation removed from "
                  + ", ".join("untagged" if k == "0" else f"VLAN {k}" for k in r["networks"]))
        _site_converge(app, "DHCP")
    elif act == "mac-auth":
        kw = {"mac": args[0], "name": a.host_name}
        if a.host_vlan is not None:
            kw["vlan"] = None if a.host_vlan == "none" else a.host_vlan
        r = app.be.call("host_mac_auth", **kw)
        if not app.out(r):
            print(f"{r['mac']}" + (f" ({r['name']})" if r.get("name") else "") + ": "
                  + ("allowed by MAC authentication, " if r["added"] else "MAC authentication changed, ")
                  + (f"VLAN {r['vlan']}" if r.get("vlan") else "the port's or SSID's own VLAN"))
    else:
        r = app.be.call("host_mac_auth_remove", mac=args[0])
        if not app.out(r):
            print(f"{r['mac']}: removed from MAC authentication")
    _session_notes(app, since)


def cmd_clients(app: App):
    """Every host on the site networks, one row per MAC (the merged view),
    or with --sightings the raw rows: each device that saw each MAC."""
    a = app.a
    if a.device in CLIENT_ACTIONS:
        return _client_action(app)
    if a.rest:
        sys.exit(f"unicli clients: unexpected {' '.join(a.rest)!r} (actions: {', '.join(CLIENT_ACTIONS)})")
    if not a.sightings:
        app.refresh(app.be.call("devices"))
        r = app.be.call("hosts", network=a.network, max_age=a.max_age or 86400, leases=not a.no_leases)
        hosts = r["hosts"]
        if a.device:
            d = app.be.call("device", device=a.device)
            hosts = [h for h in hosts if (d["name"] or d["mac"]) in h["seen_by"] or h["mac"] == d["mac"]]
        if a.at:
            dev, _, port = a.at.partition(":")
            d = app.be.call("device", device=dev)
            name = d["name"] or d["mac"]
            hosts = [h for h in hosts if h.get("at") == name and (not port or str(h.get("port")) == port)]
        if a.wifi or a.wired:
            hosts = [h for h in hosts if h["link"] == ("wifi" if a.wifi else "wired")]
        if a.online:
            hosts = [h for h in hosts if h["online"]]
        if a.unmanaged:
            hosts = [h for h in hosts if not h["managed"]]
        hosts = _sort_hosts(hosts, a.sort, a.reverse)
        if app.out(hosts):
            return
        now = time.time()

        def where(h):
            w = h["where"] or ("via " + ", ".join(h["seen_by"]) if h["seen_by"] else "-")
            if h["link"] == "wifi":
                w += " " + " ".join(str(x) for x in (h["ssid"], h["band"],
                                                     f"{h['signal']} dBm" if h["signal"] is not None else None) if x)
            return w

        def dhcp(h):
            t = h["dhcp"] or ("reserved" if h["reserved"] else "-")
            if h["reserved"] and h["dhcp"] != "fixed":
                t += f" (res {h['reserved']})"
            if h.get("internet") is False:
                t += ", no internet"
            return t
        table([[h["mac"], h["ip"] or "-", h["name"] or "-", (h["vendor"] or "-")[:24],
                "untagged" if h["vlan"] == "0" else (h["vlan"] or "-"), where(h), dhcp(h), h["mac_auth"] or "-",
                ("now" if h["online"] else fmt_ago(h["last_seen"])) if h["last_seen"] else "not seen"]
               for h in hosts],
              ["MAC", "IP", "NAME", "VENDOR", "VLAN", "WHERE", "DHCP", "MAC AUTH", "SEEN"])
        for w in r["warnings"]:
            app.note(f"warning: {w}")
        app.note(f"{len(hosts)} host(s); {sum(1 for h in hosts if h['online'])} online")
        return
    if app.a.device:
        d = app.be.call("device", device=app.a.device)
        app.refresh([d])
    else:
        app.refresh(app.be.call("devices"))
    rows = app.be.call("clients", device=app.a.device, max_age=app.a.max_age or 300)
    if not app.a.all:
        rows = [r for r in rows if not r["uplink"]]
    if app.out(rows):
        return
    names = {d["mac"]: d["name"] or d["mac"] for d in app.be.call("devices")}
    table([[r["mac"], r["ip"], names.get(r["device"], r["device"]), "-" if r["port"] is None else r["port"],
            "-" if r["vlan"] is None else "untagged" if r["vlan"] == 0 else r["vlan"], fmt_ago(r["first_seen"]),
            fmt_ago(r["last_seen"])] for r in rows],
          ["MAC", "IP", "SEEN ON", "PORT", "VLAN", "FIRST SEEN", "LAST SEEN"])
    if not app.a.all:
        app.note("(MACs learned on uplink ports hidden; use --all)")


def cmd_adopt(app: App):
    """Adopt one or more devices; every adoption is started before waiting."""
    started = []
    for dev in app.a.device:
        try:
            r = app.be.call("adopt", device=dev, username=app.a.username, password=app.a.password,
                            driver=app.a.driver, template=app.a.template)
        except APIError as e:
            if len(app.a.device) == 1:
                raise
            print(f"unicli: {dev}: {e}", file=sys.stderr)
            app.rc = 1
            continue
        if r.get("inform_url"):
            app.note(f"adopting {r['mac']} -> {r['inform_url']}" + (f"  [{r['ssh']}]" if r.get("ssh") else ""))
        else:
            app.note(f"adopted {r['mac']}" + (f"; {r['note']}" if r.get("note") else ""))
        if r.get("template_applied"):
            app.note(f"{r['mac']}: template {r['template_applied']} applied" +
                     "".join(f"\n  warning: {w}" for w in r.get("warnings") or []))
        elif r.get("template_error"):
            print(f"unicli: {r['mac']}: template not applied: {r['template_error']}", file=sys.stderr)
            app.rc = 1
        elif r.get("template"):
            app.note(f"{r['mac']}: template {r['template']} will be applied once the device reports its ports")
        started.append(r)
    for r in started:
        app.finish(r, "adopt", timeout=max(app.a.timeout, 120))


def cmd_template(app: App):
    a = app.a
    if a.action == "list":
        ts = app.be.call("templates")
        if app.out(ts):
            return
        rows = []
        for name, t in ts.items():
            ports = t["config"].get("ports") or {}
            vl = ",".join(sorted(t["config"].get("vlans") or {}, key=int)) or "-"
            rows.append([name, t.get("name") or "-", t.get("model") or "-", vl, len(ports),
                         len(t["pending"]) or "", t["description"]])
        table(rows, ["TEMPLATE", "NAMES", "SAVED FROM", "VLANS", "PORT RULES", "PENDING", "DESCRIPTION"])
        return
    if not a.name:
        raise APIError(f"template {a.action} needs a template name")
    if a.action == "show":
        print(json.dumps(app.be.call("template_get", name=a.name), indent=2))
    elif a.action == "save":
        if not a.device:
            raise APIError("template save NAME DEVICE")
        r = app.be.call("template_save", name=a.name, device=a.device, description=a.description,
                        name_pattern=a.names)
        if not app.out(r):
            print(f"template {a.name} saved ({len(r['config'].get('ports') or {})} port rules); "
                  f"see it with: unicli template show {a.name}")
    elif a.action == "load":
        if a.file is None and a.device:  # template load NAME FILE
            a.file = a.device
        if a.file is None and sys.stdin.isatty():
            raise APIError("template load NAME FILE (or -f FILE, or the JSON on stdin)")
        try:
            if a.file in (None, "-"):
                data = json.load(sys.stdin)
            else:
                with open(a.file) as f:
                    data = json.load(f)
        except ValueError as e:
            raise APIError(f"template is not valid JSON: {e}") from None
        if a.description is not None:
            data["description"] = a.description
        if a.names is not None:
            data["name"] = a.names
        r = app.be.call("template_set", name=a.name, template=data)
        if not app.out(r):
            print(f"template {a.name} saved")
    elif a.action == "remove":
        r = app.be.call("template_remove", name=a.name)
        if not app.out(r):
            print(f"template {a.name} removed")
    elif a.action == "apply":
        if not a.device:
            raise APIError("template apply NAME DEVICE...")
        for dev in [a.device] + a.more:
            r = app.be.call("template_apply", name=a.name, device=dev, dry_run=a.dry_run)
            for w in r.get("warnings") or []:
                app.note(f"{dev}: warning: {w}")
            if a.dry_run:
                print(json.dumps(r["config"], indent=2))
                continue
            _apply(app, r, "template")


def cmd_forget(app: App):
    r = app.be.call("forget", device=app.a.device, reset=not app.a.keep_config)
    if r.get("removed"):
        if not app.out({**r, "result": "done"}):
            print(f"{r['mac']} " + ("factory reset and removed" if r.get("reset") else "removed"))
        return
    app.note(f"factory reset queued for {r['mac']}")
    app.finish(r, "forget")


def _vid(v: str) -> int:
    from .networks import parse_vid
    try:
        return parse_vid(v)
    except APIError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def cmd_serve(app: App):
    nets = app.a.networks
    r = app.be.call("serve", device=app.a.device, networks=nets)
    if app.out(r):
        return
    sn = r["site_networks"]
    label = lambda v: "untagged" if str(v) == "0" else f"VLAN {v}"
    what = "all site networks" if sn is True else "no site networks" if sn is False else ", ".join(label(v) for v in sn)
    print(f"{r['name'] or r['mac']}: {what}" + (f" (now: {', '.join(label(v) for v in r['serves'])})"
                                                if sn is True and r["serves"] else ""))


MESH_ADOPT_WAIT = 15 * 60


def _mesh_adopt(app: App):
    if len(app.a.args) not in (1, 2):
        sys.exit("usage: unicli mesh adopt MAC [PARENT]")
    r = app.be.call("mesh_adopt", device=app.a.args[0], via=app.a.args[1] if len(app.a.args) == 2 else "auto")
    if app.a.no_wait and not app.ondemand:
        if not app.out(r):
            print(f"{r['mac']}: mesh offered via {', '.join(r['via'])} for {r['seconds'] // 60} min; "
                  "adopt it with 'unicli adopt' once it informs")
        return
    # The AP may take a few minutes after reading the offer to join (6.6.73:
    # 4.5 and 6.5 min seen), and may first hear it late: renew the offer
    # until it informs, for up to MESH_ADOPT_WAIT.
    app.note(f"{r['mac']}: mesh offered via {', '.join(r['via'])}; waiting for it to join and inform "
             f"(up to {MESH_ADOPT_WAIT // 60} min)...")
    start = offered = time.time()
    end = start + MESH_ADOPT_WAIT
    while time.time() < end:
        d = next((x for x in app.be.call("devices") if x["mac"] == r["mac"]), None)
        if d and d.get("online") and d["state"] in ("pending", "adopted"):
            break
        if time.time() - offered > r["seconds"] - 15:
            app.be.call("mesh_adopt", device=r["mac"], via=app.a.args[1] if len(app.a.args) == 2 else "auto")
            offered = time.time()
        time.sleep(5)
    else:
        sys.exit(f"unicli: {r['mac']} did not join the mesh: check that it is factory-default, powered, "
                 "and within reach of the parent (unicli mesh status lists the ones heard)")
    if d["state"] == "adopted":
        print(f"{r['mac']}: already adopted")
        return
    app.a.device, app.a.username, app.a.password, app.a.driver, app.a.template = [r["mac"]], None, None, None, None
    cmd_adopt(app)


def cmd_dhcp(app: App):
    a = app.a
    args = a.args
    if a.action == "status":
        r = app.be.call("dhcp")
        if app.out(r):
            return
        rows = []
        for vid, n in r["networks"].items():
            servers = n["servers"] or [None]
            for i, sv in enumerate(servers):
                rows.append([("untagged" if vid == "0" else vid) if i == 0 else "", n["name"] if i == 0 else "",
                             "-" if sv is None else sv["device_name"],
                             "-" if sv is None else sv["backend"],
                             "-" if sv is None else f"{sv['start']}-{sv['end']}",
                             "-" if sv is None else str(sv["fixed"]),
                             "-" if sv is None else ("UniCLI" if sv["ours"] else "router's own"),
                             "-" if sv is None else ("yes" if sv["active"] else "NO: " + sv["why"])])
        table(rows, ["VLAN", "NAME", "SERVER", "BACKEND", "RANGE", "FIXED", "MADE BY", "SERVING"])
        for vid, n in r["networks"].items():
            for w in n["warnings"]:
                print(f"warning: {w}")
        if r["other"]:
            print("\nother DHCP ranges (not on a site network):")
            table([[s["device_name"], s["interface"], s["backend"], f"{s['start']}-{s['end']}", str(s["fixed"]),
                    "yes" if s["active"] else "NO: " + s["why"]] for s in r["other"]],
                  ["SERVER", "INTERFACE", "BACKEND", "RANGE", "FIXED", "SERVING"])
        if any(n["warnings"] for n in r["networks"].values()):
            app.rc = app.rc or EXIT_UNCONFIRMED
        return
    if a.action == "probe":
        if len(args) > 1 or (args and a.interface):
            sys.exit("usage: unicli dhcp probe [VLAN|untagged | --interface IFACE] [--wait S]")
        r = app.be.call("dhcp_probe", network=args[0] if args else None, interface=a.interface,
                        timeout=a.wait)
        if app.out(r):
            return
        rows = []
        for e in r.values():
            net = ("untagged" if e["network"] == "0" else e["network"]) if e["network"] is not None else "-"
            for i, o in enumerate(e["offers"] or [None]):
                first = i == 0
                rows.append([net if first else "", (e["interface"] or "-") if first else "",
                             "-" if o is None else (o["server"] or o["from"]),
                             "-" if o is None else (o.get("from_mac") or "?"),
                             "-" if o is None else o["ip"],
                             "-" if o is None else (o["router"] or "-"),
                             "-" if o is None else ",".join(o["dns"]) or "-",
                             "-" if o is None or o["lease"] is None else
                             o["lease"] if isinstance(o["lease"], str) else fmt_dur(o["lease"]),
                             "-" if o is None else (o["known"] or ("UNKNOWN" if e["network"] is not None else "-"))])
        table(rows, ["NETWORK", "INTERFACE", "SERVER", "SERVER MAC", "OFFERED", "ROUTER", "DNS", "LEASE",
                     "EXPECTED"])
        warnings = [w for e in r.values() for w in e["warnings"]]
        for w in warnings:
            print(f"warning: {w}")
        if warnings:
            app.rc = EXIT_UNCONFIRMED
        sys.stdout.flush()
        app.note("(each probe used a made-up MAC and took no lease)")
        return
    if a.action == "leases":
        if len(args) > 1:
            sys.exit("usage: unicli dhcp leases [VLAN|untagged]")
        r = app.be.call("dhcp_leases", network=args[0] if args else None)
        if app.out(r):
            return
        now = time.time()

        def left(le):
            if not le["active"]:
                return "expired"
            if not le["expire"]:
                return "never"
            return "ended" if le["expire"] <= now else fmt_dur(le["expire"] - now)
        table([["untagged" if le.get("vid") == "0" else (le.get("vid") or "-"), le["ip"], le["mac"] or "-",
                le["hostname"] or "-", le["device"] or "-", le["where"] or "-", left(le),
                "fixed" if le["fixed"] else "", f"{le['server']} {le['backend']}"] for le in r],
              ["VLAN", "IP", "MAC", "HOSTNAME", "UNICLI DEVICE", "WHERE", "EXPIRES IN", "", "SERVER"])
        print(f"{len(r)} lease(s)", file=sys.stderr)
        return
    if a.action == "log":
        if len(args) > 1:
            sys.exit("usage: unicli dhcp log [MAC|IP|TEXT] [--follow] [--limit N]")
        q = args[0] if args else None
        evs = app.be.call("dhcp_log", query=q, limit=a.limit)
        if app.out(evs):
            return

        def show(e):
            t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])) if e.get("ts") else str(e.get("when"))
            net = ("untagged" if e.get("vid") == "0" else f"vlan {e['vid']}") if e.get("vid") else (e.get("interface") or "")
            print(f"{t}  {e['event']:<8} {e.get('ip') or '-':<15} {e.get('mac') or '-':<17} "
                  f"{e.get('hostname') or '':<20} {net:<9} {e['server']} {e['backend']}"
                  + (f"  {e['detail']}" if e.get("detail") else ""), flush=True)
        seen = set()
        for e in evs:
            seen.add((e.get("ts"), e["event"], e.get("ip"), e.get("mac"), e["backend"]))
            show(e)
        if not a.follow:
            return
        last = max((e.get("ts") or 0 for e in evs), default=time.time() - 60)
        try:
            while True:
                time.sleep(3)
                for e in app.be.call("dhcp_log", query=q, limit=100, since=last - 1):
                    k = (e.get("ts"), e["event"], e.get("ip"), e.get("mac"), e["backend"])
                    if k in seen:
                        continue
                    seen.add(k)
                    show(e)
                    last = max(last, e.get("ts") or 0)
        except KeyboardInterrupt:
            return
    if a.action == "takeover":
        if len(args) != 1:
            sys.exit("usage: unicli dhcp takeover VLAN|untagged [--router ROUTER] [--yes]")
        plan = app.be.call("dhcp_takeover", vlan=args[0], router=a.router, dry_run=True)
        if not a.yes:
            if app.out(plan):
                return
            lbl = "untagged" if plan["vlan"] == "0" else f"VLAN {plan['vlan']}"
            print(f"{lbl}: UniCLI would take over the DHCP of {plan['router']} on {plan['interface']}:")
            print(f"  subnet {plan['subnet']}, range {plan['range']['start']}-{plan['range']['end']} "
                  f"(unchanged: clients keep their addresses)")
            print(f"  served by {plan['backend_now']} now, by {plan['backend_after']} after"
                  + (" (the router's dhcp_server setting)" if plan["backend_now"] != plan["backend_after"] else ""))
            for r in plan["reservations"]:
                print(f"  fixed address {r['ip']} for {r['mac']}" + (f" ({r['name']})" if r["name"] else ""))
            for r in plan["kept"]:
                print(f"  left alone: {r['ip']} for {r['mac']} ({r['why']}: not managed by UniCLI)")
            print("the router's own range and these fixed addresses are replaced by UniCLI's; add --yes to do it")
            return
        app.be.call("dhcp_takeover", vlan=args[0], router=a.router)
        _site_converge(app, f"DHCP of {args[0]}")
        _site_status(app, str(0 if args[0] == "untagged" else args[0]))
        return
    if a.action == "reserve":
        if len(args) not in (3, 4):
            sys.exit("usage: unicli dhcp reserve VLAN|untagged MAC IP [NAME]")
        app.be.call("dhcp_reserve", vlan=args[0], mac=args[1], ip=args[2], name=args[3] if len(args) == 4 else "")
    elif a.action == "unreserve":
        if len(args) != 2:
            sys.exit("usage: unicli dhcp unreserve VLAN|untagged MAC")
        app.be.call("dhcp_unreserve", vlan=args[0], mac=args[1])
    _site_converge(app, f"DHCP of {args[0]}")
    _site_status(app, str(0 if args[0] == "untagged" else args[0]))


def cmd_mesh(app: App):
    if app.a.action == "adopt":
        return _mesh_adopt(app)
    if app.a.action == "pin":
        if len(app.a.args) != 2:
            sys.exit("usage: unicli mesh pin ACCESS-POINT PARENT|auto")
        r = app.be.call("mesh_pin", device=app.a.args[0], parent=app.a.args[1])
    else:
        if app.a.args:
            sys.exit(f"unicli mesh {app.a.action}: no further arguments")
        r = app.be.call("mesh", action=app.a.action)
    if app.out(r):
        return
    print(f"wireless mesh: {'on' if r['enabled'] else 'off'}" + (f" (backhaul {r['essid']}, hidden)" if r["enabled"] else ""))
    table([[a["name"] or a["mac"], {True: "yes", False: "no", None: "?"}[a["takes_part"]],
            a["uplink"] + (f" via {a.get('parent') or a.get('parent_bssid')}" if a["uplink"] == "wireless" else ""),
            a.get("pinned") or "auto"]
           for a in r["aps"]], ["ACCESS POINT", "MESH", "UPLINK", "PREFERRED PARENT"])
    if r.get("candidates"):
        print("\nfactory-default access points heard over the air (unicli mesh adopt MAC):")
        table([[c["mac"], c.get("model") or "?",
                ", ".join(f"{h['name'] or h['mac']} ({h['signal']} dBm)" if h.get("signal") is not None
                          else (h["name"] or h["mac"]) for h in c["heard_by"])]
               for c in r["candidates"]], ["MAC", "MODEL", "HEARD BY"])


def cmd_login(app: App):
    r = app.be.call("login", device=app.a.device)
    if app.out(r):
        return
    if r.get("password") is None:
        print(f"{r['mac']}: {r['note']}")
    else:
        print(f"{r['mac']} ({r['note']})\nusername: {r['username'] or '(none)'}\npassword: {r['password']}")


def cmd_omada_radio(app: App):
    dfs = None if app.a.dfs is None else app.a.dfs == "on"
    r = app.be.call("omada_radio", device=app.a.device, band=app.a.band, dfs=dfs)
    if not app.out(r):
        print(f"{r['mac']} {r['band']}: radar-detection (DFS) channels {'allowed' if r['dfs'] else 'avoided'}"
              + ("" if dfs is None else " -- the access point takes it in about a minute (radios restart)"))


def cmd_omada_mode(app: App):
    if not app.a.yes:
        raise SystemExit("this resets the access point's own settings: in controller mode it runs only what UniCLI "
                         "sends, and back in standalone mode it starts from factory settings. Add --yes to go ahead.")
    r = app.be.call("omada_mode", device=app.a.device, mode=app.a.eap_mode)
    if not app.out(r):
        print(f"{r['mac']}: {r['mode']} mode" + (" -- adopted when it next announces itself (about 15 s); "
                                                 "'unicli show' follows it" if r["mode"] == "controller" else ""))


def _simple(method, label):
    def run(app: App):
        params = {"device": app.a.device}
        if method == "locate":
            params["on"] = not app.a.off
        if method == "power_cycle":
            params["port"] = app.a.port
        if method == "clear_counters":
            params["port"] = app.a.port
        r = app.be.call(method, **params)
        app.finish(r, label)
    return run


def cmd_upgrade(app: App):
    """unicli upgrade DEVICE [DEVICE...] --url URL | --file FILE: with several
    devices they all get the same image; a URL is downloaded once (by the
    controller, unless --fetch device)."""
    if bool(app.a.url) == bool(app.a.file):
        raise APIError("give exactly one of --url or --file")
    f = os.path.abspath(app.a.file) if app.a.file else None
    refs = [app.a.device, *(app.a.more or [])]
    devs = [app.be.call("device", device=r) for r in refs]
    if len({d["mac"] for d in devs}) != len(devs):
        raise APIError("a device is named twice")
    fetch = app.a.fetch or (app.be.call("firmware_config")["fetch"] if app.a.url else None)
    if app.a.url and fetch == "controller":
        app.note("upgrade: the controller fetches the image (once for all devices)...")
        e = app.be.call("firmware_fetch", url=app.a.url, sha256=app.a.sha256)
        app.note(f"upgrade: {'already downloaded' if e['cached'] else 'downloaded'} {e['name']} "
                 f"({e['size'] / 1048576:.1f} MB, sha256 {e['sha256'][:16]}...)")
    start = time.time()
    queued = []
    for d in devs:
        r = app.be.call("upgrade", device=d["mac"], url=app.a.url, file=f, sha256=app.a.sha256, fetch=fetch)
        queued.append((d, r))
    app.note("the device downloads and flashes the firmware, then reboots (several minutes)" if len(devs) == 1
             else f"{len(devs)} devices download and flash the firmware, then reboot (several minutes)")
    timeout = max(app.a.timeout, 600)
    results = {}
    for d, r in queued:
        if len(devs) > 1:
            app.note(f"upgrade: {d['name'] or d['mac']}")
        res = app.deliver(r["mac"], "upgrade", max(30, start + timeout - time.time()), done="the device has the image")
        if res == "done":
            res = _upgrade_settle(app, r["mac"], d.get("version"), start, start + timeout)
        results[r["mac"]] = {**r, "result": res}
    if app.a.json:
        out = next(iter(results.values())) if len(results) == 1 else list(results.values())
        print(json.dumps(out, indent=2, default=str))


def _upgrade_settle(app: App, mac: str, old: str | None, start: float, end: float) -> str:
    """After the device took the image: wait until it runs again.

    Delivering the command only means the device has the image; it still
    has to flash it and restart. Done when it reports another firmware
    version, or (same version flashed again, or an image it refused) when
    it reports a restart after the upgrade was asked for."""
    app.note(f"upgrade: waiting for it to flash and restart (now {old or 'unknown version'})...")
    restarted = False
    while True:
        cur = app.be.call("device", device=mac)
        if cur.get("version") and cur["version"] != old:
            app.note(f"upgrade: done, now running {cur['version']}")
            return "done"
        if not restarted:
            restarted = any(e["kind"] == "restarted" and e["ts"] >= start
                            for e in app.be.call("events", device=mac, limit=20))
        if restarted and cur.get("online"):
            app.note(f"upgrade: the device restarted but still reports {old}; "
                     f"it may have refused the image (see unicli events {mac})")
            app.rc = EXIT_UNCONFIRMED
            return "unchanged"
        if time.time() >= end:
            app.note(f"upgrade: the device has not come back with new firmware yet (still {cur.get('version')}); "
                     f"check unicli devices")
            app.rc = EXIT_UNCONFIRMED
            return "unconfirmed"
        # also asks for fresh status, so on-demand mode sees the restart too
        app.be.call("wait", device=mac, timeout=min(10, max(1, end - time.time())),
                    inform_after=time.time(), kick=True)


def _apply(app: App, r: dict, what: str):
    app.finish(r, what)


def cmd_port(app: App):
    ch = {}
    a = app.a
    if a.name is not None:
        ch["name"] = a.name
    if a.enable is not None:
        ch["enabled"] = a.enable
    if a.poe is not None:
        ch["poe"] = a.poe
    if a.native_vlan is not None:
        ch["native_vlan"] = None if a.native_vlan == "none" else int(a.native_vlan)
    if a.tagged is not None:
        ch["tagged"] = a.tagged if a.tagged in ("all", "none") else [int(x) for x in a.tagged.split(",") if x]
    if a.isolation is not None:
        ch["isolation"] = a.isolation
    if a.speed is not None:
        ch["speed"] = a.speed
    if a.dot1x is not None:
        ch["dot1x"] = a.dot1x
    if not ch:
        raise APIError("nothing to change (see unicli port --help)")
    r = app.be.call("set_port", device=a.device, port=a.port, changes=ch)
    _apply(app, r, f"port {a.port}")


def cmd_vlan(app: App):
    a = app.a
    if a.action == "list":
        cfg = app.be.call("get_config", device=a.device)
        if app.out(cfg["vlans"]):
            return
        rows = []
        for vid in sorted(cfg["vlans"], key=int):
            untag, tag = [], []
            for pidx, p in sorted(cfg["ports"].items(), key=lambda kv: int(kv[0])):
                t = p.get("tagged", "all")
                if p.get("native_vlan") == int(vid):
                    untag.append(pidx)
                elif t == "all" or (isinstance(t, list) and int(vid) in t):
                    tag.append(pidx)
            rows.append([vid, cfg["vlans"][vid].get("name", ""), ",".join(untag) or "-", ",".join(tag) or "-",
                         "yes" if int(vid) == int(cfg.get("management_vlan", 1)) else ""])
        table(rows, ["VLAN", "NAME", "UNTAGGED", "TAGGED", "MGMT"])
        return
    if a.vid is None:
        raise APIError("give a VLAN id or untagged")
    r = app.be.call("set_vlan", device=a.device, vlan=a.vid, name=a.name, remove=a.action == "remove")
    _apply(app, r, f"vlan {a.vid}")


def _ports_list(v: str) -> list[int]:
    out = []
    for part in v.split(","):
        lo, _, hi = part.strip().partition("-")
        lo_i, hi_i = int(lo), int(hi or lo)
        if lo_i < 1 or hi_i < lo_i:
            raise ValueError(v)
        out += list(range(lo_i, hi_i + 1))
    return out


def cmd_network(app: App):
    a = app.a
    if a.net_mode is None:
        net = app.be.call("get_section", device=a.device, section="network")
        if app.out(net):
            return
        if net["mode"] == "dhcp":
            print("mode     dhcp")
        else:
            print(f"mode     static\naddress  {net['ip']}\ngateway  {net['gateway']}\n"
                  f"dns      {', '.join(net.get('dns') or []) or '-'}")
        return
    if a.net_mode == "dhcp":
        net = {"mode": "dhcp"}
    else:
        if not a.address or not a.gateway:
            raise APIError("static needs ADDRESS/PREFIX and --gateway")
        net = {"mode": "static", "ip": a.address, "gateway": a.gateway,
               "dns": [d for d in (a.dns or "").split(",") if d]}
    r = app.be.call("set_section", device=a.device, section="network", value=net)
    app.note("the device will move to " + (a.address.split("/")[0] if a.net_mode == "static"
                                            else "a DHCP address") + "; UniCLI follows it there")
    _apply(app, r, "network")


def cmd_lag(app: App):
    a = app.a
    lags = app.be.call("get_section", device=a.device, section="lags") or {}
    if a.action == "list":
        if app.out(lags):
            return
        if not lags:
            app.note("no link aggregation groups")
            return
        table([[lid, ",".join(map(str, lag["ports"])), "LACP active"] for lid, lag in sorted(lags.items())],
              ["LAG", "PORTS", "MODE"])
        return
    if a.id is None:
        raise APIError("give a LAG id (1-4)")
    if a.action == "remove":
        if str(a.id) not in lags:
            raise APIError(f"lag {a.id} does not exist")
        del lags[str(a.id)]
    else:
        if not a.ports:
            raise APIError("give --ports, e.g. --ports 2,3")
        lags[str(a.id)] = {"ports": _ports_list(a.ports)}
    _apply(app, app.be.call("set_section", device=a.device, section="lags", value=lags), f"lag {a.id}")


def cmd_mirror(app: App):
    a = app.a
    if a.off:
        val = None
    elif a.source is None:
        m = app.be.call("get_section", device=a.device, section="mirror")
        if not app.out(m):
            if m:
                print(f"port {m['source']} mirrored to port {m['destination']}")
            else:
                app.note("no port mirroring")
        return
    else:
        if a.destination is None:
            raise APIError("give SOURCE and DESTINATION ports")
        val = {"source": a.source, "destination": a.destination}
    _apply(app, app.be.call("set_section", device=a.device, section="mirror", value=val), "mirror")


def cmd_dot1x(app: App):
    a = app.a
    cur = app.be.call("get_section", device=a.device, section="dot1x") or {}
    changed = False
    if a.enable is not None:
        cur["enabled"], changed = a.enable, True
    if a.radius and len(a.radius) == 1 and "," not in a.radius[0] and not re.match(r"^[\d.]+$", a.radius[0]):
        cur.pop("radius", None)
        cur["profile"], changed = a.radius[0], True
    elif a.radius:
        cur.pop("profile", None)
        servers = []
        for spec in a.radius:
            ip, _, rest = spec.partition(",")
            kv = dict(x.split("=", 1) for x in rest.split(",") if x)
            servers.append({"ip": ip, "secret": kv.get("secret", ""),
                            "auth_port": int(kv.get("auth_port", 1812)),
                            "acct_port": int(kv.get("acct_port", 1813))})
        cur["radius"], changed = servers, True
    if a.guest_vlan is not None:
        cur["guest_vlan"], changed = (None if a.guest_vlan in ("none", "0") else int(a.guest_vlan)), True
    if a.dynamic_vlan is not None:
        cur["dynamic_vlan"], changed = a.dynamic_vlan, True
    if not changed:
        if app.out(cur):
            return
        print(f"enabled       {'yes' if cur.get('enabled') else 'no'}")
        if cur.get("profile"):
            print(f"radius        profile {cur['profile']}" + (" (built-in server)" if cur["profile"] == "local" else ""))
        for r in cur.get("radius", []):
            print(f"radius        {r['ip']} auth {r['auth_port']} acct {r['acct_port']} (secret set)")
        print(f"guest vlan    {cur.get('guest_vlan') or '-'}")
        print(f"dynamic vlan  {'yes' if cur.get('dynamic_vlan') else 'no'}")
        cfg = app.be.call("get_config", device=a.device)
        modes = {}
        for pidx, p in sorted(cfg["ports"].items(), key=lambda kv: int(kv[0])):
            modes.setdefault(p.get("dot1x") or "force_authorized", []).append(pidx)
        for m, ps in modes.items():
            print(f"{m:<20}ports {','.join(ps)}")
        return
    _apply(app, app.be.call("set_section", device=a.device, section="dot1x", value=cur), "dot1x")


def _acl_rule_text(kind: str, r: dict) -> str:
    if kind == "ip":
        t = f"{r['action']:<6} {r['proto']:<3} {r['src']}"
        if r["proto"] != "ip":
            t += f" port {r['src_port']}"
        t += f" -> {r['dst']}"
        if r["proto"] != "ip":
            t += f" port {r['dst_port']}"
        return t
    t = f"{r['action']:<6} {r['src']}"
    if r["src"] != "any" and r.get("src_mask") != "ff:ff:ff:ff:ff:ff":
        t += f"/{r['src_mask']}"
    t += f" -> {r['dst']}"
    if r["dst"] != "any" and r.get("dst_mask") != "ff:ff:ff:ff:ff:ff":
        t += f"/{r['dst_mask']}"
    if r.get("ethertype"):
        t += f" ethertype {r['ethertype']}"
    if r.get("vlan"):
        t += f" vlan {r['vlan']}"
    return t


def cmd_acl(app: App):
    a = app.a
    acl = app.be.call("get_section", device=a.device, section="acl") or {"ip": [], "mac": []}
    if a.action == "list":
        if app.out(acl):
            return
        if not acl["ip"] and not acl["mac"]:
            app.note("no ACL rules (all traffic permitted)")
            return
        for kind in ("ip", "mac"):
            for i, r in enumerate(acl[kind], 1):
                print(f"{kind:<4}{i:>3}  {_acl_rule_text(kind, r)}")
        app.note("rules apply to every port, first match wins; anything else is permitted")
        return
    if a.action == "remove":
        if a.kind is None or a.index is None:
            raise APIError("usage: acl DEVICE remove ip|mac INDEX")
        rules = acl[a.kind]
        if not 1 <= a.index <= len(rules):
            raise APIError(f"no {a.kind} rule {a.index}")
        del rules[a.index - 1]
    elif a.action == "clear":
        acl = {"ip": [], "mac": []}
    else:  # add
        if a.kind is None:
            raise APIError("usage: acl DEVICE add ip|mac --action deny ...")
        if a.kind == "ip":
            rule = {"action": a.rule_action, "proto": a.proto or "ip", "src": a.src or "any",
                    "dst": a.dst or "any"}
            if rule["proto"] != "ip":
                rule["src_port"] = a.src_port or "any"
                rule["dst_port"] = a.dst_port or "any"
        else:
            rule = {"action": a.rule_action, "src": a.src or "any", "dst": a.dst or "any"}
            if a.src_mask:
                rule["src_mask"] = a.src_mask
            if a.dst_mask:
                rule["dst_mask"] = a.dst_mask
            if a.ethertype:
                rule["ethertype"] = a.ethertype
            if a.vlan:
                rule["vlan"] = a.vlan
        pos = len(acl[a.kind]) if a.index is None else a.index - 1
        acl[a.kind].insert(pos, rule)
    _apply(app, app.be.call("set_section", device=a.device, section="acl", value=acl), "acl")


def cmd_tui(app: App):
    if not sys.stdout.isatty():
        raise APIError("tui needs a terminal")
    from . import tui
    tui.run(app.be, app.settings, device=app.a.device,
            interval=app.a.interval or (2.0 if app.be.mode == "service" else 3.0))


def cmd_config(app: App):
    a = app.a
    if a.action == "show":
        print(json.dumps(app.be.call("get_config", device=a.device), indent=2))
    elif a.action == "set":
        if not a.assignments:
            raise APIError("give key=value pairs, e.g. stp.priority=4096 name=core")
        r = None
        for asg in a.assignments:
            k, _, v = asg.partition("=")
            r = app.be.call("set", device=a.device, key=k, value=parse_value(v))
        _apply(app, r, "config")
    elif a.action == "load":
        try:
            if a.file in (None, "-"):
                data = json.load(sys.stdin)
            else:
                with open(a.file) as f:
                    data = json.load(f)
        except ValueError as e:
            raise APIError(f"configuration is not valid JSON: {e}") from None
        _apply(app, app.be.call("set_config", device=a.device, config=data), "config")
    elif a.action == "provision":
        _apply(app, app.be.call("provision", device=a.device), "provision")


def cmd_raw(app: App):
    d = app.be.call("device", device=app.a.device)
    app.refresh([d])
    print(json.dumps(app.be.call("raw", device=app.a.device), indent=2))


def cmd_stats(app: App):
    a = app.a
    st = app.be.call("stats", device=a.device, port=a.port, since=parse_since(a.since))
    if app.out(st):
        return
    dev = st["device"]
    if dev:
        cpu = [r["cpu"] for r in dev if r["cpu"] is not None]
        mem = [r["mem"] for r in dev if r["mem"] is not None]
        poe = [r["poe_budget_used"] for r in dev if r["poe_budget_used"] is not None]
        print(f"{len(dev)} samples over {fmt_dur(dev[-1]['ts'] - dev[0]['ts'])}")
        if cpu:
            print(f"cpu  avg {sum(cpu) / len(cpu):.1f}%  max {max(cpu):.1f}%")
        if mem:
            print(f"mem  avg {sum(mem) / len(mem):.1f}%  max {max(mem):.1f}%")
        if poe:
            print(f"poe  avg {sum(poe) / len(poe):.1f}W  max {max(poe):.1f}W")
        print()
    by_port: dict[int, list] = {}
    for r in st["ports"]:
        by_port.setdefault(r["port"], []).append(r)
    rows = []
    for port, rs in sorted(by_port.items()):
        rates_rx, rates_tx, err = [], [], 0
        for a0, b0 in zip(rs, rs[1:]):
            dt = b0["ts"] - a0["ts"]
            if dt <= 0 or b0["rx_bytes"] is None or a0["rx_bytes"] is None:
                continue
            drx, dtx = b0["rx_bytes"] - a0["rx_bytes"], b0["tx_bytes"] - a0["tx_bytes"]
            if drx < 0 or dtx < 0:
                continue  # counter reset
            rates_rx.append(drx * 8 / dt)
            rates_tx.append(dtx * 8 / dt)
            err += max(0, (b0["rx_errors"] + b0["tx_errors"]) - (a0["rx_errors"] + a0["tx_errors"]))
        last = rs[-1]
        up_pct = 100 * sum(r["up"] for r in rs) / len(rs)
        rows.append([port, f"{up_pct:.0f}%",
                     fmt_rate(sum(rates_rx) / len(rates_rx)) if rates_rx else "-",
                     fmt_rate(max(rates_rx)) if rates_rx else "-",
                     fmt_rate(sum(rates_tx) / len(rates_tx)) if rates_tx else "-",
                     fmt_rate(max(rates_tx)) if rates_tx else "-",
                     err, fmt_bytes(last["rx_bytes"]), fmt_bytes(last["tx_bytes"])])
    if rows:
        table(rows, ["PORT", "UP", "RX AVG", "RX PEAK", "TX AVG", "TX PEAK", "NEW ERR", "RX TOTAL", "TX TOTAL"])
    else:
        app.note("no samples in that window" + (" (statistics are recorded continuously only in service mode)"
                                                if app.ondemand else ""))


def cmd_events(app: App):
    evs = app.be.call("events", limit=app.a.limit, device=app.a.device)
    if app.out(evs):
        return
    for e in evs:
        print(f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e['ts']))}  {e['mac'] or '-':17}  "
              f"{e['kind']:12} {e['message'] or ''}")


def _print_notifiers(app: App, notify: list) -> None:
    if not app.a.show:
        table([[n["index"], n["describe"]] for n in notify], ["#", "NOTIFIER"])
        app.note("full URLs (an ntfy topic to subscribe to): unicli alerts notify list --show")
        return
    table([[n["index"], n["type"], n.get("target") or "-"] for n in notify], ["#", "TYPE", "TARGET"])
    for n in notify:
        sub = n.get("subscribe")
        if sub:
            print(f"\nnotifier {n['index']}: subscribe in the ntfy app (or {sub['server']}/{sub['topic']} in a "
                  f"browser)\n  server  {sub['server']}\n  topic   {sub['topic']}")
    app.note("anyone with the topic can read these alerts and send to it: share it like a password")


def cmd_alerts(app: App):
    """unicli alerts [list|ack|rules|enable|disable|notify|test] ..."""
    a = app.a
    act, rest = a.action, a.rest
    if act == "list":
        r = app.be.call("alerts", all=a.all, limit=a.limit)
        if app.out(r):
            return
        if not r:
            cfg = app.be.call("alert_config")
            on = [k for k, v in cfg["rules"].items() if v.get("enabled")]
            print("no open alerts" + ("" if a.all else "") + (f" (rules on: {', '.join(on)})" if on else
                  "; no rule is on: unicli alerts enable new-host"), file=sys.stderr)
            return
        table([[x["id"], time.strftime("%Y-%m-%d %H:%M", time.localtime(x["ts"])), x["kind"],
                ("acked" if x["acked"] else "open"), x["message"] + (f" [{x['label']}]" if x.get("label") else "")]
               for x in r], ["ID", "TIME", "KIND", "STATE", "ALERT"])
        if not a.all and r:
            app.note("acknowledge: unicli alerts ack ID... | --mac MAC | all; "
                     "name a host to make it known: unicli clients name MAC NAME")
    elif act == "ack":
        if not rest and not a.mac:
            sys.exit("usage: unicli alerts ack ID... | all | --mac MAC")
        r = app.be.call("alert_ack", all=rest == ["all"], mac=a.mac, ids=None if rest == ["all"] else rest)
        if not app.out(r):
            print(f"acknowledged {r['acked']}; {r['open']} open")
    elif act == "rules":
        r = app.be.call("alert_config", show=a.show)
        if app.out(r):
            return
        rows = []
        for k, v in r["rules"].items():
            opts = []
            if k == "new-host":
                opts.append("random MACs too" if v.get("random", True) else "no random MACs")
                opts.append("networks " + ", ".join(n or "untagged" for n in v["networks"]) if v.get("networks")
                            else "every network")
            if k in ("rogue-dhcp", "dhcp-down"):
                opts.append(f"every {v.get('interval') or 15} min")
            if k == "host-moved":
                opts.append(", ".join(x for x in ("network", "wired", "wifi") if v.get(x)) or "nothing")
                opts.append(f"settle {v.get('settle', 60)} min")
            if k == "camera-motion":
                opts.append(f"cooldown {v.get('cooldown', 10)} min")
                opts.append("people only" if v.get("person") else "any motion")
                if v.get("image"):
                    opts.append("with a picture")
            if k == "device-offline":
                opts.append("tells when it is back" if v.get("recovery", True) else "no back-online message")
            if k == "config-drift":
                opts.append(f"every {v.get('interval') or 60} min")
                opts.append("re-sends UniCLI's configuration" if v.get("fix") else "alert only")
            rows.append([k, "on" if v.get("enabled") else "off", "; ".join(opts) or "-", r["kinds"][k]])
        table(rows, ["RULE", "STATE", "OPTIONS", "ALERTS WHEN"])
        print()
        if r["notify"]:
            _print_notifiers(app, r["notify"])
        else:
            print("no notifiers: alerts go to the event log, the service log and unicli alerts only")
        print(f"\n{r['open']} open alert(s)")
    elif act in ("enable", "disable"):
        if len(rest) != 1:
            sys.exit(f"usage: unicli alerts {act} RULE   (rules: unicli alerts rules)")
        kw = {"kind": rest[0], "enabled": act == "enable"}
        if a.no_random:
            kw["random"] = False
        if a.random:
            kw["random"] = True
        if a.network:
            kw["nets"] = [] if a.network == ["all"] else a.network
        if a.interval is not None:
            kw["interval"] = a.interval
        for opt in ("wired", "wifi", "network_moves", "fix"):
            if getattr(a, opt) is not None:
                kw["network" if opt == "network_moves" else opt] = getattr(a, opt)
        if a.settle is not None:
            kw["settle"] = a.settle
        if a.cooldown is not None:
            kw["cooldown"] = a.cooldown
        if a.recovery is not None:
            kw["recovery"] = a.recovery
        if a.person is not None:
            kw["person"] = a.person
        if a.image is not None:
            kw["image"] = a.image
        r = app.be.call("alert_rule", **kw)
        if not app.out(r):
            print(f"{r['kind']}: {'on' if r['enabled'] else 'off'}")
            if r["kind"] == "new-host" and r["enabled"]:
                app.note("hosts already seen count as known; alerts are for MACs first seen from now on")
            if r["kind"] in ("rogue-dhcp", "dhcp-down") and r["enabled"]:
                app.note(f"the service runs unicli dhcp probe every {r.get('interval') or 15} minutes on the site "
                         "networks this host has an address on; try it now: unicli dhcp probe")
    elif act == "notify":
        sub = rest[0] if rest else "list"
        if sub == "list":
            r = app.be.call("alert_config", show=a.show)["notify"]
            if app.out(r):
                return
            if r:
                _print_notifiers(app, r)
            else:
                print("no notifiers; add one: unicli alerts notify add webhook URL [--text] | command PATH")
        elif sub == "add" and len(rest) == 3:
            r = app.be.call("alert_notify_add", type=rest[1], target=rest[2], format="text" if a.text else "json")
            if not app.out(r):
                print(f"notifier {r['index']}: {r['describe']}")
                app.note("try it: unicli alerts test")
        elif sub == "remove" and len(rest) == 2:
            r = app.be.call("alert_notify_remove", index=int(rest[1]) if rest[1].isdigit() else 0)
            if not app.out(r):
                print(f"removed {r['removed']}")
        else:
            sys.exit("usage: unicli alerts notify [list] | add webhook URL [--text] | add command PATH | remove N")
    elif act == "test":
        r = app.be.call("alert_test")
        if app.out(r):
            return
        for x in r:
            print(f"{x['notifier']}: " + ("sent" if x["ok"] else f"FAILED: {x['error']}"))
        if not all(x["ok"] for x in r):
            sys.exit(3)


def _backup_schedule_text(c: dict) -> str:
    if c["schedule"] == "daily":
        return f"daily at {c['at']}"
    if c["schedule"] == "hourly":
        return f"every {c['every']} h"
    return "off (only unicli backup now)"


def cmd_backup(app: App):
    """unicli backup [list|now|show|restore|config] ..."""
    a = app.a
    act, rest = a.action, a.rest
    if act == "list":
        r = app.be.call("backup_list")
        if app.out(r):
            return
        c = r["config"]
        print(f"schedule: {_backup_schedule_text(c)} · keep {c['keep']} · "
              f"{'all adopted devices' if not c['devices'] else ', '.join(c['devices'])}"
              f"{' + UniCLI database' if c['state'] else ''} · {c['dir']}")
        if not r["runs"]:
            print("no backups yet: unicli backup now")
            return
        print()
        table([[m["id"], time.strftime("%Y-%m-%d %H:%M", time.localtime(m["time"])) if m.get("time") else "-",
                m.get("why", "-"), len(m.get("devices", [])), "yes" if m.get("state") else "no",
                fmt_bytes(m.get("size") or 0), "incomplete" if m.get("incomplete") else
                (f"{len(m['errors'])} problem(s)" if m.get("errors") else "ok")] for m in r["runs"]],
              ["BACKUP", "TIME", "WHY", "DEVICES", "DB", "SIZE", "RESULT"])
    elif act == "now":
        app.note("backing up...")
        r = app.be.call("backup_now", devices=rest or None)
        if app.out(r):
            return
        for d in r["devices"]:
            print(f"  {d['name']:<28} {', '.join(f[len(d['base']) + 1:] for f in d['files']) or '-'}"
                  + (f"   ! {d['error']}" if d["error"] else ""))
        if r["state"]:
            print(f"  {'UniCLI database':<28} {r['state']}")
        print(f"backup {r['id']} in {r['path']} ({fmt_bytes(r['size'])})"
              + (f"; removed {len(r['pruned'])} old" if r["pruned"] else ""))
        if r["errors"]:
            sys.exit(3)
    elif act == "show":
        r = app.be.call("backup_show", run=rest[0] if rest else None)
        if app.out(r):
            return
        print(f"backup {r['id']} ({r.get('why', '-')}) in {r['path']}")
        for d in r.get("devices", []):
            print(f"  {d['name']:<28} {d['mac']}  " + "  ".join(d["files"])
                  + (f"   ! {d['error']}" if d.get("error") else ""))
        if r.get("state"):
            print(f"  {'UniCLI database':<28} {r['state']}")
    elif act == "restore":
        if not rest or len(rest) > 2:
            sys.exit("usage: unicli backup restore DEVICE [BACKUP]   (default: the latest backup)")
        if not a.yes:
            sys.exit(f"this replaces UniCLI's configuration of {rest[0]} with the one in the backup and sends it "
                     "to the device. Add --yes to go ahead.")
        r = app.be.call("backup_restore", device=rest[0], run=rest[1] if len(rest) > 1 else None)
        if app.out(r):
            return
        print(f"{r['device']}: configuration from backup {r['run']} restored")
        if r["other_files"]:
            app.note("the device's own files in the backup (" + ", ".join(r["other_files"]) + ") are for reference "
                     "or a manual restore on the device (unicli backup show " + r["run"] + ")")
        app.deliver(r["mac"], "restore")
    elif act == "config":
        ch = {}
        if a.schedule:
            ch["schedule"] = a.schedule
        for k in ("at", "every", "keep", "dir"):
            if getattr(a, "b_" + k) is not None:
                ch[k] = getattr(a, "b_" + k)
        if a.b_devices is not None:
            ch["devices"] = None if a.b_devices in ("all", "") else [x.strip() for x in a.b_devices.split(",")]
        if a.state is not None:
            ch["state"] = a.state == "yes"
        r = app.be.call("backup_config", **ch)
        if app.out(r):
            return
        print(f"schedule  {_backup_schedule_text(r)}")
        print(f"keep      {r['keep']} backups")
        print(f"devices   {'all adopted' if not r['devices'] else ', '.join(r['devices'])}")
        print(f"database  {'included' if r['state'] else 'not included'} (UniCLI's state: device keys, RADIUS "
              "users, settings)")
        print(f"directory {r['dir']}")
        if r.get("last"):
            print(f"last run  {time.strftime('%Y-%m-%d %H:%M', time.localtime(r['last']))} (scheduled)")


def cmd_rename(app: App):
    r = app.be.call("rename", device=app.a.device, name=" ".join(app.a.name))
    if app.out(r):
        return
    print(f"{r['old']} is now {r['name']}")
    _apply(app, r, "rename")


def cmd_firmware(app: App):
    """unicli firmware [check] [DEVICE]"""
    a = app.a
    if a.action in ("config", "cache"):
        if a.action == "config" and (a.fetch or a.keep is not None):
            r = app.be.call("firmware_config", fetch=a.fetch, keep=a.keep)
        else:
            r = app.be.call("firmware_config")
        if app.out(r if a.action == "config" else r["cache"]):
            return
        if a.action == "config":
            print(f"fetch  {r['fetch']}   ({'the controller downloads an upgrade URL once and serves it' if r['fetch'] == 'controller' else 'each device downloads the URL itself'})")
            print(f"keep   {r['keep']} downloaded images")
        if not r["cache"]:
            print("no downloaded images")
            return
        table([[e["name"], f"{e['size'] / 1048576:.1f} MB",
                time.strftime("%Y-%m-%d %H:%M", time.localtime(e["at"])),
                time.strftime("%Y-%m-%d %H:%M", time.localtime(e["used"])), e["url"]]
               for e in r["cache"]], ["IMAGE", "SIZE", "DOWNLOADED", "LAST USED", "FROM"])
        return
    if a.action == "check" or a.device:
        app.note("looking up firmware...")
        r = app.be.call("firmware_check", device=a.device, fresh=True)
    else:
        r = app.be.call("firmware_status")
    if app.out(r):
        return
    if not r["time"]:
        print("no check yet: unicli firmware check   (or enable the firmware-available alert: daily)")
        return
    print(f"checked {time.strftime('%Y-%m-%d %H:%M', time.localtime(r['time']))}")
    rows = sorted(r["devices"], key=lambda x: (x["available"] is not True, not x["source"], x["name"].lower()))
    table([[d["name"], d["model"] or "-", d["current"] or "-", d["latest"] or "-",
            "NEWER" if d["available"] else ("up to date" if d["available"] is False else "unknown"),
            d["note"] or ""] for d in rows], ["DEVICE", "MODEL", "RUNNING", "LATEST", "STATUS", "NOTE"])
    ups = [d for d in rows if d["available"] and d.get("url")]
    if ups:
        print("\nto install (not done by this command):")
        for d in ups:
            print(f"  unicli upgrade {shlex.quote(d['name'])} --url {d['url']}"
                  + (f" --sha256 {d['sha256']}" if d.get("sha256") else ""))


DRIFT_TEXT = {"ok": "matches", "drift": "CHANGED", "provisioning": "applying UniCLI's change",
              "offline": "offline", "unsupported": "cannot tell", "unknown": "could not read"}


def cmd_drift(app: App):
    """unicli drift [DEVICE] [--fix] [--last]"""
    a = app.a
    if a.last:
        r = app.be.call("drift_status")
        if app.out(r):
            return
        if not r["time"]:
            print("no drift check yet: unicli drift")
            return
        print(f"last check {time.strftime('%Y-%m-%d %H:%M', time.localtime(r['time']))}")
        names = {d["mac"]: d["name"] for d in app.be.call("devices")}
        for mac, e in sorted(r["devices"].items(), key=lambda kv: (names.get(kv[0]) or kv[0]).lower()):
            print(f"  {names.get(mac) or mac}: " + ("matches" if not e.get("items") else
                                                    f"CHANGED since {time.strftime('%Y-%m-%d %H:%M', time.localtime(e['since']))}"
                                                    if e.get("since") else "CHANGED"))
            for i in e.get("items") or []:
                print(f"      {i}")
        return
    app.note("reading the running configuration back from the devices...")
    r = app.be.call("drift", device=a.device, fix=a.fix)
    if app.out(r):
        return
    table([[d["name"], DRIFT_TEXT.get(d["status"], d["status"]) + (" (UniCLI's configuration sent again)"
                                                                   if d.get("fixed") else ""),
            d["items"][0] if d["items"] else (d["error"] or "")] for d in r["devices"]],
          ["DEVICE", "CONFIGURATION", "DIFFERENCE"])
    for d in r["devices"]:
        if len(d["items"]) > 1:
            print(f"\n{d['name']}:")
            for i in d["items"]:
                print(f"  {i}")
    drifted = [d for d in r["devices"] if d["status"] == "drift" and not d.get("fixed")]
    if drifted:
        app.rc = EXIT_UNCONFIRMED
        print("\nto put UniCLI's configuration back: unicli drift DEVICE --fix   (or unicli config provision DEVICE)"
              "\nto keep the device's change, make it in UniCLI too (unicli config / port / vlan ...)")


def cmd_metrics(app: App):
    """unicli metrics [config [--listen ADDR:PORT|off] [--token T|--no-token]]"""
    a = app.a
    if a.action == "config":
        kw = {}
        if a.listen is not None:
            kw["listen"] = "" if a.listen in ("off", "") else a.listen
        if a.token is not None:
            kw["token"] = a.token
        if a.no_token:
            kw["token"] = ""
        r = app.be.call("metrics_config", **kw)
        if app.out(r):
            return
        if not r["listen"]:
            print("metrics listener: off   (turn on: unicli metrics config --listen 127.0.0.1:9131)")
        else:
            print(f"metrics listener: http://{r['listen']}/metrics"
                  + (" (bearer token required)" if r["token"] else " (no token)")
                  + ("" if r["running"] else ("   NOT RUNNING: see journalctl -u unicli" if r["service"]
                                              else "   (served by the service)")))
        return
    sys.stdout.write(app.be.call("metrics"))


def _print_sd(sd: dict | None) -> None:
    if not sd:
        print("SD card: none reported")
        return
    gb = lambda b: f"{b / 1e9:.1f} GB" if b is not None else "?"  # noqa: E731
    print(f"SD card: {sd['status']}" + (f", {gb(sd['free'])} free of {gb(sd['total'])}" if sd.get("total") else
                                        f", {gb(sd['free'])} free" if sd.get("free") else "")
          + ("" if sd.get("writable", True) else ", read-only")
          + ("  (format it: unicli camera sd DEVICE --format --yes)" if sd["status"] == "unformatted" else ""))


def _camera_download(app: App, device: str, clips: list, fmt) -> None:
    """Download the clips --clip N (numbers as camera clips lists them), --all, or the latest."""
    a = app.a
    if not clips:
        sys.exit("no recordings in that time (see: unicli camera clips DEVICE --since 3d)")
    if a.all:
        pick = clips
    elif a.clip:
        bad = [n for n in a.clip if not 1 <= n <= len(clips)]
        if bad:
            sys.exit(f"--clip: 1 .. {len(clips)} (unicli camera clips lists them)")
        pick = [clips[n - 1] for n in a.clip]
    else:
        pick = clips[-1:]
    d = os.path.abspath(a.dir or ".")
    out = []
    for c in pick:
        app.note(f"downloading {fmt(c['start'])} ({c['seconds']} s, {'person' if c.get('person') else c['kind']})...")
        r = app.be.call("camera_download", device=device, start=c["start"], end=c["end"], dir=d)
        out.append(r)
        if not app.a.json:
            print(r["file"] + (f"  + {os.path.basename(r['audio'])}" if r.get("audio") else "")
                  + f"  {r['bytes'] / 1e6:.1f} MB" + ("" if r["complete"] else "  (the camera stopped early)"),
                  flush=True)
    if app.a.json:
        app.out({"downloads": out})
    elif out and out[0].get("audio"):
        app.note("the .ts plays its video; its sound is in the .wav "
                 "(both together: mpv FILE.ts --audio-file=FILE.wav)")


def _camera_picture(app: App, device: str, clips: list, fmt) -> None:
    """The picture a motion alert would send for clip --clip N (default: the latest), saved here (or --dir)."""
    a = app.a
    if not clips:
        sys.exit("no recordings in that time (see: unicli camera clips DEVICE --since 3d)")
    if a.clip and (len(a.clip) > 1 or not 1 <= a.clip[0] <= len(clips)):
        sys.exit(f"--clip: one of 1 .. {len(clips)} (unicli camera clips lists them)")
    c = clips[a.clip[0] - 1] if a.clip else clips[-1]
    app.note(f"picture of {fmt(c['start'])} ({c['seconds']} s)...")
    r = app.be.call("camera_picture", device=device, start=c["start"], end=c["end"])
    import base64
    name = re.sub(r"[^\w.-]+", "_", device) + time.strftime("-%Y%m%d-%H%M%S.jpg", time.localtime(c["start"]))
    path = os.path.join(os.path.abspath(a.dir or "."), name)
    with open(path, "xb") as f:
        f.write(base64.b64decode(r["jpeg"]))
    if not app.out({"file": path, "start": c["start"]}):
        print(path)


def _camera_delete(app: App, device: str, clips: list, fmt) -> None:
    """Delete the downloaded copies (.ts and .wav) of --clip N or --all; the camera keeps its recordings."""
    a = app.a
    if a.clip:
        bad = [n for n in a.clip if not 1 <= n <= len(clips)]
        if bad:
            sys.exit(f"--clip: 1 .. {len(clips)} (unicli camera clips lists them)" if clips else
                     "no recordings in that time (see: unicli camera clips DEVICE --since 3d)")
        pick = [clips[n - 1] for n in a.clip]
        unsaved = [n for n, c in zip(a.clip, pick) if not c.get("downloaded")]
        if unsaved:
            sys.exit(f"--clip {', '.join(map(str, unsaved))}: no downloaded copy to delete "
                     "(the camera's own recordings go only all at once: unicli camera sd DEVICE --format)")
    else:
        pick = [c for c in clips if c.get("downloaded")]
        if not pick:
            sys.exit("no downloaded copies in that time")
    out = []
    for c in pick:
        r = app.be.call("camera_delete_download", device=device, start=c["start"])
        out.append(r)
        if not a.json:
            print(f"{fmt(c['start'])}: deleted " + ", ".join(r["removed"]), flush=True)
    if a.json:
        app.out({"deleted": out})
    else:
        app.note("the recordings on the camera stay (download them again: unicli camera download)")


def cmd_kvm(app: App):
    """unicli kvm status|snapshot|media|jiggler|power DEVICE ..."""
    a, rest = app.a, app.a.rest
    if a.action == "status":
        if len(rest) != 1:
            sys.exit("usage: unicli kvm status DEVICE")
        r = app.be.call("kvm", device=rest[0])
        if app.out(r):
            return
        yn = {True: "yes", False: "no", None: "?"}
        print(f"{r['name']}  {r['model'] or ''}  firmware {r['version'] or '?'}  {r['ip']}  "
              f"{'online' if r['online'] else 'OFFLINE'}")
        hd = r.get("hdmi")
        if hd:
            print(f"HDMI      {'unknown: the capture is idle (no one is watching)' if hd.get('idle') else 'signal ' + (hd['resolution'] or '') if hd['signal'] else 'no signal'}"
                  + ("  (someone is watching)" if hd.get("watched") else ""))
        u = r.get("usb")
        if u:
            print(f"USB       {'connected' if u['connected'] else 'not connected'} (keyboard {yn[u['keyboard']]}, "
                  f"mouse {yn[u['mouse']]})" + ("  jiggler on" if u.get("jiggler") else ""))
        x = r.get("atx")
        print(f"ATX       {'power ' + x['power'] if x else 'no ATX board'}")
        m = r.get("media")
        if m:
            print(f"media     {'connected: ' + str(m['image']) if m['connected'] else 'not connected'}; "
                  f"{len(m['images'])} image(s): {', '.join(m['images']) or '-'}")
        print(f"health    CPU {r.get('cpu')}%  memory {r.get('mem')}%  {r.get('temperature')} °C")
    elif a.action == "snapshot":
        if len(rest) != 1:
            sys.exit("usage: unicli kvm snapshot DEVICE [-o FILE]")
        import base64
        r = app.be.call("kvm_snapshot", device=rest[0])
        out = a.output or f"{rest[0].replace(':', '')}-{time.strftime('%Y%m%d-%H%M%S')}.jpg"
        if os.path.exists(out):
            raise APIError(f"{out} exists; give another file with -o")
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(base64.b64decode(r["jpeg"]))
        if app.out({"file": out, "mac": r["mac"]}):
            return
        print(f"screenshot written to {out}")
    elif a.action == "media":
        if len(rest) < 2 or rest[1] not in ("connect", "eject") or (rest[1] == "connect") != (len(rest) == 3):
            sys.exit("usage: unicli kvm media DEVICE connect IMAGE [--flash] | media DEVICE eject")
        r = app.be.call("kvm_media", device=rest[0], image=rest[2] if rest[1] == "connect" else None,
                        cdrom=not a.flash)
        if app.out(r):
            return
        print(r.get("note") or (f"{r['image']} connected as a {'CD-ROM' if r['cdrom'] else 'flash drive'}"
                                if r["connected"] else "ejected"))
    elif a.action == "jiggler":
        if len(rest) != 2 or rest[1] not in ("on", "off"):
            sys.exit("usage: unicli kvm jiggler DEVICE on|off")
        r = app.be.call("kvm_jiggler", device=rest[0], on=rest[1] == "on")
        if app.out(r):
            return
        print(f"mouse jiggler {'on' if r['jiggler'] else 'off'}")
    elif a.action == "power":
        if len(rest) != 2:
            sys.exit("usage: unicli kvm power DEVICE on|off|force-off|reset")
        r = app.be.call("kvm_power", device=rest[0], action=rest[1])
        if app.out(r):
            return
        print(r.get("note") or f"pressed {r['pressed']}")


def cmd_camera(app: App):
    """unicli camera onboard --ssid SSID | rtsp DEVICE [--user U] [--rotate] | adopt-onboarded MAC [--ip IP]"""
    a, rest = app.a, app.a.rest
    if a.action == "onboard":
        if not a.ssid:
            sys.exit("usage: unicli camera onboard --ssid SSID [--netns unicli-wifi] [--camera Tapo_Cam_XXXX] "
                     "[--name NAME]")
        app.note("cloud-free camera setup: joining its setup Wi-Fi, setting it up, waiting for it on "
                 f"{a.ssid} (a few minutes)...")
        r = app.be.call("camera_onboard", ssid=a.ssid, netns=a.netns, camera=a.camera, iface=a.iface,
                        name=" ".join(rest) or None, rtsp_user=a.user or "tapoadmin")
        if app.out(r):
            return
        for st in r["steps"]:
            print(st)
        print(f"\ncamera {r['mac']} adopted at {r['ip']}; stream URLs: unicli camera rtsp {r['mac']}")
    elif a.action == "rtsp":
        if len(rest) != 1:
            sys.exit("usage: unicli camera rtsp DEVICE [--user NAME] [--rotate]")
        r = app.be.call("camera_rtsp", device=rest[0], user=a.user, rotate=a.rotate)
        if app.out(r):
            return
        print(f"high quality  {r['urls']['high']}\nlow quality   {r['urls']['low']}\nONVIF         {r['onvif']}")
        print(f"user {r['username']}  password {r['password']}" + ("" if r["enabled"] else
                                                                  "   (RTSP is OFF: unicli config set DEVICE rtsp=on)"))
        if a.user or a.rotate:
            app.note("the camera gets the new account at its next provisioning (seconds)")
    elif a.action in ("clips", "download", "delete", "picture"):
        if len(rest) != 1:
            sys.exit(f"usage: unicli camera {a.action} DEVICE [--date YYYY-MM-DD | --since 2h]"
                     + {"download": " [--clip N]... [--all] [--dir DIR]",
                        "delete": " --clip N... | --all", "picture": " [--clip N] [--dir DIR]"}.get(a.action, ""))
        if a.action == "delete" and not (a.clip or a.all):
            sys.exit("delete: say which: --clip N (numbers as camera clips lists them) or --all")
        if a.date:
            try:
                t0 = time.mktime(time.strptime(a.date, "%Y-%m-%d"))
            except ValueError:
                sys.exit("--date: YYYY-MM-DD")
            start, end = t0, t0 + 86400
        else:
            start, end = (time.time() - parse_since(a.since) if a.since else None), None
        r = app.be.call("camera_clips", device=rest[0], start=start, end=end)
        fmt = lambda t: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))  # noqa: E731
        if a.action == "download":
            _camera_download(app, rest[0], r["clips"], fmt)
            return
        if a.action == "delete":
            _camera_delete(app, rest[0], r["clips"], fmt)
            return
        if a.action == "picture":
            _camera_picture(app, rest[0], r["clips"], fmt)
            return
        if app.out(r):
            return
        _print_sd(r.get("sd_card"))
        print(f"recordings {fmt(r['start'])} .. {fmt(r['end'])}: {len(r['clips'])}")
        for i, c in enumerate(r["clips"], 1):
            print((f"  {i:>3d}  {fmt(c['start'])}  {c['seconds']:>5d} s  {'person' if c.get('person') else c['kind']:<10}"
                   + (f"  saved: {c['downloaded']}" if c.get("downloaded") else "")).rstrip())
        if r["clips"]:
            print("download: unicli camera download DEVICE [same --date/--since] --clip N (default: the latest)")
        days = r.get("days") or []
        if days:
            print("days with recordings: " + ", ".join(f"{x[:4]}-{x[4:6]}-{x[6:]}" for x in days[-14:])
                  + (f" (+{len(days) - 14} earlier)" if len(days) > 14 else ""))
    elif a.action == "archive":
        if len(rest) > 1 or (rest and rest[0] not in ("on", "off")):
            sys.exit("usage: unicli camera archive [on|off] [--dir DIR] [--keep DAYS] [--min-free GB]")
        ch = {"enabled": rest[0] == "on" if rest else None, "dir": os.path.abspath(a.dir) if a.dir else None,
              "keep_days": a.keep, "min_free_gb": a.min_free}
        r = app.be.call("camera_archive", **{k: v for k, v in ch.items() if v is not None})
        if app.out(r):
            return
        print(f"clip archive  {'ON' if r['enabled'] else 'off'}" + ("" if r["enabled"] else
                                                                   "   (turn on: unicli camera archive on)"))
        print(f"directory     {r['dir']}" + (f"  ({r['free'] / 1e9:.1f} GB free)" if r.get("free") is not None
                                             else ""))
        print(f"keeps         {r['keep_days']} days; pauses below {r['min_free_gb']:g} GB free")
        for c in r["cameras"]:
            newest = time.strftime("%Y-%m-%d %H:%M", time.localtime(c["newest"])) if c["newest"] else "-"
            print(f"  {c['name']:<24} {c['clips']:>5} clip(s)  {c['bytes'] / 1e9:6.2f} GB  newest {newest}"
                  + (f"  ({c['skipped']} given up)" if c["skipped"] else ""))
        if r["enabled"]:
            app.note("the service saves each finished clip within a few minutes (DIR/CAMERA/YYYY-MM-DD/); "
                     "motion alerts: unicli alerts rules (camera-motion)")
    elif a.action == "sd":
        if len(rest) != 1:
            sys.exit("usage: unicli camera sd DEVICE [--format --yes]")
        if a.format and not a.yes:
            sys.exit("formatting erases every recording on the card: add --yes")
        if a.format:
            app.note("formatting the SD card (up to a few minutes)...")
        r = app.be.call("camera_sd", device=rest[0], format=a.format)
        if not app.out(r):
            _print_sd(r.get("sd_card"))
    elif a.action == "adopt-onboarded":
        if len(rest) != 1:
            sys.exit("usage: unicli camera adopt-onboarded MAC [--ip ADDR]")
        r = app.be.call("camera_adopt_onboarded", mac=rest[0], ip=a.ip)
        if not app.out(r):
            print(f"adopted {r['mac']}")


def cmd_ssh_creds(app: App):
    r = app.be.call("ssh_creds", username=app.a.username, password=app.a.password)
    if app.out(r):
        return
    print(f"username: {r['username']}\npassword: {r['password']}")
    if app.a.username or app.a.password:
        app.note("adopted devices are re-provisioned with the new credentials")


# ----------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="unicli", description="UniCLI: manage UniFi devices without the UniFi controller.")
    ap.add_argument("-V", "--version", action="version", version=f"UniCLI {__version__}")
    ap.add_argument("-c", "--config", help="config file (default /etc/unicli/config.toml)")
    ap.add_argument("-m", "--mode", choices=["auto", "service", "on-demand"], default="auto",
                    help="auto: use the service if it is running, else run on demand (default)")
    ap.add_argument("-j", "--json", action="store_true", help="JSON output")
    ap.add_argument("-t", "--timeout", type=float, default=120,
                    help="seconds to wait for devices (default 120; firmware 7.6+ writes config to flash before confirming)")
    ap.add_argument("--cached", action="store_true", help="on-demand: show stored data, do not contact devices")
    ap.add_argument("--no-wait", action="store_true", help="service mode: return once a change is queued")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="command", metavar="COMMAND")

    def add(name, fn, help_, dev=True, **kw):
        p = sub.add_parser(name, help=help_, **kw)
        if dev:
            p.add_argument("device", help="MAC, IP, name or unique prefix")
        p.set_defaults(fn=fn)
        return p

    add("status", cmd_status, "controller status", dev=False)
    add("devices", cmd_devices, "list known devices", dev=False, aliases=["ls"])
    add("drivers", cmd_drivers, "list the enabled vendor drivers and what they support", dev=False)
    p = add("discover", cmd_discover, "scan the network for devices", dev=False)
    p.add_argument("-w", "--wait", type=float, default=12,
                   help="seconds to listen (default 12; devices announce themselves every ~10s)")
    add("show", cmd_show, "device details")
    add("ports", cmd_ports, "port status table")
    p = add("clients", cmd_clients, "every host on the network, managed or not (one row per MAC)", dev=False)
    p.add_argument("device", nargs="?", help="only hosts this device saw (MAC, IP, name or unique prefix); "
                   "or an action: reserve MAC [IP], unreserve MAC, mac-auth MAC, no-mac-auth MAC, "
                   "history [MAC], new, name MAC \"FRIENDLY NAME\", unname MAC")
    p.add_argument("rest", nargs="*", metavar="ARG", help="the action's MAC (and for reserve an address)")
    p.add_argument("--name", dest="host_name", help="reserve / mac-auth: a name (default: the host's)")
    p.add_argument("--at", metavar="DEVICE[:PORT]", help="only hosts connected there now: an access point, or a "
                   "switch (and port), e.g. before decommissioning it")
    p.add_argument("--days", type=float, help="history: this many days back (default 1, or 365 for one MAC); "
                   "new: first seen in the last N days (default 7)")
    p.add_argument("--limit", type=int, help="history: at most this many events (default 500)")
    p.add_argument("--vlan", dest="host_vlan", help="mac-auth: the VLAN RADIUS assigns, or 'none' (the port's or "
                   "SSID's own; the default)")
    p.add_argument("-s", "--sort", default="ip",
                   help="sort keys, comma-separated: " + ", ".join(HOST_SORT) + " (default ip)")
    p.add_argument("-r", "--reverse", action="store_true", help="reverse the sort")
    p.add_argument("-n", "--network", help="only this site network (VLAN id or untagged)")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--wifi", action="store_true", help="only Wi-Fi clients")
    g.add_argument("--wired", action="store_true", help="only wired hosts on a switch port")
    p.add_argument("--online", action="store_true", help="only hosts seen in the last 5 minutes")
    p.add_argument("--unmanaged", action="store_true", help="leave out devices UniCLI manages")
    p.add_argument("--no-leases", action="store_true", help="do not ask the routers for DHCP leases")
    p.add_argument("--sightings", action="store_true",
                   help="the raw list instead: each device that saw each MAC (port, VLAN)")
    p.add_argument("-a", "--all", action="store_true", help="--sightings: include MACs learned on uplink ports")
    p.add_argument("--max-age", type=int, help="only hosts seen in the last N seconds "
                   "(default a day; --sightings: 300)")
    p = add("adopt", cmd_adopt, "adopt devices (MAC, IP, or name)", dev=False)
    p.add_argument("device", nargs="+", help="MAC, IP, name or unique prefix (several allowed)")
    p.add_argument("-t", "--template", help="apply this template once adopted (see 'unicli template')")
    p.add_argument("-u", "--username", help="current SSH user (default: the factory login, ubnt for UniFi)")
    p.add_argument("-p", "--password", help="current SSH password (default: the factory login)")
    p.add_argument("--driver", help="driver for a device not seen yet, given by IP (default unifi; "
                                    "see 'unicli drivers')")
    p = add("forget", cmd_forget, "factory-reset a device and remove it")
    p.add_argument("--keep-config", action="store_true", help="only remove it from the controller")
    p = add("locate", _simple("locate", "locate"), "flash the device LEDs")
    p.add_argument("--off", action="store_true")
    add("reboot", _simple("reboot", "reboot"), "reboot a device")
    add("login", cmd_login, "show a device's own login, as UniCLI keeps it")
    p = add("serve", cmd_serve, "which site networks an access point broadcasts (new ones: none)")
    p.add_argument("networks", nargs="?", help="'all', 'none' or VLAN ids, e.g. 0,20 (0 or 'untagged': untagged)")
    p = add("dhcp", cmd_dhcp, "DHCP servers of the site networks (status, leases, log, probe, takeover, reserve, unreserve)", dev=False)
    p.add_argument("action", nargs="?", default="status",
                   choices=("status", "leases", "log", "probe", "takeover", "reserve", "unreserve"))
    p.add_argument("args", nargs="*", help="leases: [VLAN|untagged]; log: [MAC|IP|TEXT]; probe: [VLAN|untagged]; "
                   "takeover: VLAN|untagged; "
                   "reserve: VLAN MAC IP [NAME]; unreserve: VLAN MAC")
    p.add_argument("--follow", "-f", action="store_true", help="log: keep printing new activity")
    p.add_argument("--limit", type=int, default=200, help="log: at most this many events (default 200)")
    p.add_argument("--router", help="takeover: the router (when several serve the network)")
    p.add_argument("--interface", "-i", help="probe: ask on this interface of this host (any network)")
    p.add_argument("--wait", type=float, default=5.0, help="probe: seconds to collect answers (default 5)")
    p.add_argument("--yes", action="store_true", help="takeover: do it (without: show what would change)")
    p = add("mesh", cmd_mesh, "UniFi wireless mesh (status, on, off, pin AP PARENT|auto, adopt MAC [PARENT])", dev=False)
    p.add_argument("action", nargs="?", default="status", choices=("status", "on", "off", "pin", "adopt"))
    p.add_argument("args", nargs="*", help="pin: the access point and its preferred parent (or 'auto'); "
                   "adopt: a factory-default access point's MAC and optionally the parent to offer it")
    p = add("omada-mode", cmd_omada_mode, "run an Omada AP in controller or standalone mode")
    p.add_argument("eap_mode", metavar="mode", choices=("controller", "standalone"))
    p.add_argument("--yes", action="store_true", help="confirm: the AP's own settings are reset")
    p = add("omada-radio", cmd_omada_radio, "radio options of an Omada AP in controller mode")
    p.add_argument("band", choices=("5g",))
    p.add_argument("--dfs", choices=("on", "off"),
                   help="off: the automatic channel avoids radar-detection channels (no 1-10 minute wait after "
                        "each radio restart)")
    p = add("power-cycle", _simple("power_cycle", "power-cycle"), "power-cycle PoE on a port")
    p.add_argument("port", type=int, help="port number")
    p = add("clear-counters", _simple("clear_counters", "clear-counters"), "reset port counters")
    p.add_argument("port", type=int, nargs="?", help="port number (default: all ports)")
    p = add("upgrade", cmd_upgrade, "upgrade firmware (one or several devices, same image)")
    p.add_argument("more", nargs="*", metavar="DEVICE", help="more devices to get the same image")
    p.add_argument("--url", help="firmware URL (downloaded once by the controller, or by each device: --fetch)")
    p.add_argument("--file", help="local firmware file; served by the controller")
    p.add_argument("--sha256", help="expected SHA-256 (checked by the controller, and by the device)")
    p.add_argument("--fetch", choices=("controller", "device"),
                   help="who downloads --url (default: unicli firmware config; initially controller)")

    p = add("port", cmd_port, "change port settings")
    p.add_argument("port", type=int, help="port number")
    p.add_argument("--name", help="port name (quote it if it has spaces)")
    p.add_argument("--enable", dest="enable", action="store_true", default=None)
    p.add_argument("--disable", dest="enable", action="store_false")
    p.add_argument("--poe", choices=["auto", "off", "pasv24", "passthrough"])
    p.add_argument("--native-vlan", type=arg_vlan_or_none, help="untagged VLAN id, or 'none'")
    p.add_argument("--tagged", type=arg_vlan_list, help="'all', 'none' or a comma list of VLAN ids")
    p.add_argument("--isolation", type=parse_bool, metavar="on|off")
    p.add_argument("--speed", help="auto or e.g. 1000-full, 100-full, 10-half")
    p.add_argument("--dot1x", choices=["force_authorized", "auto", "multi_host", "mac_based",
                                       "force_unauthorized"], help="802.1X mode (when 802.1X is enabled)")

    p = add("network", cmd_network, "show or set the management address")
    p.add_argument("net_mode", nargs="?", choices=["dhcp", "static"], metavar="dhcp|static")
    p.add_argument("address", nargs="?", help="static: ADDRESS/PREFIX, e.g. 10.77.0.20/24")
    p.add_argument("--gateway")
    p.add_argument("--dns", help="comma list, at most 2")

    p = add("lag", cmd_lag, "link aggregation (LACP)", dev=False)
    p.add_argument("action", choices=["list", "add", "remove"], help="what to do")
    p.add_argument("device", help="MAC, IP, name or unique prefix")
    p.add_argument("id", type=int, nargs="?", help="LAG id 1-4")
    p.add_argument("--ports", type=arg_ports, help="member ports, e.g. 2,3 or 5-8")

    p = add("mirror", cmd_mirror, "port mirroring")
    p.add_argument("source", type=int, nargs="?", help="port to copy (both directions)")
    p.add_argument("destination", type=int, nargs="?", help="port that receives the copy")
    p.add_argument("--off", action="store_true", help="stop mirroring")

    p = add("dot1x", cmd_dot1x, "802.1X port authentication")
    p.add_argument("--enable", dest="enable", action="store_true", default=None)
    p.add_argument("--disable", dest="enable", action="store_false")
    p.add_argument("--radius", action="append", type=arg_radius, metavar="PROFILE|IP,secret=S[,...]",
                   help="a RADIUS profile (unicli radius; 'local' is the built-in server), or a server "
                        "IP,secret=S[,auth_port=N][,acct_port=N] (repeat for a second); replaces the list")
    p.add_argument("--guest-vlan", type=_check(lambda s: s in ("none", "0") or _vid(s), "VLAN id or 'none'"),
                   help="VLAN for clients that fail or lack 802.1X, or 'none'")
    p.add_argument("--dynamic-vlan", type=parse_bool, metavar="on|off",
                   help="accept the VLAN assigned by RADIUS")

    p = add("acl", cmd_acl, "access control lists", dev=False)
    p.add_argument("action", choices=["list", "add", "remove", "clear"], help="what to do")
    p.add_argument("device", help="MAC, IP, name or unique prefix")
    p.add_argument("kind", nargs="?", choices=["ip", "mac"], help="rule type")
    p.add_argument("index", type=int, nargs="?", help="remove: rule number; add: insert position")
    p.add_argument("--action", dest="rule_action", choices=["permit", "deny"], default="deny")
    p.add_argument("--proto", choices=["ip", "tcp", "udp"])
    p.add_argument("--src", help="ip: any | ADDR[/PREFIX]; mac: any | MAC")
    p.add_argument("--dst")
    p.add_argument("--src-port", help="tcp/udp: any | N | N-M")
    p.add_argument("--dst-port")
    p.add_argument("--src-mask", help="mac: mask (default ff:ff:ff:ff:ff:ff)")
    p.add_argument("--dst-mask")
    p.add_argument("--ethertype", help="mac: e.g. 0x86dd")
    p.add_argument("--vlan", type=int, help="mac: match VLAN")

    p = add("vlan", cmd_vlan, "list/add/remove VLANs", dev=False)
    p.add_argument("action", choices=["list", "add", "remove"], help="what to do")
    p.add_argument("device", help="MAC, IP, name or unique prefix")
    p.add_argument("vid", type=int, nargs="?", help="VLAN id 2-4094")
    p.add_argument("--name", help="VLAN name")

    p = add("site", cmd_site, "site-wide VLANs: router interface, switch VLAN and SSIDs at once", dev=False)
    p.add_argument("action", choices=["list", "status", "add", "set", "remove"], help="what to do")
    p.add_argument("vid", type=_vid, nargs="?", help="VLAN id 2-4094, or untagged")
    p.add_argument("name", nargs="?", help="add/set: network name")
    p.add_argument("--subnet", help="router address and prefix, e.g. 10.20.0.1/24 ('' removes the router part)")
    p.add_argument("--dhcp", help="START-END, on (default range) or off")
    p.add_argument("--guest", choices=("on", "off"),
                   help="guest network: internet only (router), clients isolated (access points)")
    p.add_argument("--isolation", choices=("on", "off"), help="--ssid: keep its clients from reaching each other")
    p.add_argument("--ssid", help="add/set: an SSID on this VLAN; remove: take only this SSID off")
    p.add_argument("--passphrase", help="passphrase for --ssid ('-' asks); needed to create an SSID")
    p.add_argument("--bands", help="2g,5g (default both)")
    p.add_argument("--hidden", action="store_true", help="do not broadcast the SSID")
    p.add_argument("--security", choices=("wpa2", "wpa2/wpa3", "wpa3", "wpa2-enterprise",
                                          "wpa2/wpa3-enterprise", "wpa3-enterprise"),
                   help="SSID security (default wpa2; wpa2/wpa3 is transition mode; "
                        "the enterprise ones need --radius)")
    p.add_argument("--radius", help="--ssid: the RADIUS profile of an enterprise SSID, or for --mac-auth "
                                    "(see unicli radius; 'local' is the built-in server)")
    p.add_argument("--mac-auth", choices=("on", "off"),
                   help="--ssid: check each client's MAC address with the RADIUS server first (unicli radius mac)")
    p.add_argument("--radius-vlan", choices=("off", "optional", "required"),
                   help="--ssid: let the RADIUS server assign the client's VLAN (default off)")

    p = add("radius", cmd_radius, "RADIUS for WPA-Enterprise and 802.1X: server profiles, the built-in server, "
                                  "its users and MAC addresses",
            dev=False)
    p.add_argument("action", choices=["list", "add", "set", "remove", "server", "user", "mac", "cert", "ca"],
                   help="list/add/set/remove: profiles; server: the built-in server (status|enable|disable|"
                        "new-cert); user: its users (list|add|set|remove NAME); mac: MAC addresses it "
                        "accepts for MAC authentication (list|add|set|remove MAC); cert: EAP-TLS client certificates "
                        "(list|issue|set|revoke NAME); ca: print its CA certificate")
    p.add_argument("name", nargs="?", help="profile name; or for server/user what to do")
    p.add_argument("arg", nargs="?", help="user: the user name; mac: the MAC address")
    p.add_argument("--name", dest="mac_name", help="mac: a name for the device ('' removes it)")
    p.add_argument("--days", type=int, help="cert issue: validity in days (default 730)")
    p.add_argument("--format", choices=["p12", "pem"], help="cert issue: PKCS#12 with a password (default) or PEM")
    p.add_argument("-o", "--output", help="cert issue: file to write (default NAME.p12 / NAME.pem)")
    p.add_argument("--listen", metavar="IP,...", help="server: addresses to listen on (default: this host's "
                                                       "addresses towards the adopted devices)")
    p.add_argument("--cert", help="server: install this certificate (PEM) instead of UniCLI's own")
    p.add_argument("--key", help="server: the certificate's private key (PEM)")
    p.add_argument("--ca", help="server: the CA that signed the certificate (PEM)")
    p.add_argument("--vlan", help="user/mac: VLAN the server assigns ('none': the SSID's or port's own)")
    p.add_argument("--password", action="store_true", help="user set: change the password (asks)")
    p.add_argument("--auth", action="append", metavar="IP[:PORT]",
                   help="authentication server (port 1812 by default); repeat for more, tried in order")
    p.add_argument("--acct", action="append", metavar="IP[:PORT]",
                   help="accounting server (port 1813 by default); repeat for more; 'none' removes them")
    p.add_argument("--secret", help="the shared secret of the servers given ('-' asks)")

    p = add("topology", cmd_topology, "physical links between devices, found or declared", dev=False,
            aliases=["topo"])
    p.add_argument("-m", "--map", action="store_true", help="draw a map: boxes and lines, ports, client counts")
    p.add_argument("-W", "--width", type=int, help="map: fit this many columns (default: the terminal's)")
    p.add_argument("--layout", choices=("auto", "across", "down"), default="auto",
                   help="map: across (left to right), down (indented, any depth fits), or auto (default: across "
                        "when it fits the width readably)")
    p = add("link", cmd_link, "declare (or remove) a cable the controller cannot find itself", dev=False)
    p.add_argument("action", choices=["list", "add", "remove", "probe"], help="what to do; probe IFACE finds the "
                   "switch port one of this host's interfaces is cabled to (a burst of pings) and declares it")
    p.add_argument("a", nargs="?", default="", help="DEVICE:PORT (device 'controller' is this host); probe: IFACE")
    p.add_argument("--target", help="probe: ping this address (default: the interface's gateway, or the router "
                   "or a UniCLI device on its subnet)")
    p.add_argument("--dry-run", action="store_true", help="probe: show the port, don't declare the link")
    p.add_argument("b", nargs="?", help="add: the other end, DEVICE:PORT")

    p = add("template", cmd_template, "switch templates: one configuration for many switches", dev=False)
    p.add_argument("action", choices=["list", "show", "save", "load", "apply", "remove"], help="what to do")
    p.add_argument("name", nargs="?", help="template name")
    p.add_argument("device", nargs="?", help="save: the switch to copy; apply: the switch to change; "
                                             "load: the JSON file")
    p.add_argument("more", nargs="*", help="apply: more switches")
    p.add_argument("-d", "--description", help="save/load: a description")
    p.add_argument("--names", help="save/load: name pattern for adopted switches, e.g. wg-sw-{n} "
                                   "({n} = next free number, {mac} = end of the MAC)")
    p.add_argument("-f", "--file", help="load: JSON file (default stdin)")
    p.add_argument("-n", "--dry-run", action="store_true", help="apply: print the result, change nothing")

    p = add("config", cmd_config, "show/set/load device configuration", dev=False)
    p.add_argument("action", choices=["show", "set", "load", "provision"], help="what to do")
    p.add_argument("device", help="MAC, IP, name or unique prefix")
    p.add_argument("assignments", nargs="*", help="set: key=value (dotted keys, JSON values)")
    p.add_argument("-f", "--file", help="load: JSON file (default stdin)")

    p = add("tui", cmd_tui, "interactive front-panel view of a switch", dev=False)
    p.add_argument("device", nargs="?", help="start on this device (default: the first adopted one)")
    p.add_argument("--interval", type=float, help="seconds between screen data refreshes (default 2)")

    add("raw", cmd_raw, "dump the device's last inform payload")
    p = add("stats", cmd_stats, "traffic and resource statistics")
    p.add_argument("--port", type=int)
    p.add_argument("--since", default="1h", type=_check(parse_since, "window (e.g. 30m, 6h, 7d)"), help="window, e.g. 30m, 6h, 7d (default 1h)")
    p = add("events", cmd_events, "event log", dev=False)
    p.add_argument("device", nargs="?", help="MAC, IP, name or unique prefix (default: all)")
    p.add_argument("-n", "--limit", type=int, default=50)
    p = add("shell", cmd_shell, "interactive shell with tab completion (default on a terminal)", dev=False)
    p.add_argument("-f", "--file", help="run the commands in FILE ('-' for stdin) instead")
    p.add_argument("-e", "--exit-on-error", action="store_true", help="with --file: stop at the first failure")
    p = add("alerts", cmd_alerts, "alerts (e.g. new unknown devices): list, acknowledge, rules, notifiers",
            dev=False)
    p.add_argument("action", nargs="?", default="list",
                   choices=("list", "ack", "rules", "enable", "disable", "notify", "test"))
    p.add_argument("rest", nargs="*", help="ack: IDs or all; enable/disable: a rule (see unicli alerts rules); "
                   "notify: add webhook URL | add command PATH | remove N")
    p.add_argument("--all", action="store_true", help="list: also acknowledged alerts")
    p.add_argument("-n", "--limit", type=int, default=100)
    p.add_argument("--mac", help="ack: every open alert of this MAC")
    p.add_argument("--no-random", action="store_true", help="enable new-host: leave out random (private) MACs")
    p.add_argument("--random", action="store_true", help="enable new-host: include random MACs again")
    p.add_argument("--network", action="append", metavar="VLAN|untagged|all",
                   help="enable new-host: only on this site network (repeat; 'all' clears)")
    p.add_argument("--interval", type=int, metavar="MIN", help="enable rogue-dhcp / dhcp-down / config-drift: "
                   "minutes between checks (5-1440; default 15, drift 60)")
    for opt, what in (("wired", "a wired host moving to another switch port"),
                      ("wifi", "a Wi-Fi host roaming to another access point"),
                      ("network-change", "a host changing network (VLAN)")):
        p.add_argument(f"--{opt}", dest="network_moves" if opt == "network-change" else opt,
                       type=parse_bool, metavar="on|off", help=f"enable host-moved: alert on {what}")
    p.add_argument("--settle", type=int, metavar="MIN",
                   help="enable host-moved: minutes a host must have been at its old place (default 60)")
    p.add_argument("--fix", type=parse_bool, metavar="on|off",
                   help="enable config-drift: re-send UniCLI's configuration when a device drifts (default off)")
    p.add_argument("--recovery", type=parse_bool, metavar="on|off",
                   help="enable device-offline: also notify when the device is back, and acknowledge the alert "
                        "(default on)")
    p.add_argument("--cooldown", type=int, metavar="MIN",
                   help="enable camera-motion: minutes between two alerts of one camera (0-1440, default 10)")
    p.add_argument("--person", type=parse_bool, metavar="on|off",
                   help="enable camera-motion: only clips in which the camera saw a person (default off)")
    p.add_argument("--image", type=parse_bool, metavar="on|off",
                   help="enable camera-motion: send a picture of the clip's busiest moment with the alert "
                        "(ntfy: an attachment; needs ffmpeg; default off)")
    p.add_argument("--text", action="store_true", help="notify add webhook: send plain text (e.g. ntfy) "
                   "instead of JSON")
    p.add_argument("--show", action="store_true", help="rules / notify list: the full notifier URLs (the ntfy "
                   "topic to subscribe to)")
    p = add("kvm", cmd_kvm, "GL.iNet KVMs: status, a screenshot of the computer, ATX power", dev=False)
    p.add_argument("action", choices=("status", "snapshot", "media", "jiggler", "power"))
    p.add_argument("rest", nargs="*", help="status / snapshot: DEVICE; media: DEVICE connect IMAGE | DEVICE eject; "
                   "jiggler: DEVICE on|off; power: DEVICE on|off|force-off|reset")
    p.add_argument("--flash", action="store_true", help="media connect: as a USB flash drive, not a CD-ROM")
    p.add_argument("-o", "--output", help="snapshot: the JPEG file (default DEVICE-YYYYMMDD-HHMMSS.jpg)")
    p = add("camera", cmd_camera, "Tapo cameras without the cloud: set one up, its RTSP/ONVIF stream", dev=False)
    p.add_argument("action", choices=("onboard", "rtsp", "clips", "download", "delete", "picture", "archive", "sd",
                                      "adopt-onboarded"))
    p.add_argument("rest", nargs="*", help="onboard: [NAME]; rtsp / clips / download / delete / picture / sd: DEVICE; "
                   "archive: [on|off]; adopt-onboarded: MAC")
    p.add_argument("--date", help="clips / download / delete: one day, YYYY-MM-DD (default: the last 24 hours)")
    p.add_argument("--since", help="clips / download / delete: from this long ago (e.g. 2h, 3d)")
    p.add_argument("--clip", type=int, action="append", metavar="N",
                   help="download / delete: clip N as camera clips numbers it (repeatable; download "
                        "default: the latest)")
    p.add_argument("--all", action="store_true", help="download: every clip in that time; delete: every "
                   "downloaded copy in that time (delete removes UniCLI's .ts/.wav, not the camera's recording)")
    p.add_argument("--dir", help="download: where to save (default: here); NAME-YYYYMMDD-HHMMSS.ts and .wav; "
                   "archive: the archive's directory (default /var/lib/unicli/clips)")
    p.add_argument("--keep", type=int, metavar="DAYS", help="archive: delete archived clips after DAYS (default 30)")
    p.add_argument("--min-free", dest="min_free", type=float, metavar="GB",
                   help="archive: pause while the disk has less free (default 2)")
    p.add_argument("--format", action="store_true", help="sd: erase and format the card (with --yes)")
    p.add_argument("--yes", action="store_true", help="sd --format: yes, erase the recordings")
    p.add_argument("--ssid", help="onboard: the site network SSID the camera joins (2.4 GHz, WPA2)")
    p.add_argument("--netns", default="unicli-wifi", help="onboard: the network namespace with the Wi-Fi card "
                   "(default unicli-wifi)")
    p.add_argument("--iface", help="onboard: the Wi-Fi interface there (default: its only one)")
    p.add_argument("--camera", metavar="Tapo_Cam_XXXX", help="onboard: which camera, if several are in setup mode")
    p.add_argument("--user", help="onboard / rtsp: the RTSP/ONVIF user name (default tapoadmin)")
    p.add_argument("--rotate", action="store_true", help="rtsp: give the account a new random password")
    p.add_argument("--ip", help="adopt-onboarded: the camera's address")
    p = add("metrics", cmd_metrics, "metrics in the Prometheus format: print them, or serve them (config)",
            dev=False)
    p.add_argument("action", nargs="?", default="show", choices=("show", "config"))
    p.add_argument("--listen", metavar="ADDR:PORT|off",
                   help="config: serve /metrics there (e.g. 127.0.0.1:9131, or :9131 for all addresses); off stops it")
    p.add_argument("--token", help="config: require 'Authorization: Bearer TOKEN' (16+ characters)")
    p.add_argument("--no-token", action="store_true", help="config: no token")
    p = add("drift", cmd_drift, "has a device's configuration been changed on the device itself?", dev=False)
    p.add_argument("device", nargs="?", help="only this device")
    p.add_argument("--fix", action="store_true", help="send UniCLI's configuration again to drifted devices")
    p.add_argument("--last", action="store_true", help="show the last check (scheduled or not); asks no device")
    p = add("rename", cmd_rename, "rename a device (UniFi and RTLPlayground also take it as their hostname)")
    p.add_argument("name", nargs="+", help="the new name (spaces allowed)")
    p = add("firmware", cmd_firmware, "is newer firmware out? (looks it up online; installs nothing)", dev=False)
    p.add_argument("action", nargs="?", default="show", choices=("show", "check", "config", "cache"),
                   help="show: the last check; check: look it up now; config: who downloads firmware URLs; "
                        "cache: the images the controller downloaded")
    p.add_argument("device", nargs="?", help="check: only this device")
    p.add_argument("--fetch", choices=("controller", "device"),
                   help="config: the controller downloads an upgrade URL once and serves it to the devices "
                        "(default), or each device downloads it itself")
    p.add_argument("--keep", type=int, help="config: downloaded images kept (default 5)")
    p = add("backup", cmd_backup, "configuration backups: now, on a schedule, list, show, restore", dev=False)
    p.add_argument("action", nargs="?", default="list", choices=("list", "now", "show", "restore", "config"))
    p.add_argument("rest", nargs="*", help="now: devices (default: as configured); show: BACKUP (default latest); "
                   "restore: DEVICE [BACKUP]")
    p.add_argument("--schedule", choices=("off", "daily", "hourly"), help="config: when backups run by themselves")
    p.add_argument("--at", dest="b_at", metavar="HH:MM", help="config: daily at this local time (default 03:30)")
    p.add_argument("--every", dest="b_every", type=int, metavar="H", help="config: hourly: every H hours (1-168)")
    p.add_argument("--keep", dest="b_keep", type=int, metavar="N", help="config: keep the last N backups (default 14)")
    p.add_argument("--dir", dest="b_dir", metavar="PATH", help="config: where (root only; default "
                   "/var/lib/unicli/backups)")
    p.add_argument("--devices", dest="b_devices", metavar="all|A,B", help="config: which devices (default all)")
    p.add_argument("--state", choices=("yes", "no"), help="config: include UniCLI's own database (default yes)")
    p.add_argument("--yes", action="store_true", help="restore: go ahead")
    p = add("ssh-creds", cmd_ssh_creds, "show or change the SSH login pushed to devices", dev=False)
    p.add_argument("--username")
    p.add_argument("--password")
    return ap


def run(app: App) -> int:
    """Run one parsed command; returns the exit status (errors go to stderr)."""
    try:
        app.a.fn(app)
        sys.stdout.flush()
        return app.rc
    except APIError as e:
        print(f"unicli: {e}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        # the reader went away (e.g. `unicli events | head`): stop quietly
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 141
    except (OSError, ValueError) as e:
        print(f"unicli: {e}", file=sys.stderr)
        return EXIT_ERROR


def cmd_shell(app: App):
    from .shell import Shell
    app.rc = Shell(app).loop()


def main(argv=None) -> int:
    ap = build_parser()
    a = ap.parse_args(argv)
    if not getattr(a, "fn", None):
        if sys.stdin.isatty() and sys.stdout.isatty():
            a.fn = cmd_shell  # no command on a terminal: interactive shell
        else:
            ap.print_help(sys.stderr)
            return EXIT_USAGE
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.WARNING,
                        format="%(levelname)s %(message)s")
    try:
        settings = load(a.config)
        be = connect(settings, a.mode)
    except (APIError, ValueError, OSError) as e:
        print(f"unicli: {e}", file=sys.stderr)
        return EXIT_ERROR
    try:
        return run(App(a, be, settings))
    except RuntimeError as e:      # e.g. no address to tell devices: a setting to make, not a crash
        print(f"unicli: {e}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print(file=sys.stderr)
        return 130
    finally:
        be.close()


if __name__ == "__main__":
    raise SystemExit(main())
