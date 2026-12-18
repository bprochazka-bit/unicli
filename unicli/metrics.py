"""Metrics export: what UniCLI knows, in the Prometheus text format.

Served by the service on its own listener when "metrics" is configured
(unicli metrics config --listen ADDR:PORT [--token T]); off by default.
`unicli metrics` prints the same text once (service or on-demand).

Only the network's state and counters: device and port names, models,
VLAN ids and counts. No client MACs, addresses or host names.

    unicli_device_up / _uptime_seconds / _cpu_percent / _memory_percent /
        _temperature_celsius / _poe_used_watts / _in_sync /
        _firmware_update_available / _config_drift          {device, mac, model, role}
    unicli_port_up / _speed_mbps / _poe_watts /
        _{rx,tx}_{bytes,packets,errors,dropped}_total        {device, port, name}
    unicli_ap_clients                                        {device, band}
    unicli_network_hosts_online                              {network, vlan}
    unicli_alerts_open                                       {kind}
    unicli_backup_last_timestamp_seconds, unicli_backup_last_ok
    unicli_info                                              {version, mode}
"""
from __future__ import annotations

import hmac
import http.server
import logging
import threading
import time

log = logging.getLogger("unicli.metrics")

DEFAULTS = {"listen": "", "token": ""}


def _esc(v) -> str:
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Writer:
    def __init__(self):
        self.out: list[str] = []
        self.seen: set[str] = set()

    def add(self, name: str, kind: str, help_: str, value, /, **labels) -> None:
        if value is None:
            return
        try:
            v = float(value)
        except (TypeError, ValueError):
            return
        if name not in self.seen:
            self.seen.add(name)
            self.out.append(f"# HELP {name} {help_}")
            self.out.append(f"# TYPE {name} {kind}")
        lab = ",".join(f'{k}="{_esc(x)}"' for k, x in labels.items() if x is not None)
        self.out.append(f"{name}{{{lab}}} {int(v) if v == int(v) and abs(v) < 1e15 else v}" if lab
                        else f"{name} {int(v) if v == int(v) and abs(v) < 1e15 else v}")

    def text(self) -> str:
        # Prometheus wants each metric's samples together, after its HELP/TYPE
        groups: dict[str, list[str]] = {}
        order: list[str] = []
        cur = None
        for line in self.out:
            if line.startswith("# HELP "):
                cur = line.split()[2]
                order.append(cur)
                groups[cur] = [line]
            elif line.startswith("# TYPE "):
                groups[line.split()[2]].append(line)
            else:
                name = line.split("{", 1)[0].split(" ", 1)[0]
                groups[name].append(line)
        return "\n".join(x for n in order for x in groups[n]) + "\n"


def collect(ctl) -> str:
    """The metrics text for a Controller."""
    from . import __version__, backup, drivers
    w = Writer()
    w.add("unicli_info", "gauge", "UniCLI version and mode", 1, version=__version__,
          mode="service" if ctl.service else "on-demand")
    fw = {r["mac"]: r for r in (ctl.store.get_setting("firmware_check") or {}).get("devices", [])}
    drift = (ctl.store.get_setting("drift_last") or {}).get("devices") or {}
    for d in ctl.store.devices():
        if d["state"] != "adopted":
            continue
        drv = ctl.drivers.get(d.get("driver") or drivers.DEFAULT)
        if not drv:
            continue
        try:
            role = drv.role(d)
            lab = {"device": d["name"] or d["mac"], "mac": d["mac"], "model": d.get("model_display") or d.get("model"),
                   "role": role}
            online = ctl.is_online(d)
            w.add("unicli_device_up", "gauge", "1 while the device reports to UniCLI", int(online), **lab)
            inf = drv.info(d) or {}
            if online:
                w.add("unicli_device_uptime_seconds", "gauge", "device uptime", inf.get("uptime"), **lab)
                w.add("unicli_device_cpu_percent", "gauge", "device CPU load", inf.get("cpu"), **lab)
                w.add("unicli_device_memory_percent", "gauge", "device memory use", inf.get("mem"), **lab)
                w.add("unicli_device_temperature_celsius", "gauge", "device temperature", inf.get("temperature"),
                      **lab)
            want = ctl.desired_version(d)
            if want:
                w.add("unicli_device_in_sync", "gauge", "1 when the device runs UniCLI's configuration",
                      int(want == d.get("cfgversion")), **lab)
            if d["mac"] in fw and fw[d["mac"]].get("available") is not None:
                from .firmware import newer
                row = fw[d["mac"]]
                avail = bool(row.get("latest") and d.get("version") and newer(row["latest"], d["version"]))
                w.add("unicli_device_firmware_update_available", "gauge",
                      "1 when the last firmware check found newer firmware", int(avail), **lab)
            if d["mac"] in drift:
                w.add("unicli_device_config_drift", "gauge",
                      "1 when the last drift check found the device changed outside UniCLI",
                      int(bool(drift[d["mac"]].get("items"))), **lab)
            if not online:
                continue
            ports = drv.ports(d)
            poe = 0.0
            for p in ports:
                pl = {"device": lab["device"], "port": p["port"], "name": p.get("name") or None}
                w.add("unicli_port_up", "gauge", "1 when the port has link", int(bool(p.get("up"))), **pl)
                w.add("unicli_port_speed_mbps", "gauge", "link speed", p.get("speed") if p.get("up") else 0, **pl)
                for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "rx_errors", "tx_errors",
                          "rx_dropped", "tx_dropped"):
                    w.add(f"unicli_port_{k}_total", "counter", f"port {k.replace('_', ' ')} counter", p.get(k), **pl)
                if p.get("poe_capable") or p.get("poe_power"):
                    w.add("unicli_port_poe_watts", "gauge", "PoE power drawn on the port", p.get("poe_power") or 0,
                          **pl)
                    try:
                        poe += float(p.get("poe_power") or 0)
                    except (TypeError, ValueError):
                        pass
            if any(p.get("poe_capable") for p in ports):
                w.add("unicli_device_poe_used_watts", "gauge", "PoE power drawn on all ports", poe, **lab)
        except Exception:  # noqa: BLE001 - one bad status document must not hide the rest
            log.exception("metrics: %s", d["mac"])
    names = {d["mac"]: d["name"] or d["mac"] for d in ctl.store.devices()}
    for r in ctl.store.query("SELECT device, band, COUNT(*) AS n FROM clients WHERE last_seen>? AND band IS NOT NULL "
                             "GROUP BY device, band", (time.time() - 300,)):
        w.add("unicli_ap_clients", "gauge", "Wi-Fi clients seen in the last 5 minutes", r["n"],
              device=names.get(r["device"], r["device"]), band=r["band"])
    nets = ctl.networks()
    for r in ctl.store.query("SELECT vlan, COUNT(*) AS n FROM host_state WHERE online=1 GROUP BY vlan"):
        v = r["vlan"] if r["vlan"] is not None else ""
        w.add("unicli_network_hosts_online", "gauge", "hosts online per site network (unicli clients)", r["n"],
              vlan=v or "unknown", network=nets.get(str(v), {}).get("name") or ("untagged" if v == "0" else None))
    from . import alerts
    open_ = {k: 0 for k in alerts.ALERT_KINDS}
    for r in ctl.store.query("SELECT kind, COUNT(*) AS n FROM alerts WHERE acked IS NULL GROUP BY kind"):
        open_[r["kind"]] = r["n"]
    for k, n in open_.items():
        w.add("unicli_alerts_open", "gauge", "open (unacknowledged) alerts", n, kind=k)
    try:
        runs = backup.runs(backup.config(ctl.store))
    except Exception:  # noqa: BLE001
        runs = []
    if runs and runs[0].get("time"):
        w.add("unicli_backup_last_timestamp_seconds", "gauge", "when the last backup ran", runs[0]["time"])
        ok = not runs[0].get("incomplete") and not runs[0].get("errors") and \
            not any(x.get("error") for x in runs[0].get("devices") or [])
        w.add("unicli_backup_last_ok", "gauge", "1 when the last backup saved everything", int(ok))
    return w.text()


def check_listen(listen: str) -> tuple[str, int] | None:
    """'' -> None (off); 'HOST:PORT' or ':PORT' -> (host, port)."""
    listen = (listen or "").strip()
    if not listen:
        return None
    host, sep, port = listen.rpartition(":")
    if not sep or not port.isdigit() or not 0 <= int(port) <= 65535:
        raise ValueError("listen is HOST:PORT, e.g. 127.0.0.1:9131 or :9131 (all addresses)")
    host = host.strip("[]") or "0.0.0.0"
    return host, int(port)


class _Handler(http.server.BaseHTTPRequestHandler):
    server_version = "UniCLI"

    def do_GET(self):
        if self.path.split("?", 1)[0] not in ("/metrics", "/"):
            self.send_error(404)
            return
        token = self.server.token
        if token:
            got = self.headers.get("Authorization", "")
            if not hmac.compare_digest(got.encode(), f"Bearer {token}".encode()):
                self.send_response(401)
                self.send_header("WWW-Authenticate", "Bearer")
                self.end_headers()
                return
        try:
            body = collect(self.server.ctl).encode()
        except Exception as e:  # noqa: BLE001
            log.exception("metrics")
            self.send_error(500, str(e))
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class MetricsServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr: tuple[str, int], ctl, token: str = ""):
        self.ctl, self.token = ctl, token
        if ":" in addr[0]:
            import socket
            self.address_family = socket.AF_INET6
        super().__init__(addr, _Handler)
        self.thread = threading.Thread(target=self.serve_forever, name="metrics", daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.shutdown()
        self.server_close()
