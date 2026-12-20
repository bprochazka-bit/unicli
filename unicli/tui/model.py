"""Background polling and the data the views draw from."""

from __future__ import annotations

import collections
import threading
import time

from .. import devcfg
from ..cli import APIError


class Model:
    def __init__(self):
        self.lock = threading.RLock()  # TUI key handlers hold it and may select a device
        self.all_devices: list[dict] = []   # every known device, any state
        self.devices: list[dict] = []       # adopted ones (or all, if none adopted)
        self.mac: str | None = None
        self.device: dict = {}
        self.ports: list[dict] = []
        self.events: list[dict] = []
        self.clients: list[dict] = []
        self.cfg: dict = {}                 # desired configuration, validated
        self.cfg_error = ""
        self.error = ""
        self.updated = 0.0
        # (mac, port) -> deque of (rx_bps, tx_bps); last byte counters per device
        self.history: dict[tuple, collections.deque] = {}
        self.rates: dict[tuple, tuple[float, float]] = {}
        self._last: dict[str, tuple[float, dict]] = {}

    def ingest_ports(self, mac: str, seen: float, ports: list[dict]) -> None:
        prev = self._last.get(mac)
        if prev and seen > prev[0]:
            dt = seen - prev[0]
            for p in ports:
                old = prev[1].get(p["port"])
                if not old or p.get("rx_bytes") is None or old[0] is None:
                    continue
                drx, dtx = p["rx_bytes"] - old[0], p["tx_bytes"] - old[1]
                if drx < 0 or dtx < 0:  # counters cleared
                    continue
                r = (drx * 8 / dt, dtx * 8 / dt)
                self.rates[(mac, p["port"])] = r
                self.history.setdefault((mac, p["port"]), collections.deque(maxlen=40)).append(r)
        if not prev or seen > prev[0]:
            self._last[mac] = (seen, {p["port"]: (p.get("rx_bytes"), p.get("tx_bytes")) for p in ports})

    def select(self, mac: str) -> None:
        """Switch the managed device (call with the lock held)."""
        if mac != self.mac:
            self.mac = mac
            self.device, self.ports, self.events, self.clients, self.cfg = {}, [], [], [], {}

    @property
    def adopted(self) -> bool:
        return self.device.get("state") == "adopted"


class Poller(threading.Thread):
    def __init__(self, be, model: Model, interval: float):
        super().__init__(daemon=True)
        self.be, self.m, self.interval = be, model, interval
        self.wake = threading.Event()
        self.stop = False
        self.kicked: set[str] = set()

    def run(self) -> None:
        while not self.stop:
            try:
                self.poll()
            except APIError as e:
                with self.m.lock:
                    self.m.error = str(e)
            except Exception as e:  # noqa: BLE001  keep the UI alive
                with self.m.lock:
                    self.m.error = f"{type(e).__name__}: {e}"
            self.wake.wait(self.interval)
            self.wake.clear()

    def poll(self) -> None:
        all_devs = self.be.call("devices")
        adopted = [d for d in all_devs if d["state"] == "adopted"]
        with self.m.lock:
            self.m.all_devices = all_devs
            self.m.devices = adopted or all_devs
            if all_devs and self.m.mac not in [d["mac"] for d in all_devs]:
                self.m.select((adopted or all_devs)[0]["mac"])
            mac = self.m.mac
        if not mac:
            with self.m.lock:
                self.m.device, self.m.ports = {}, []
                self.m.error = ""
                self.m.updated = time.time()
            return
        if self.be.mode == "on-demand" and mac not in self.kicked:
            # The in-process controller receives the device's regular informs
            # while the TUI is open; ask for one now so the screen fills fast.
            self.kicked.add(mac)
            try:
                self.be.call("kick", device=mac)
            except APIError:
                pass
        dev = self.be.call("device", device=mac)
        ports = self.be.call("ports", device=mac)
        events = self.be.call("events", limit=30, device=mac)
        clients = self.be.call("clients", device=mac, max_age=600)
        cfg, cfg_error = {}, ""
        if dev.get("state") == "adopted":
            try:
                raw = self.be.call("get_config", device=mac)
            except APIError as e:          # read-only access: no configs (they hold secrets)
                raw, cfg_error = None, str(e)
            if raw is not None:
                try:
                    cfg = devcfg.validate(raw)
                except devcfg.ConfigError as e:
                    cfg, cfg_error = raw, str(e)
        with self.m.lock:
            if self.m.mac != mac:  # the user switched devices meanwhile
                return
            self.m.device, self.m.ports = dev, ports
            self.m.events = sorted(events, key=lambda e: e["id"], reverse=True)
            self.m.clients = clients
            self.m.cfg, self.m.cfg_error = cfg, cfg_error
            self.m.ingest_ports(mac, dev.get("last_seen") or 0, ports)
            self.m.error, self.m.updated = "", time.time()
