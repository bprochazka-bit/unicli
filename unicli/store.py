"""Persistent controller state (SQLite)."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    mac TEXT PRIMARY KEY,
    driver TEXT NOT NULL DEFAULT 'unifi',    -- unicli/drivers name
    name TEXT,
    model TEXT,
    model_display TEXT,
    ip TEXT,
    version TEXT,
    serial TEXT,
    state TEXT NOT NULL DEFAULT 'pending',   -- pending | adopting | adopted
    authkey TEXT,
    cfgversion TEXT,          -- version the device last reported
    desired_cfg TEXT,         -- JSON device configuration
    baseline_cfg TEXT,        -- factory system.cfg captured at adoption
    adopt_user TEXT,          -- credentials used for SSH before provisioning
    adopt_pass TEXT,
    first_seen REAL,
    last_seen REAL,           -- last inform
    last_discovered REAL,
    last_inform TEXT,         -- the driver's last status document (JSON)
    last_stats REAL DEFAULT 0,
    adopted_at REAL,
    provisioned_at REAL,
    provision_error TEXT
);
CREATE TABLE IF NOT EXISTS commands (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    payload TEXT NOT NULL,
    created REAL NOT NULL,
    sent REAL
);
CREATE INDEX IF NOT EXISTS commands_pending ON commands(mac, sent);
CREATE TABLE IF NOT EXISTS port_stats (
    ts REAL NOT NULL, mac TEXT NOT NULL, port INTEGER NOT NULL,
    up INTEGER, speed INTEGER,
    rx_bytes INTEGER, tx_bytes INTEGER, rx_packets INTEGER, tx_packets INTEGER,
    rx_errors INTEGER, tx_errors INTEGER, rx_dropped INTEGER, tx_dropped INTEGER,
    poe_power REAL
);
CREATE INDEX IF NOT EXISTS port_stats_idx ON port_stats(mac, port, ts);
CREATE TABLE IF NOT EXISTS device_stats (
    ts REAL NOT NULL, mac TEXT NOT NULL,
    uptime INTEGER, cpu REAL, mem REAL, temperature REAL, poe_budget_used REAL
);
CREATE INDEX IF NOT EXISTS device_stats_idx ON device_stats(mac, ts);
CREATE TABLE IF NOT EXISTS clients (
    mac TEXT NOT NULL, device TEXT NOT NULL, port INTEGER, vlan INTEGER, ip TEXT,
    first_seen REAL, last_seen REAL, ssid TEXT, band TEXT, signal INTEGER, hostname TEXT, vendor TEXT,
    PRIMARY KEY (mac, device)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, mac TEXT, kind TEXT NOT NULL, message TEXT
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS host_state (
    mac TEXT PRIMARY KEY, first_seen REAL, last_seen REAL, ip TEXT, at TEXT, port INTEGER, ssid TEXT,
    vlan TEXT, name TEXT, online INTEGER
);
CREATE TABLE IF NOT EXISTS host_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, mac TEXT NOT NULL, kind TEXT NOT NULL, old TEXT, new TEXT
);
CREATE INDEX IF NOT EXISTS host_history_idx ON host_history(mac, ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL, kind TEXT NOT NULL, mac TEXT, message TEXT, data TEXT, acked REAL
);
CREATE INDEX IF NOT EXISTS alerts_idx ON alerts(acked, ts);
"""


class Store:
    def __init__(self, path: str):
        os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
        self.path = path
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
        os.chmod(path, 0o600)  # holds device keys and credentials
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        cols = {r[1] for r in self.db.execute("PRAGMA table_info(devices)")}
        if "provision_error" not in cols:  # upgrade older databases
            self.db.execute("ALTER TABLE devices ADD COLUMN provision_error TEXT")
        if "driver" not in cols:
            self.db.execute("ALTER TABLE devices ADD COLUMN driver TEXT NOT NULL DEFAULT 'unifi'")
        ccols = {r[1] for r in self.db.execute("PRAGMA table_info(clients)")}
        for c, t in (("ssid", "TEXT"), ("band", "TEXT"), ("signal", "INTEGER"), ("hostname", "TEXT"),
                     ("vendor", "TEXT")):
            if c not in ccols:  # Wi-Fi details and names (older databases)
                self.db.execute(f"ALTER TABLE clients ADD COLUMN {c} {t}")
        self.lock = threading.RLock()

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def execute(self, sql: str, params=()) -> sqlite3.Cursor:
        with self.lock:
            return self.db.execute(sql, params)

    def rekey_device(self, old: str, new: str) -> None:
        """Keep a device under another MAC: everything recorded about it moves along."""
        with self.lock:
            if self.db.execute("SELECT 1 FROM devices WHERE mac=?", (new,)).fetchone():
                raise ValueError(f"{new} is already a device")
            self.db.execute("BEGIN")
            try:
                for table, col in (("devices", "mac"), ("commands", "mac"), ("port_stats", "mac"),
                                   ("device_stats", "mac"), ("events", "mac"), ("alerts", "mac"),
                                   ("clients", "device")):
                    self.db.execute(f"UPDATE {table} SET {col}=? WHERE {col}=?", (new, old))
                for key, value in self.db.execute("SELECT key, value FROM settings").fetchall():
                    nkey = key.replace(old, new)
                    nvalue = value.replace(old, new) if isinstance(value, str) else value
                    if (nkey, nvalue) != (key, value):
                        self.db.execute("DELETE FROM settings WHERE key=?", (key,))
                        self.db.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?,?)", (nkey, nvalue))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def query(self, sql: str, params=()) -> list[dict]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, params).fetchall()]

    # --- devices --------------------------------------------------------
    def get_device(self, mac: str) -> dict | None:
        rows = self.query("SELECT * FROM devices WHERE mac=?", (mac,))
        return rows[0] if rows else None

    def devices(self) -> list[dict]:
        return self.query("SELECT * FROM devices ORDER BY ip")

    def upsert_device(self, mac: str, **fields) -> None:
        with self.lock:
            if not self.get_device(mac):
                now = time.time()
                self.db.execute("INSERT INTO devices(mac, first_seen) VALUES (?, ?)", (mac, now))
            if fields:
                cols = ", ".join(f"{k}=?" for k in fields)
                self.db.execute(f"UPDATE devices SET {cols} WHERE mac=?", (*fields.values(), mac))

    def delete_device(self, mac: str) -> None:
        with self.lock:
            for t, col in (("devices", "mac"), ("commands", "mac"), ("port_stats", "mac"),
                           ("device_stats", "mac"), ("clients", "device")):
                self.db.execute(f"DELETE FROM {t} WHERE {col}=?", (mac,))

    # --- commands -------------------------------------------------------
    def add_command(self, mac: str, payload: dict) -> int:
        return self.execute("INSERT INTO commands(mac, payload, created) VALUES (?,?,?)",
                            (mac, json.dumps(payload), time.time())).lastrowid

    def next_command(self, mac: str) -> dict | None:
        rows = self.query("SELECT * FROM commands WHERE mac=? AND sent IS NULL ORDER BY id LIMIT 1", (mac,))
        return rows[0] if rows else None

    def pending_commands(self, mac: str | None = None) -> list[dict]:
        if mac:
            return self.query("SELECT * FROM commands WHERE mac=? AND sent IS NULL ORDER BY id", (mac,))
        return self.query("SELECT * FROM commands WHERE sent IS NULL ORDER BY id")

    def mark_sent(self, cmd_id: int) -> None:
        self.execute("UPDATE commands SET sent=? WHERE id=?", (time.time(), cmd_id))

    # --- events ---------------------------------------------------------
    def event(self, mac: str | None, kind: str, message: str) -> None:
        self.execute("INSERT INTO events(ts, mac, kind, message) VALUES (?,?,?,?)",
                     (time.time(), mac, kind, message))

    def events(self, limit: int = 50, mac: str | None = None) -> list[dict]:
        if mac:
            rows = self.query("SELECT * FROM events WHERE mac=? ORDER BY id DESC LIMIT ?", (mac, limit))
        else:
            rows = self.query("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))
        return rows[::-1]

    # --- settings -------------------------------------------------------
    def get_setting(self, key: str, default=None):
        rows = self.query("SELECT value FROM settings WHERE key=?", (key,))
        return json.loads(rows[0]["value"]) if rows else default

    def set_setting(self, key: str, value) -> None:
        self.execute("INSERT INTO settings(key, value) VALUES (?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, json.dumps(value)))

    # --- maintenance ----------------------------------------------------
    def prune(self, retention_days: int, history_days: int | None = None) -> None:
        cutoff = time.time() - retention_days * 86400
        with self.lock:
            if history_days:
                hcut = time.time() - history_days * 86400
                self.db.execute("DELETE FROM host_history WHERE ts < ?", (hcut,))
                self.db.execute("DELETE FROM host_state WHERE last_seen < ?", (hcut,))
                self.db.execute("DELETE FROM alerts WHERE ts < ?", (hcut,))
            self.db.execute("DELETE FROM port_stats WHERE ts < ?", (cutoff,))
            self.db.execute("DELETE FROM device_stats WHERE ts < ?", (cutoff,))
            self.db.execute("DELETE FROM commands WHERE sent IS NOT NULL AND sent < ?", (cutoff,))
            self.db.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self.db.execute("DELETE FROM clients WHERE last_seen < ?", (cutoff,))
