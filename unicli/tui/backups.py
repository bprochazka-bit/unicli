"""The Backups tab: the backups kept, back up now, restore a device's
configuration, and the schedule (unicli backup)."""
from __future__ import annotations

import threading
import time

from .clients import Picker
from .forms import Confirm, Field, Form, info
from .common import C
from .views import ListView


def schedule_text(c: dict) -> str:
    if c["schedule"] == "daily":
        return f"daily at {c['at']}"
    if c["schedule"] == "hourly":
        return f"every {c['every']} h"
    return "off (only b: back up now)"


def size_text(n: int) -> str:
    for unit in ("B", "K", "M", "G"):
        if n < 1024 or unit == "G":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return str(n)


class BackupsView(ListView):
    name = "Backups"
    hints = [("↑↓", "choose"), ("b", "back up now"), ("u", "restore a device"), ("c", "schedule")]
    help = [("↑↓ PgUp PgDn", "choose a backup"), ("b", "back up now (as configured)"),
            ("u", "restore: put a device's UniCLI configuration back from the chosen backup and send it"),
            ("c", "schedule, how many to keep, which devices, UniCLI's database"),
            ("", "files: unicli backup show; the folder: unicli backup config --dir (root)")]

    def __init__(self, app):
        super().__init__(app)
        self.cfg: dict = {}
        self.runs: list[dict] = []
        self.loaded_at = 0.0
        self.loading = False
        self.running = False

    def count(self) -> int:
        return len(self.runs)

    def load(self) -> None:
        if self.loading:
            return
        self.loading = True

        def work():
            try:
                r = self.app.call("backup_list")
                self.cfg, self.runs = r["config"], r["runs"]
            except Exception as e:  # noqa: BLE001
                self.app.say(f"backups: {e}", C.err)
            finally:
                self.loaded_at = time.time()
                self.loading = False
        threading.Thread(target=work, daemon=True).start()

    def key(self, ch) -> bool:
        if self.move(ch):
            return True
        if ch == "b":
            self.backup_now()
        elif ch == "u":
            self.restore()
        elif ch == "c":
            self.form_config()
        else:
            return False
        return True

    # -- actions ------------------------------------------------------------------
    def backup_now(self) -> None:
        if self.running:
            self.app.say("a backup is running", C.warn)
            return
        self.running = True
        self.app.say("backing up...", C.dim, sticky=True)

        def work():
            try:
                r = self.app.call("backup_now")
                if r["errors"]:
                    self.app.say(f"backup {r['id']}: {len(r['errors'])} problem(s): {r['errors'][0]}", C.warn,
                                 sticky=True)
                else:
                    self.app.say(f"backup {r['id']}: {len(r['devices'])} device(s), {size_text(r['size'])}", C.ok)
            except Exception as e:  # noqa: BLE001
                self.app.say(f"backup: {e}", C.err, sticky=True)
            finally:
                self.running = False
                self.sel = 0
                self.loaded_at = 0
        threading.Thread(target=work, daemon=True).start()

    def restore(self) -> None:
        if not self.runs:
            self.app.say("no backups yet: b backs up now", C.warn)
            return
        run = self.runs[self.sel]
        devs = [d for d in run.get("devices", []) if any(f.endswith(".unicli.json") for f in d.get("files", []))]
        if not devs:
            self.app.say(f"backup {run['id']} has no device configurations", C.warn)
            return

        def picked(d):
            def yes():
                try:
                    r = self.app.call("backup_restore", device=d["mac"], run=run["id"])
                except Exception as e:  # noqa: BLE001
                    return str(e)
                self.app.say(f"{r['device']}: configuration from {r['run']} restored, sending it", C.ok)
                self.app.follow(f"{r['device']}: restore", r["mac"])
                return None
            other = [f for f in d["files"] if not f.endswith(".unicli.json")]
            self.app.overlay = Confirm(
                "restore", [f"Replace UniCLI's configuration of {d['name']} with the one from backup {run['id']} "
                            "and send it to the device?"]
                + ([f"The device's own files ({', '.join(f.split('.')[-1] for f in other)}) are not sent: "
                    "they are for a manual restore on the device."] if other else []), yes, yes_label="restore")
        self.app.overlay = Picker(f"restore from {run['id']}: which device",
                                  [(d, f"{d['name']}  ({d['mac']})") for d in devs], picked)

    def form_config(self) -> None:
        c = self.cfg
        if not c:
            return

        def submit(v):
            devs = v["devices"].strip()
            try:
                r = self.app.call("backup_config", schedule=v["schedule"], at=v["at"].strip(), every=v["every"],
                                  keep=v["keep"],
                                  devices=None if devs in ("", "all") else [x.strip() for x in devs.split(",")],
                                  state=v["state"])
            except Exception as e:  # noqa: BLE001
                return str(e)
            self.cfg = {**self.cfg, **r}
            self.app.say(f"backups: {schedule_text(r)}, keep {r['keep']}", C.ok)
            self.loaded_at = 0
            return None
        self.app.overlay = Form("backup schedule", [
            Field("schedule", "schedule", c["schedule"], kind="choice",
                  options=[("daily", "daily"), ("hourly", "every N hours"), ("off", "off (only back up now)")]),
            Field("at", "time (HH:MM)", c["at"], visible=lambda v: v["schedule"] == "daily",
                  help="local time, 24 h"),
            Field("every", "every (hours)", c["every"], kind="int", visible=lambda v: v["schedule"] == "hourly",
                  help="1 to 168"),
            Field("keep", "keep", c["keep"], kind="int", help="backups kept; older ones are removed"),
            Field("devices", "devices", ", ".join(c["devices"]) if c["devices"] else "all",
                  help="all, or names / MACs separated by commas"),
            Field("state", "UniCLI database", bool(c["state"]), kind="bool",
                  help="device keys, RADIUS users, settings, history"),
            info(f"folder: {c['dir']} (change it with unicli backup config --dir, as root)"),
        ], submit, width=66, submit_label="save")

    # -- drawing ------------------------------------------------------------------
    def draw(self, y: int, h: int, w: int) -> None:
        if time.time() - self.loaded_at > 10:
            self.load()
        c = self.cfg
        if not c:
            self.s.put(y, 2, "loading...", C.dim)
            return
        last = time.strftime("%Y-%m-%d %H:%M", time.localtime(c["last"])) if c.get("last") else "not yet"
        self.s.put(y, 2, f"{schedule_text(c)} · keep {c['keep']} · "
                   f"{'all devices' if not c['devices'] else ', '.join(c['devices'])}"
                   f"{' + UniCLI database' if c['state'] else ''} · last scheduled: {last}", C.dim, maxw=w - 3)
        if not self.runs:
            self.s.put(y + 2, 4, "no backups yet: b backs up now", C.dim)
            return
        self.sel = min(self.sel, len(self.runs) - 1)
        run = self.runs[self.sel]
        detail = len(run.get("devices", [])) + 3 + len(run.get("errors", []))
        rows = max(3, min(len(self.runs), h - 4 - detail))
        self.s.put(y + 1, 2, f"{'BACKUP':<17}{'TIME':<18}{'WHY':<11}{'DEVICES':<9}{'DB':<5}{'SIZE':<8}RESULT", C.heading)
        top = max(0, min(self.sel - rows // 2, len(self.runs) - rows))
        for i, m in enumerate(self.runs[top:top + rows]):
            sel = top + i == self.sel
            res = "incomplete" if m.get("incomplete") else (
                f"{len(m['errors'])} problem(s)" if m.get("errors") else "ok")
            when = time.strftime("%Y-%m-%d %H:%M", time.localtime(m["time"])) if m.get("time") else "-"
            line = (f"{m['id']:<17}{when:<18}{m.get('why', '-'):<11}{len(m.get('devices', [])):<9}"
                    f"{'yes' if m.get('state') else 'no':<5}{size_text(m.get('size') or 0):<8}")
            ry = y + 2 + i
            if sel:
                self.s.put(ry, 0, "▸", C.accent)
            x = self.s.put(ry, 2, line, C.sel if sel else C.text, maxw=w - 3)
            self.s.put(ry, x, res, C.ok if res == "ok" else C.warn)
        dy = y + 3 + rows
        self.s.put(dy, 2, f"backup {run['id']}:", C.heading)
        for i, d in enumerate(run.get("devices", [])):
            if dy + 1 + i >= y + h:
                break
            files = ", ".join(f[len(d.get("base", "")) + 1:] if d.get("base") else f for f in d.get("files", []))
            x = self.s.put(dy + 1 + i, 4, f"{d['name']:<28}", C.text)
            x = self.s.put(dy + 1 + i, x, files or "-", C.dim, maxw=max(0, w - x - 2))
            if d.get("error"):
                self.s.put(dy + 1 + i, x + 2, "! " + d["error"], C.warn, maxw=max(0, w - x - 4))
        if run.get("state") and dy + 1 + len(run.get("devices", [])) < y + h:
            self.s.put(dy + 1 + len(run["devices"]), 4, f"{'UniCLI database':<28}", C.text)
            self.s.put(dy + 1 + len(run["devices"]), 32, run["state"], C.dim)
