"""Templates tab: switch templates (see unicli/templates.py).

List the templates, see what each one sets, save the selected switch as a
template, apply one to the selected switch (after a preview of what would
change), edit a template's description and name pattern, or delete it.
"""

from __future__ import annotations

import curses
import json
import threading
import time

from .common import C, ports_text
from .forms import ENTER, Confirm, Field, Form, Message, info


def _short(v, n: int = 28) -> str:
    if v is None:
        return "-"
    if isinstance(v, bool):
        return "on" if v else "off"
    s = v if isinstance(v, str) else json.dumps(v, separators=(",", ":"))
    return s if len(s) <= n else s[:n - 1] + "…"


def _port_sort(spec: str) -> tuple:
    if spec == "*":
        return (0, 0)
    head = spec.replace(",", "-").split("-")[0]
    return (1 if ("-" in spec or "," in spec) else 2, int(head) if head.isdigit() else 0)


def template_summary(t: dict) -> list[tuple[str, str]]:
    """(label, text) rows describing what a template sets."""
    cfg = t.get("config") or {}
    out = []
    if t.get("description"):
        out.append(("description", t["description"]))
    if t.get("model"):
        out.append(("saved from", t["model"]))
    out.append(("names", t.get("name") or "keep the switch's own"))
    if t.get("pending"):
        out.append(("waiting", ", ".join(t["pending"]) + " (applied when adopted)"))
    vlans = cfg.get("vlans") or {}
    if vlans:
        out.append(("VLANs", ", ".join(f"{v} {(n or {}).get('name', '')}".strip()
                                         for v, n in sorted(vlans.items(), key=lambda kv: int(kv[0])))))
    for k in sorted(cfg):
        if k in ("vlans", "ports"):
            continue
        out.append((k, _short(cfg[k], 60)))
    for spec in sorted(cfg.get("ports") or {}, key=_port_sort):
        settings = cfg["ports"][spec]
        label = "every port" if spec == "*" else f"port{'s' if ('-' in spec or ',' in spec) else ''} {spec}"
        out.append((label, ", ".join(f"{k} {_short(v, 20)}" for k, v in sorted(settings.items())) or "-"))
    return out


def config_changes(before: dict, after: dict) -> list[str]:
    """What applying a configuration would change, one line per change;
    ports with the same change are grouped."""
    out = []
    va, vb = before.get("vlans") or {}, after.get("vlans") or {}
    added = sorted(set(vb) - set(va), key=int)
    gone = sorted(set(va) - set(vb), key=int)
    renamed = [v for v in sorted(set(va) & set(vb), key=int) if va[v] != vb[v]]
    if added:
        out.append("add VLAN " + ", ".join(f"{v} {(vb[v] or {}).get('name', '')}".strip() for v in added))
    if gone:
        out.append("remove VLAN " + ", ".join(gone))
    for v in renamed:
        out.append(f"VLAN {v}: {_short(va[v])} → {_short(vb[v])}")
    for k in sorted(set(before) | set(after)):
        if k in ("vlans", "ports") or before.get(k) == after.get(k):
            continue
        a, b = before.get(k), after.get(k)
        if isinstance(a, dict) and isinstance(b, dict):
            out += [f"{k}.{sk}: {_short(a.get(sk))} → {_short(b.get(sk))}"
                    for sk in sorted(set(a) | set(b)) if a.get(sk) != b.get(sk)]
        else:
            out.append(f"{k}: {_short(a)} → {_short(b)}")
    pa, pb = before.get("ports") or {}, after.get("ports") or {}
    groups: dict[str, list[int]] = {}
    for p in sorted(set(pa) | set(pb), key=int):
        a, b = pa.get(p) or {}, pb.get(p) or {}
        diff = [f"{k} {_short(a.get(k), 14)} → {_short(b.get(k), 14)}"
                for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]
        if diff:
            groups.setdefault(", ".join(diff), []).append(int(p))
    for what, ports in groups.items():
        out.append(f"port{'s' if len(ports) > 1 else ''} {ports_text(ports)}: {what}")
    return out


class TemplatesView:
    name = "Templates"
    hints = [("↑↓", "template"), ("⏎", "apply"), ("s", "save switch"), ("e", "edit"), ("x", "delete")]
    help = [("↑↓", "select a template"),
            ("Enter / a", "apply it to the selected switch (shows what changes first)"),
            ("s", "save the selected switch as a new template"),
            ("e", "edit the template's description and name pattern"),
            ("x", "delete the template"),
            ("", "the full JSON: unicli template show NAME > t.json; after editing: unicli template load NAME t.json")]

    def __init__(self, app):
        self.app = app
        self.sel = 0
        self.templates: dict = {}
        self.loaded_at = 0.0
        self.loading = False

    @property
    def m(self):
        return self.app.m

    @property
    def s(self):
        return self.app.s

    # -- data -----------------------------------------------------------
    def maybe_load(self, force: bool = False) -> None:
        if self.loading or (not force and time.time() - self.loaded_at < 5):
            return
        self.loading = True

        def work():
            try:
                self.templates = self.app.call("templates")
            except Exception as e:  # noqa: BLE001
                self.app.say(f"templates: {e}", C.err)
            finally:
                self.loaded_at = time.time()
                self.loading = False
        threading.Thread(target=work, daemon=True).start()

    def reload(self) -> None:
        self.loaded_at = 0.0
        self.maybe_load(force=True)

    def names(self) -> list[str]:
        return sorted(self.templates)

    def current(self) -> str | None:
        n = self.names()
        return n[min(self.sel, len(n) - 1)] if n else None

    def switch(self) -> dict | None:
        """The selected device if it is an adopted switch (else say why not)."""
        d = self.m.device or {}
        role = self.app.roles.get(d.get("driver"), "switch")
        if not d or not self.m.adopted:
            self.app.say("select an adopted switch first ([ ] or the Devices tab)", C.warn)
            return None
        if role != "switch":
            self.app.say(f"{d.get('name') or d['mac']} is a{'n' if role[:1] in 'aeiou' else ''} {role}; "
                         f"templates are for switches", C.warn)
            return None
        return d

    # -- keys -----------------------------------------------------------
    def key(self, ch) -> bool:
        n = len(self.templates)
        if ch in (curses.KEY_DOWN, "j"):
            self.sel = min(max(0, n - 1), self.sel + 1)
        elif ch in (curses.KEY_UP, "k"):
            self.sel = max(0, self.sel - 1)
        elif ch in ENTER or ch == "a":
            self.apply()
        elif ch == "s":
            self.form_save()
        elif ch == "e":
            self.form_edit()
        elif ch in ("x", curses.KEY_DC):
            self.delete()
        else:
            return False
        return True

    def apply(self) -> None:
        name, d = self.current(), None
        if not name:
            self.app.say("no templates yet: press s to save the selected switch as one", C.warn)
            return
        d = self.switch()
        if not d:
            return
        mac, dev = d["mac"], d.get("name") or d["mac"]
        try:
            before = self.app.call("get_config", device=mac)
            r = self.app.call("template_apply", name=name, device=mac, dry_run=True)
        except Exception as e:  # noqa: BLE001
            self.app.say(f"template {name}: {e}", C.err)
            return
        changes = config_changes(before, r["config"])
        if not changes:
            self.app.overlay = Message(f"template {name}", [f"{dev} already matches template {name}."] +
                                       [(f"warning: {w}", C.warn) for w in r.get("warnings") or []])
            return
        lines = [f"Apply template {name} to {dev}? It changes:"]
        lines += ["  " + c for c in changes[:14]]
        if len(changes) > 14:
            lines.append(f"  … and {len(changes) - 14} more (unicli template apply {name} {dev} --dry-run)")
        lines += [f"warning: {w}" for w in r.get("warnings") or []]

        def go():
            return self.app.change(f"template {name}", "template_apply", name=name, device=mac)
        self.app.overlay = Confirm(f"apply template {name}", lines, go, yes_label="apply")

    def form_save(self) -> None:
        d = self.switch()
        if not d:
            return
        dev = d.get("name") or d["mac"]

        def submit(v):
            name = v["name"].strip()
            if not name:
                return "give the template a name"
            if name in self.templates and not v["replace"]:
                return f"template {name} exists; tick 'replace' to overwrite it"
            try:
                self.app.call("template_save", name=name, device=d["mac"],
                              description=v["description"].strip() or None,
                              name_pattern=v["names"].strip() or None)
            except Exception as e:  # noqa: BLE001
                return str(e)
            self.app.say(f"template {name} saved from {dev}", C.ok)
            self.reload()
            return None
        self.app.overlay = Form(f"save {dev} as a template", [
            Field("name", "template name", ""),
            Field("description", "description", f"from {dev}"),
            Field("names", "name pattern", "", help="optional, e.g. office-sw-{n}; {n} next free number, "
                                                    "{mac} last 6 hex digits of the MAC"),
            Field("replace", "replace existing", False, "bool"),
            info("VLANs, port settings and switch-wide settings are saved; the management address is not."),
        ], submit, width=70)

    def form_edit(self) -> None:
        name = self.current()
        if not name:
            return

        def submit(v):
            try:
                t = self.app.call("template_get", name=name)
                t["description"] = v["description"].strip()
                if v["names"].strip():
                    t["name"] = v["names"].strip()
                else:
                    t.pop("name", None)
                self.app.call("template_set", name=name, template=t)
            except Exception as e:  # noqa: BLE001
                return str(e)
            self.app.say(f"template {name} saved", C.ok)
            self.reload()
            return None
        t = self.templates[name]
        self.app.overlay = Form(f"edit template {name}", [
            Field("description", "description", t.get("description") or ""),
            Field("names", "name pattern", t.get("name") or "", help="empty: switches keep their own names"),
            info(f"To change its settings: unicli template show {name} > t.json, edit, "
                 f"unicli template load {name} t.json"),
        ], submit, width=70)

    def delete(self) -> None:
        name = self.current()
        if not name:
            return
        t = self.templates[name]
        lines = [f"Delete template {name}? Switches already configured from it keep their settings."]
        if t.get("pending"):
            lines.append(f"{len(t['pending'])} switch(es) waiting to be adopted with it will be adopted "
                         f"without a template.")

        def go():
            try:
                self.app.call("template_remove", name=name)
            except Exception as e:  # noqa: BLE001
                return str(e)
            self.app.say(f"template {name} deleted", C.ok)
            self.sel = max(0, self.sel - 1)
            self.reload()
            return None
        self.app.overlay = Confirm(f"delete template {name}", lines, go, danger=True, yes_label="delete")

    # -- drawing --------------------------------------------------------
    def draw(self, y: int, h: int, w: int) -> None:
        self.maybe_load()
        names = self.names()
        if not names:
            msg = "loading…" if not self.loaded_at else "No templates yet."
            self.s.put(y + 1, 2, msg, C.dim)
            self.s.put(y + 2, 2, "Press s to save the selected switch as a template; apply it to others here "
                                 "or when adopting them (Devices tab).", C.dim, maxw=w - 4)
            return
        self.sel = min(self.sel, len(names) - 1)
        hdr = f"  {'TEMPLATE':<20} {'NAMES':<16} {'SAVED FROM':<16} {'VLANS':<14} {'RULES':>5}  DESCRIPTION"
        self.s.put(y, 0, hdr.ljust(w), C.dim | curses.A_UNDERLINE)
        list_h = min(len(names), max(3, (h - 2) // 3))
        top = max(0, min(self.sel - list_h // 2, len(names) - list_h))
        for i, name in enumerate(names[top:top + list_h]):
            ry, t = y + 1 + i, self.templates[name]
            sel = top + i == self.sel
            if sel:
                self.s.put(ry, 0, " " * w, C.sel)
            cfg = t.get("config") or {}
            vl = ",".join(sorted(cfg.get("vlans") or {}, key=int)) or "-"
            row = (f"{'▸' if sel else ' '} {name[:20]:<20} {(t.get('name') or '-')[:16]:<16} "
                   f"{(t.get('model') or '-')[:16]:<16} {vl[:14]:<14} {len(cfg.get('ports') or {}):>5}  "
                   f"{t.get('description') or ''}")
            self.s.put(ry, 0, row, C.sel if sel else C.text, maxw=w)
        dy = y + list_h + 2
        name = names[self.sel]
        x = self.s.put(dy, 2, f"Template {name}", C.title)
        d = self.m.device or {}
        if d and self.m.adopted and self.app.roles.get(d.get("driver"), "switch") == "switch":
            self.s.put(dy, x + 2, f"⏎ applies it to {d.get('name') or d['mac']}", C.dim, maxw=w - x - 4)
        for i, (label, text) in enumerate(template_summary(self.templates[name])):
            ry = dy + 1 + i
            if ry >= y + h:
                break
            self.s.put(ry, 4, f"{label[:16]:<16}", C.dim)
            self.s.put(ry, 21, text, C.text, maxw=w - 23)


__all__ = ["TemplatesView", "template_summary", "config_changes"]
