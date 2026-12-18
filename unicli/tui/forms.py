"""Pop-up widgets: forms, confirmations and message boxes.

Keys reach widgets normalised: printable characters as str, everything
else (arrows, Enter, Esc, Backspace) as int.
"""

from __future__ import annotations

import curses
from typing import Callable

from .common import C, Screen

ENTER = (10, 13, curses.KEY_ENTER)
ESC = 27
BACKSPACE = (curses.KEY_BACKSPACE, 127, 8)
UP = (curses.KEY_UP,)
DOWN = (curses.KEY_DOWN,)
TAB, BTAB = 9, curses.KEY_BTAB
CTRL_U = 21


class Field:
    """One form row.

    kind: text | int | secret | choice | bool | heading | info
    options (choice): list of (value, label), or a function of the current
    values returning such a list.  visible: optional function of the values.
    """

    def __init__(self, key: str | None, label: str, value=None, kind: str = "text", options=None,
                 help: str = "", visible: Callable[[dict], bool] | None = None, attr: int | None = None,
                 replace: bool = False):
        self.key, self.label, self.value, self.kind = key, label, value, kind
        self.options, self.help, self.visible, self.attr = options, help, visible, attr
        self.replace = replace   # text: the first key typed replaces the value shown (Backspace edits it)

    @property
    def editable(self) -> bool:
        return self.kind not in ("heading", "info")

    def opts(self, values: dict) -> list[tuple]:
        o = self.options(values) if callable(self.options) else (self.options or [])
        return [x if isinstance(x, tuple) else (x, str(x)) for x in o]

    def shown(self, values: dict) -> bool:
        return self.visible is None or bool(self.visible(values))


def heading(text: str) -> Field:
    return Field(None, text, kind="heading")


def info(text: str, attr: int | None = None) -> Field:
    return Field(None, text, kind="info", attr=attr)


class Form:
    """A modal form.  submit(values) returns None to close, or an error to show."""

    def __init__(self, title: str, fields: list[Field], submit: Callable[[dict], str | None],
                 width: int = 64, note: str = "", submit_label: str = "save",
                 on_cancel: Callable[[], None] | None = None):
        # long info lines become several rows rather than being cut off
        fields = [g for f in fields for g in (
            [Field(None, line, kind="info", attr=f.attr, visible=f.visible) for line in wrap(f.label, width - 4)]
            if f.kind == "info" and len(f.label) > width - 4 else [f])]
        self.title, self.fields, self.submit_fn = title, fields, submit
        self.width, self.note, self.submit_label = width, note, submit_label
        self.on_cancel = on_cancel   # Esc: e.g. go back to the overlay that opened the form
        self._typed: set = set()   # text fields typed in (see Field.replace)
        self.values = {f.key: ("" if f.value is None and f.kind in ("text", "int", "secret") else f.value)
                       for f in fields if f.key}
        for f in fields:  # text-like values are edited as strings
            if f.key and f.kind in ("text", "int", "secret") and not isinstance(self.values[f.key], str):
                self.values[f.key] = str(self.values[f.key])
        self.error = ""
        self.top = 0
        self.idx = self._next(-1, 1)
        self.closed = False
        self.on_change: Callable[[str], None] | None = None  # called with the changed key

    # -- navigation -----------------------------------------------------
    def visible(self) -> list[Field]:
        return [f for f in self.fields if f.shown(self.values)]

    def _next(self, start: int, step: int) -> int:
        vis = self.visible()
        if not any(f.editable for f in vis):
            return -1
        i = start
        for _ in range(len(vis) + 1):
            i = (i + step) % len(vis)
            if vis[i].editable:
                return i
        return -1

    @property
    def focused(self) -> Field | None:
        vis = self.visible()
        return vis[self.idx] if 0 <= self.idx < len(vis) else None

    def _cycle(self, f: Field, step: int) -> None:
        if f.kind == "bool":
            self.values[f.key] = not self.values[f.key]
        elif f.kind == "choice":
            opts = [o[0] for o in f.opts(self.values)]
            if not opts:
                return
            cur = self.values.get(f.key)
            i = opts.index(cur) if cur in opts else -1
            self.values[f.key] = opts[(i + step) % len(opts)]
        self._changed(f.key)

    def _changed(self, key: str) -> None:
        if self.on_change:
            self.on_change(key)
        self._fix_focus()

    def _fix_focus(self) -> None:
        vis = self.visible()
        if not (0 <= self.idx < len(vis)) or not vis[self.idx].editable:
            self.idx = self._next(min(self.idx, len(vis)) - 1, 1)

    def key(self, ch) -> None:
        f = self.focused
        if ch == ESC:
            self.closed = True
            if self.on_cancel:
                self.on_cancel()
            return
        if ch in ENTER:
            self.error = ""
            # choices that depend on others may have changed
            for fld in self.visible():
                if fld.kind == "choice":
                    opts = [o[0] for o in fld.opts(self.values)]
                    if opts and self.values.get(fld.key) not in opts:
                        self.values[fld.key] = opts[0]
            err = self.submit_fn({k: v for k, v in self.values.items()})
            if err:
                self.error = err
            else:
                self.closed = True
            return
        if ch in DOWN or ch == TAB:
            self.idx = self._next(self.idx, 1)
        elif ch in UP or ch == BTAB:
            self.idx = self._next(self.idx, -1)
        elif f is None:
            return
        elif f.kind in ("bool", "choice"):
            if ch in (curses.KEY_RIGHT, " ", "l"):
                self._cycle(f, 1)
            elif ch in (curses.KEY_LEFT, "h"):
                self._cycle(f, -1)
            elif f.kind == "bool" and ch in ("y", "n"):
                self.values[f.key] = ch == "y"
                self._changed(f.key)
        else:  # text-like
            cur = self.values.get(f.key) or ""
            if f.replace and f.key not in self._typed and isinstance(ch, str) and ch.isprintable():
                cur = ""   # typing over the name shown, as over a selection
            if isinstance(ch, str) or ch in BACKSPACE:
                self._typed.add(f.key)
            if ch in BACKSPACE:
                self.values[f.key] = cur[:-1]
            elif ch == CTRL_U:
                self.values[f.key] = ""
            elif isinstance(ch, str) and ch.isprintable():
                if f.kind == "int" and not (ch.isdigit() or (ch == "-" and not cur)):
                    return
                self.values[f.key] = cur + ch
            self._changed(f.key)

    # -- drawing --------------------------------------------------------
    def display(self, f: Field) -> str:
        v = self.values.get(f.key)
        if f.kind == "bool":
            return "[x] yes" if v else "[ ] no"
        if f.kind == "choice":
            for val, label in f.opts(self.values):
                if val == v:
                    return f"‹ {label} ›"
            return "‹ - ›"
        if f.kind == "secret":
            return "•" * len(v or "")
        return v or ""

    def draw(self, s: Screen) -> None:
        vis = self.visible()
        h, w = s.size
        rows = len(vis)
        note_lines = wrap(self.note, self.width - 4) if self.note else []
        help_text = self.focused.help if self.focused and self.focused.help else ""
        bh = min(h - 2, rows + 5 + len(note_lines) + (1 if self.error else 0))
        y, x, bh, bw = s.popup(bh, self.width, self.title)
        cy = y + 1
        for line in note_lines:
            s.put(cy, x + 2, line, C.dim)
            cy += 1
        body_h = bh - 4 - len(note_lines) - (1 if self.error else 0)
        if self.idx >= self.top + body_h:
            self.top = self.idx - body_h + 1
        if self.idx < self.top:
            self.top = max(0, self.idx)
        label_w = min(24, max([len(f.label) for f in vis if f.editable] + [8]) + 2)
        val_w = bw - label_w - 6
        for i, f in enumerate(vis[self.top:self.top + body_h]):
            ry = cy + i
            focused = (self.top + i) == self.idx
            if f.kind == "heading":
                s.put(ry, x + 2, f.label, C.heading, maxw=bw - 4)
                continue
            if f.kind == "info":
                s.put(ry, x + 2, f.label, C.dim if f.attr is None else f.attr, maxw=bw - 4)
                continue
            s.put(ry, x + 2, ("▸ " if focused else "  ") + f.label, C.accent if focused else C.text,
                  maxw=label_w + 2)
            text = self.display(f)
            attr = C.field_focus if focused else C.field
            if f.kind in ("text", "int", "secret"):
                shown = text[-(val_w - 1):] + ("▏" if focused else " ")
                s.put(ry, x + 4 + label_w, shown.ljust(val_w), attr)
            else:
                s.put(ry, x + 4 + label_w, text.ljust(val_w)[:val_w], attr if f.kind == "choice" or focused
                      else (C.ok if self.values.get(f.key) else C.dim))
        if len(vis) > body_h:
            s.put(y, x + bw - 12, f" {self.top + 1}-{min(len(vis), self.top + body_h)}/{len(vis)} ", C.dim)
        fy = y + bh - 2 - (1 if self.error else 0)
        if self.error:
            s.put(fy, x + 2, "✕ " + self.error, C.err, maxw=bw - 4)
            fy += 1
        hint = help_text or "↑↓ field  ←→/space change  type to edit"
        s.put(fy, x + 2, hint, C.dim, maxw=bw - 4)
        keys = f" ⏎ {self.submit_label}  esc cancel "
        s.put(y + bh - 1, x + bw - len(keys) - 2, keys, C.accent)


class Confirm:
    """Yes/no question, or type-a-word confirmation for destructive actions."""

    def __init__(self, title: str, lines: list[str], on_yes: Callable[[], str | None], word: str | None = None,
                 danger: bool = False, yes_label: str = "yes", on_cancel: Callable[[], None] | None = None):
        self.title, self.lines, self.on_yes, self.word = title, lines, on_yes, word
        self.danger, self.yes_label, self.on_cancel = danger, yes_label, on_cancel
        self.typed = ""
        self.error = ""
        self.closed = False

    def key(self, ch) -> None:
        if ch == ESC or (self.word is None and ch in ("n", "N")):
            self.closed = True
            if self.on_cancel:
                self.on_cancel()
            return
        if self.word is None:
            if ch in ("y", "Y") or ch in ENTER:
                self._yes()
            return
        if ch in ENTER:
            if self.typed.strip() == self.word:
                self._yes()
            else:
                self.error = f"type {self.word!r} to confirm"
        elif ch in BACKSPACE:
            self.typed = self.typed[:-1]
        elif isinstance(ch, str) and ch.isprintable():
            self.typed += ch

    def _yes(self) -> None:
        err = self.on_yes()
        if err:
            self.error = err
        else:
            self.closed = True

    def draw(self, s: Screen) -> None:
        width = 62
        body = [ln for line in self.lines for ln in wrap(line, width - 4)]
        bh = len(body) + (6 if self.word else 4) + (1 if self.error else 0)
        y, x, bh, bw = s.popup(bh, width, self.title, C.err if self.danger else C.warn)
        for i, line in enumerate(body):
            s.put(y + 1 + i, x + 2, line, C.text)
        cy = y + 1 + len(body) + 1
        if self.word:
            s.put(cy, x + 2, f"type {self.word!r}: ", C.dim)
            s.put(cy, x + 4 + len(self.word) + 8, (self.typed + "▏").ljust(20), C.field_focus)
            cy += 1
        if self.error:
            s.put(cy, x + 2, "✕ " + self.error, C.err, maxw=bw - 4)
        keys = " ⏎ confirm  esc cancel " if self.word else f" y {self.yes_label}  n/esc cancel "
        s.put(y + bh - 1, x + bw - len(keys) - 2, keys, C.err if self.danger else C.accent)


class Message:
    """Read-only box; any key closes it."""

    def __init__(self, title: str, lines: list[tuple[str, int] | str], width: int = 62):
        self.title, self.width = title, width
        self.lines = [ln if isinstance(ln, tuple) else (ln, 0) for ln in lines]
        self.closed = False

    def key(self, ch) -> None:
        self.closed = True

    def draw(self, s: Screen) -> None:
        y, x, bh, bw = s.popup(len(self.lines) + 4, self.width, self.title)
        for i, (line, attr) in enumerate(self.lines[:bh - 3]):
            s.put(y + 1 + i, x + 2, line, attr or C.text, maxw=bw - 4)
        s.put(y + bh - 1, x + bw - 14, " any key ", C.accent)


def wrap(text: str, width: int) -> list[str]:
    out = []
    for para in text.split("\n"):
        line = ""
        for word in para.split(" "):
            if line and len(line) + 1 + len(word) > width:
                out.append(line)
                line = word
            else:
                line = f"{line} {word}" if line else word
        out.append(line)
    return out
