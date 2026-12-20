"""A rough topology map in text: boxes for devices, lines for links.

The tree from Controller.api_topology() is laid out left to right (the
router on the left, what hangs off it to the right, siblings stacked
downward), so a map grows in height rather than width:

    ┌────────────────────┐            ┌────────────────────┐
    │ OPNsense.internal  │igc0     p10│ TL-SG1024DE        │
    │ router             ├──┬─────────┤ switch             │
    │ 192.168.1.1        │  │         │ 6 wired            │
    └────────────────────┘  │         └────────────────────┘
                            │igc1     ┌────────────────────┐
                            └─────────┤ EAP670             │
                                      ...

Lines carry the port at each end; a wireless (mesh or Wi-Fi client) uplink is drawn ┄┄, a
guessed link ╌╌.  render() returns plain lines plus, for colouring,
the spans of each box (marks).
"""
from __future__ import annotations

BOX_H = 6          # top, name, role, address, clients, bottom
GAP = 1            # rows between sibling subtrees
NAME_MAX = 22      # box text width at most
NAME_MIN = 10
TRUSTED = ("manual", "mesh", "wifi", "lldp", "fdb", "counters")


def _short_port(label: str | None, name: str) -> str:
    """'USW-Lite-8-PoE port 2' -> 'p2'; 'OPNsense igc0' -> 'igc0'."""
    if not label or "port unknown" in label:
        return ""
    s = label[len(name):].strip() if label.startswith(name) else label
    if s.startswith("port "):
        s = "p" + s[5:]
    return s


def build(topo: dict, devices: list[dict] | None = None, hosts: list[dict] | None = None) -> list[dict]:
    """The topology tree as nested nodes: {name, role, lines, children,
    from_port, to_port, style, online}.  One root per island."""
    devs = {d.get("name") or d["mac"]: d for d in devices or []}
    wired: dict[str, int] = {}
    for h in topo.get("hosts") or []:
        wired[h["at"]["name"]] = wired.get(h["at"]["name"], 0) + int(h.get("count") or 0)
    wifi: dict[str, int] = {}
    for h in hosts or []:
        if h.get("link") == "wifi" and h.get("at") and not h.get("managed"):
            wifi[h["at"]] = wifi.get(h["at"], 0) + 1
    segs = {}
    for sg in topo.get("segments") or []:
        segs.setdefault(sg["at"]["name"], []).append(sg)
    roots: list[dict] = []
    stack: list[dict] = []
    for n in topo.get("tree") or []:
        d = devs.get(n["name"]) or {}
        info = []
        if wired.get(n["name"]):
            info.append(f"{wired[n['name']]} wired")
        if wifi.get(n["name"]):
            info.append(f"{wifi[n['name']]} Wi-Fi")
        role = "this host" if n["role"] == "controller" else n["role"]
        node = {"name": n["name"], "role": role + (f" · {d['model']}" if d.get("model") else ""),
                "ip": d.get("ip") or "", "info": ", ".join(info), "children": [],
                "online": d.get("online") if d else None, "island": n["island"],
                "style": "mesh" if n.get("via") in ("mesh", "wifi") else ("solid" if n.get("via") in TRUSTED or not
                                                                 n.get("via") else "guess"),
                "via": n.get("via")}
        if n["depth"] == 0:
            roots.append(node)
            stack = [node]
            continue
        parent = stack[n["depth"] - 1]
        node["from_port"] = _short_port(n.get("from"), parent["name"])
        node["to_port"] = _short_port(n.get("port"), n["name"])
        parent["children"].append(node)
        del stack[n["depth"]:]
        stack.append(node)
    return roots


def _box_w(nodes: list[dict], depth: int, widths: dict) -> None:
    for n in nodes:
        need = max(len(n["name"]) + 2, len(n["role"]), len(n["ip"]), len(n["info"]))
        widths[depth] = max(widths.get(depth, NAME_MIN), min(NAME_MAX, need))
        _box_w(n["children"], depth + 1, widths)


def _height(n: dict) -> int:
    if not n["children"]:
        return BOX_H
    return max(BOX_H, sum(_height(c) for c in n["children"]) + GAP * (len(n["children"]) - 1))


ISLAND_TITLE = "not connected to the router as far as UniCLI can tell:"
READABLE = 14      # across: narrower boxes than this and the map goes down instead


def render(topo: dict, devices: list[dict] | None = None, hosts: list[dict] | None = None,
           width: int | None = None, layout: str = "auto") -> tuple[list[str], list[tuple]]:
    """The map as text lines, and marks (row, col, length, kind) for colour:
    kind is 'online', 'offline', 'box', 'line', 'mesh', 'guess' or 'title'.
    layout: across (left to right), down (indented, top to bottom: any
    depth fits a narrow window), or auto: across when it fits width with
    readable boxes."""
    roots = build(topo, devices, hosts)
    if layout == "across" or (layout == "auto" and not width):
        lines, marks, _ = _across(roots, width)
    elif layout == "down":
        lines, marks = _down(roots, width)
    else:
        lines, marks, narrowest = _across(roots, width)
        if narrowest < READABLE or max(map(len, lines), default=0) > width:
            lines, marks = _down(roots, width)
    unplaced = topo.get("unplaced") or []
    if unplaced:
        lines.append("")
        lines.append("not placed yet: " + ", ".join(f"{n['name']} ({n['role']})" for n in unplaced))
        marks.append((len(lines) - 1, 0, 15, "title"))
    while lines and not lines[-1]:
        lines.pop()
    return lines, marks


def _box_lines(n: dict, w: int, top: str = "") -> list[str]:
    dot = {True: "● ", False: "○ "}.get(n["online"], "")

    def fit(s, k):
        return s if len(s) <= k else s[:k - 1] + "…"
    border = "─" * (w + 2)
    if top:
        t = f" {fit(top, w - 1)} "
        border = "─" + t + "─" * (w + 1 - len(t))
    return (["┌" + border + "┐"] + ["│ " + fit(x, w).ljust(w) + " │" for x in
                                     (dot + n["name"], n["role"], n["ip"], n["info"])]
            + ["└" + "─" * (w + 2) + "┘"])


INDENT = 5


def _down(roots: list[dict], width: int | None) -> tuple[list[str], list[tuple]]:
    """Top to bottom: each child box indented under its parent, joined by
    a line from the parent's bottom edge; the ports of the link are on the
    child's top edge ("igc0 → p10")."""
    deepest = max((d for r in roots for d in _depths(r, 0)), default=0)
    need = max([NAME_MIN] + [max(len(n["name"]) + 2, len(n["role"]), len(n["ip"]), len(n["info"]),
                                 len(_edge(n)) + 2) for r in roots for n in _walk(r)])
    w = min(NAME_MAX + 4, need)
    if width:
        w = max(NAME_MIN, min(w, width - deepest * INDENT - 4))
    out: list[str] = []
    marks: list[tuple] = []

    def put(y, x, text):
        while len(out) <= y:
            out.append("")
        ln = out[y].ljust(x + len(text))
        out[y] = ln[:x] + text + ln[x + len(text):]

    def draw(n, d, y) -> int:
        """Draws n and its subtree from row y; returns the next free row."""
        x = d * INDENT
        for i, ln in enumerate(_box_lines(n, w, _edge(n) if d else "")):
            put(y + i, x, ln)
        state = "online" if n["online"] else ("offline" if n["online"] is False else "box")
        dot = 2 if n["online"] is not None else 0
        marks.append((y + 1, x + 2, min(len(n["name"]) + dot, w), state))
        if d and _edge(n):
            marks.append((y, x + 2, min(len(_edge(n)), w), {"mesh": "mesh", "guess": "guess"}.get(n["style"],
                                                                                                   "line")))
        nxt = y + BOX_H
        if not n["children"]:
            return nxt
        tx = x + 2
        put(y + BOX_H - 1, tx, "┬")
        rows = []
        for c in n["children"]:
            row = nxt + 2
            rows.append((row, c))
            nxt = draw(c, d + 1, nxt)
        last = rows[-1][0]
        for r in range(y + BOX_H, last + 1):
            put(r, tx, "│")
            marks.append((r, tx, 1, "line"))
        for row, c in rows:
            hch = {"mesh": "┄", "guess": "╌"}.get(c["style"], "─")
            put(row, tx, ("└" if row == last else "├") + hch * (x + INDENT - tx - 1))
            put(row, x + INDENT, "┤")
            marks.append((row, tx, x + INDENT - tx, "mesh" if c["style"] == "mesh" else
                          ("guess" if c["style"] == "guess" else "line")))
        return nxt

    y = 0
    for i, r in enumerate(roots):
        if r["island"] and (i == 0 or roots[i - 1]["island"] != r["island"]):
            put(y, 0, ISLAND_TITLE)
            marks.append((y, 0, len(ISLAND_TITLE), "title"))
            y += 1
        y = draw(r, 0, y) + 1
    return [ln.rstrip() for ln in out], marks


def _edge(n: dict) -> str:
    a, b = n.get("from_port") or "", n.get("to_port") or ""
    sep = " ┄ " if n.get("style") == "mesh" else " → "
    if n.get("style") == "mesh":
        w = "wifi" if n.get("via") == "wifi" else "mesh"
        return f"{w}{sep}{b}" if b else w
    return f"{a}{sep}{b}" if a and b else (a or b)


def _depths(n, d):
    yield d
    for c in n["children"]:
        yield from _depths(c, d + 1)


def _across(roots: list[dict], width: int | None) -> tuple[list[str], list[tuple], int]:
    widths: dict[int, int] = {}
    _box_w(roots, 0, widths)
    edges = [(c.get("from_port") or "", c.get("to_port") or "") for r in roots for c in _walk(r) if c is not r]
    conn = max([8] + [len(a) + len(b) + 6 for a, b in edges])
    conn = min(conn, 24)
    depth = max(widths) + 1 if widths else 0

    def total():
        return sum(widths[d] + 4 for d in range(depth)) + conn * max(0, depth - 1)
    ports_need = max([8] + [len(a) + len(b) + 4 for a, b in edges])
    while width and total() > width:   # narrower: boxes to 14, then the lines (keeping ports), then both
        widest = max(widths, key=lambda k: widths[k]) if widths else None
        if widest is not None and widths[widest] > 14:
            widths[widest] -= 1
        elif conn > max(8, min(ports_need, 24)):
            conn -= 1
        elif widest is not None and widths[widest] > NAME_MIN:
            widths[widest] -= 1
        elif conn > 8:
            conn -= 1
        else:
            break
    xs = [0]
    for d in range(depth - 1):
        xs.append(xs[-1] + widths[d] + 4 + conn)
    rows: list[list[str]] = []
    marks: list[tuple] = []

    def grid(y):
        while len(rows) <= y:
            rows.append([" "] * (xs[-1] + widths.get(depth - 1, 0) + 4 if depth else 0))
        return rows[y]

    def put(y, x, text):
        r = grid(y)
        for i, ch in enumerate(text):
            if 0 <= x + i < len(r):
                r[x + i] = ch

    def fit(s, w):
        return s if len(s) <= w else s[:w - 1] + "…"

    def draw(n, d, y):
        w = widths[d]
        x = xs[d]
        put(y, x, "┌" + "─" * (w + 2) + "┐")
        dot = {True: "● ", False: "○ "}.get(n["online"], "")
        for i, text in enumerate((dot + n["name"], n["role"], n["ip"], n["info"])):
            put(y + 1 + i, x, "│ " + fit(text, w).ljust(w) + " │")
        put(y + BOX_H - 1, x, "└" + "─" * (w + 2) + "┘")
        state = "online" if n["online"] else ("offline" if n["online"] is False else "box")
        marks.append((y + 1, x + 2, min(len(dot + n["name"]), w), state))
        if not n["children"]:
            return
        trunk = x + w + 4 + 2           # two columns of line before the trunk
        cy = y
        first_row, last_row = y + 2, y + 2
        for c in n["children"]:
            row = cy + 2                 # the line enters the child's box on its role row
            last_row = row
            hch = {"mesh": "┄", "guess": "╌"}.get(c["style"], "─")
            put(row, trunk, hch * (xs[d + 1] - trunk))
            if c["from_port"]:
                put(row - 1, trunk + 1, fit(c["from_port"], conn // 2 - 1))
            tp = c["to_port"] or (("wifi" if c.get("via") == "wifi" else "mesh") if c["style"] == "mesh" else "")
            if tp:
                tp = fit(tp, conn // 2 - 1)
                put(row - 1, xs[d + 1] - len(tp), tp)
            marks.append((row, trunk, xs[d + 1] - trunk, "mesh" if c["style"] == "mesh" else
                          ("guess" if c["style"] == "guess" else "line")))
            draw(c, d + 1, cy)
            put(row, xs[d + 1], "┤")
            cy += _height(c) + GAP
        put(first_row, x + w + 3, "├" + "─" * (trunk - x - w - 4))
        for r in range(first_row, last_row + 1):
            cur = grid(r)[trunk]
            if r == first_row:
                ch = "┬" if last_row > first_row else "─"
            elif r == last_row:
                ch = "└"
            elif cur in "─┄╌":
                ch = "├"
            else:
                ch = "│"
            put(r, trunk, ch)
        marks.append((first_row, x + w + 3, trunk - x - w - 3, "line"))
        for r in range(first_row + 1, last_row + 1):
            marks.append((r, trunk, 1, "line"))

    y = 0
    for i, r in enumerate(roots):
        if r["island"] and (i == 0 or roots[i - 1]["island"] != r["island"]):
            put(y, 0, ISLAND_TITLE)
            marks.append((y, 0, len(ISLAND_TITLE), "title"))
            y += 1
        draw(r, 0, y)
        y += _height(r) + GAP
    lines = ["".join(r).rstrip() for r in rows]
    return lines, marks, min(widths.values(), default=NAME_MAX)


def _walk(n):
    yield n
    for c in n["children"]:
        yield from _walk(c)
