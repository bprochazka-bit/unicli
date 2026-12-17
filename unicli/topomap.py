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

Lines carry the port at each end; a wireless (mesh) uplink is drawn ┄┄, a
guessed link ╌╌.  render() returns plain lines plus, for colouring,
the spans of each box (marks).
"""
from __future__ import annotations

BOX_H = 6          # top, name, role, address, clients, bottom
GAP = 1            # rows between sibling subtrees
NAME_MAX = 22      # box text width at most
NAME_MIN = 10
TRUSTED = ("manual", "mesh", "lldp", "fdb", "counters")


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
                "style": "mesh" if n.get("via") == "mesh" else ("solid" if n.get("via") in TRUSTED or not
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


def render(topo: dict, devices: list[dict] | None = None, hosts: list[dict] | None = None,
           width: int | None = None) -> tuple[list[str], list[tuple]]:
    """The map as text lines, and marks (row, col, length, kind) for colour:
    kind is 'online', 'offline', 'box', 'line', 'mesh', 'guess' or 'title'."""
    roots = build(topo, devices, hosts)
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
            tp = c["to_port"] or ("mesh" if c["style"] == "mesh" else "")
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
        if i and r["island"] and (i == 0 or roots[i - 1]["island"] != r["island"]):
            title = "not connected to the router as far as UniCLI can tell:"
            put(y, 0, title)
            marks.append((y, 0, len(title), "title"))
            y += 1
        draw(r, 0, y)
        y += _height(r) + GAP
    lines = ["".join(r).rstrip() for r in rows]
    unplaced = topo.get("unplaced") or []
    if unplaced:
        lines.append("")
        lines.append("not placed yet: " + ", ".join(f"{n['name']} ({n['role']})" for n in unplaced))
        marks.append((len(lines) - 1, 0, 15, "title"))
    while lines and not lines[-1]:
        lines.pop()
    return lines, marks


def _walk(n):
    yield n
    for c in n["children"]:
        yield from _walk(c)
