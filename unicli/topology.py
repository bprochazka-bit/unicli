"""The physical topology: which port of which device is cabled to which.

Devices report what they know through their driver (drivers/base.py):
their own MAC addresses, LLDP neighbours, a forwarding table (MACs learned
per port), and per-port link speed and traffic counters.  The controller
host is a node too.  Links are inferred from, in order of trust:

  manual    links entered with `unicli link add` (always win)
  mesh      an access point on a wireless uplink names its parent
  lldp      a neighbour announced itself on the port
  fdb       a device's MAC was learned on the port, and no other device that
            was learned there sits in between
  counters  the packets one port sent are the packets the other received
            (and the reverse), window after window
  speed     the only two unexplained ports that link at the same speed;
            a guess, shown but never used to change a configuration

A port where several devices (or none we manage, but many MACs) are
learned without anything in between that we manage is an "unmanaged
segment": an unmanaged switch or a hub.

Pure functions: build_nodes() gathers what the controller knows, infer()
turns it into links, paths() walks from the router.
"""

from __future__ import annotations

import os
import statistics
import time

TRUSTED = ("manual", "mesh", "wifi", "lldp", "fdb", "counters")  # good enough to configure from


class Node:
    def __init__(self, id: str, name: str, role: str, ports: list[dict], macs: dict, fdb, lldp,
                 bridge: bool, managed: bool = True, partial=None, uplink: str | None = None,
                 uplink_via: str = "mesh"):
        self.id, self.name, self.role = id, name, role
        self.ports = {p["port"]: p for p in ports}
        self.macs = macs            # mac -> port or None
        self.fdb = fdb              # port -> set(mac) | None
        # ports whose table lists layer-3 neighbours only (a router's ARP):
        # a bridge in between (an AP, an unmanaged switch) never shows there,
        # so the table is evidence for what it lists, not against the rest
        self.partial = set(partial or ())
        self.lldp = lldp
        self.bridge = bridge        # forwards between its wired ports (a switch)
        self.managed = managed
        self.uplink = uplink        # parent node id over the air: a mesh AP's parent,
        self.uplink_via = uplink_via  # "mesh", or "wifi" for a Wi-Fi client (a camera)

    def up_ports(self) -> list:
        return [i for i, p in self.ports.items() if p.get("up")]

    def label(self, port) -> str:
        if port is None:
            return self.name
        p = self.ports.get(port) or {}
        name = (p.get("name") or "").split(" ")[0]
        if self.role in ("router", "controller") and name:
            return f"{self.name} {name}"
        return f"{self.name} port {port}"

    def port_from_id(self, pid: str):
        pid = (pid or "").strip().lower()
        for i, p in self.ports.items():
            name = (p.get("name") or "").lower()
            if pid in (str(i), name, name.split(" ")[0], f"port {i}", f"port{i}", f"eth{i - 1}"):
                return i
        for mac, i in self.macs.items():
            if mac == pid and i is not None:
                return i
        return None


# ----------------------------------------------------------------------
# the controller host as a node
# ----------------------------------------------------------------------
def _sysread(path: str):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return None


def host_ports(root: str = "/sys/class/net") -> list[dict]:
    """This machine's physical network ports, normalised like a device's."""
    out = []
    try:
        names = sorted(os.listdir(root))
    except OSError:
        return out
    for i, name in enumerate((n for n in names if os.path.exists(f"{root}/{n}/device")
                              and not os.path.exists(f"{root}/{n}/wireless")), 1):
        up = _sysread(f"{root}/{name}/operstate") == "up"
        try:
            speed = int(_sysread(f"{root}/{name}/speed") or 0) if up else 0
        except ValueError:
            speed = 0
        st = {k: _int(_sysread(f"{root}/{name}/statistics/{k}"))
              for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")}
        out.append({"port": i, "name": name, "up": up, "speed": max(speed, 0),
                    "mac": (_sysread(f"{root}/{name}/address") or "").lower(), **st})
    return out


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


# ----------------------------------------------------------------------
# traffic counter correlation
# ----------------------------------------------------------------------
MAX_GAP = 150  # seconds: samples further apart than this are not interpolated between


def _at(series: list[tuple], t: float, k: int):
    """Counter k interpolated at time t; None outside the series, over a
    reset, or inside a gap in the samples (an outage, a restart)."""
    for (t0, *a), (t1, *b) in zip(series, series[1:]):
        if t0 <= t <= t1:
            if a[k] is None or b[k] is None or b[k] < a[k] or t1 == t0 or t1 - t0 > MAX_GAP:
                return None
            return a[k] + (b[k] - a[k]) * (t - t0) / (t1 - t0)
    return None


def correlate(sa: list[tuple], sb: list[tuple], window: float = 300, min_windows: int = 3):
    """How well port A's counters mirror port B's: A sends what B receives
    and the reverse.  Series are [(t, rx, tx)].  Returns the median relative
    error over busy windows (0 = identical), or None with too little data."""
    if len(sa) < 2 or len(sb) < 2:
        return None
    t0, t1 = max(sa[0][0], sb[0][0]), min(sa[-1][0], sb[-1][0])
    errs = []
    t = t0
    while t + window <= t1:
        ends = [_at(x, tt, k) for x in (sa, sb) for tt in (t, t + window) for k in (0, 1)]
        t += window / 2
        if any(v is None for v in ends):
            continue
        a_rx0, a_tx0, a_rx1, a_tx1, b_rx0, b_tx0, b_rx1, b_tx1 = ends
        a_rx, a_tx, b_rx, b_tx = a_rx1 - a_rx0, a_tx1 - a_tx0, b_rx1 - b_rx0, b_tx1 - b_tx0
        if max(a_rx, a_tx, b_rx, b_tx) < 100:  # idle: says nothing
            continue
        errs.append(max(abs(a_tx - b_rx) / max(a_tx, b_rx, 1), abs(a_rx - b_tx) / max(a_rx, b_tx, 1)))
    if len(errs) < min_windows:
        return None
    return statistics.median(errs)


MATCH = 0.15     # correlate() at or below this: the same link
MISMATCH = 0.5   # at or above this: certainly not


# ----------------------------------------------------------------------
# inference
# ----------------------------------------------------------------------
def infer(nodes: list[Node], manual: list[dict] | None = None, samples: dict | None = None) -> dict:
    """Links between nodes.  manual: [{"a": [id, port], "b": [id, port]}];
    samples: {(node id, port): {"packets": [(t, rx, tx)], "bytes": [...]}}
    for counter correlation.

    Returns {"links": [{"a": [id, port], "b": [id, port], "via", "speed",
    "note"}], "segments": [{"at": [id, port], "nodes": [ids], "hosts": n}],
    "hosts": {(id, port): n}}."""
    samples = samples or {}
    by_id = {n.id: n for n in nodes}
    owner: dict[str, tuple] = {}
    for n in nodes:
        for mac, port in n.macs.items():
            owner[mac.lower()] = (n.id, port)
    links: list[dict] = []
    used: set[tuple] = set()      # (id, port) explained
    segments: list[dict] = []
    hosts: dict[tuple, int] = {}

    def add(a, b, via, note=""):
        if a == b or a[0] == b[0]:
            return
        for end in (a, b):
            if end[1] is not None and end in used:
                return
        if any({tuple(lk["a"])[0], tuple(lk["b"])[0]} == {a[0], b[0]} and via != "manual" for lk in links):
            return  # one link per device pair (LAGs show as one)
        sa = by_id[a[0]].ports.get(a[1], {}).get("speed") if a[1] is not None else None
        sb = by_id[b[0]].ports.get(b[1], {}).get("speed") if b[1] is not None else None
        links.append({"a": list(a), "b": list(b), "via": via, "speed": sa or sb, "note": note})
        used.update(e for e in (a, b) if e[1] is not None)

    # 1. manual
    for m in manual or []:
        a, b = tuple(m["a"]), tuple(m["b"])
        if a[0] in by_id and b[0] in by_id:
            add(a, b, "manual")

    # 1b. wireless uplinks: no port at either end
    wireless = set()
    for n in nodes:
        if n.uplink in by_id:
            add((n.uplink, None), (n.id, None), n.uplink_via)
            wireless.add(n.id)

    # 2. LLDP
    for n in nodes:
        per_port: dict = {}
        for e in n.lldp:
            o = owner.get(str(e.get("chassis") or "").lower())
            if o and o[0] != n.id:
                per_port.setdefault(e["port"], {})[o[0]] = e
        for port, neigh in per_port.items():
            if (n.id, port) in used:
                continue
            if len(neigh) > 1:
                segments.append({"at": [n.id, port], "nodes": sorted(neigh), "hosts": 0, "via": "lldp"})
                used.add((n.id, port))
                continue
            (mid, e), = neigh.items()
            add((n.id, port), (mid, by_id[mid].port_from_id(e.get("port_id")) if mid in by_id else None), "lldp")

    # 3. forwarding tables
    def seen_on(b: Node, nid: str):
        """The port of b where node nid is learned (None: unknown/nowhere)."""
        if b.fdb is None:
            return None
        macs = {m for m, (i, _) in owner.items() if i == nid}
        for port, learned in b.fdb.items():
            if learned & macs:
                return port
        return None

    def far_port(n: Node, s: Node, s_port, learned_macs: set):
        for mac in learned_macs:  # the very MAC we saw may be a port's own
            o = owner.get(mac)
            if o and o[0] == n.id and o[1] is not None:
                return o[1]
        p = seen_on(n, s.id)
        if p is not None:
            return p
        free = [i for i in n.up_ports() if (n.id, i) not in used]
        return free[0] if len(free) == 1 else None

    for s in nodes:
        if s.fdb is None:
            continue
        for port, learned in sorted(s.fdb.items(), key=lambda kv: kv[0]):
            if (s.id, port) in used:
                continue
            # a node on the air is behind its uplink, never on a cable itself
            cand = {owner[m][0] for m in learned if m in owner} - {s.id} - wireless
            direct = set()
            for nid in cand:
                behind = False
                for bid in cand - {nid}:
                    b = by_id[bid]
                    q_n, q_s = seen_on(b, nid), seen_on(b, s.id)
                    if q_n is not None and q_n != q_s:
                        behind = True  # b learned nid on a port away from s
                    elif any({lk["a"][0], lk["b"][0]} == {bid, nid} for lk in links) and b.bridge and \
                            not by_id[nid].bridge:
                        behind = True  # an end device already cabled to switch b
                if not behind:
                    direct.add(nid)
            unknown = len([m for m in learned if m not in owner])
            if unknown:
                hosts[(s.id, port)] = unknown
            if len(direct) == 1:
                (nid,) = direct
                n = by_id[nid]
                mine = {m for m in learned if m in owner and owner[m][0] == nid}
                add((s.id, port), (nid, far_port(n, s, port, mine)), "fdb")
            elif len(direct) > 1:
                blind = [d for d in direct if by_id[d].bridge and by_id[d].fdb is None]
                if len(blind) == 1:  # a switch without a MAC table: the others are behind it
                    n = by_id[blind[0]]
                    add((s.id, port), (n.id, far_port(n, s, port, set())), "fdb",
                        note="others learned here are taken to be behind it")
                else:
                    segments.append({"at": [s.id, port], "nodes": sorted(direct), "hosts": unknown, "via": "fdb"})
                    used.add((s.id, port))

    def explained(nid, port):
        if (nid, port) in used:
            return True
        n = by_id[nid]
        return n.fdb is not None and port in n.fdb and port not in n.partial and not n.fdb[port] & set(owner)

    # 4. resolve unknown far ports by speed / counters
    def counters_score(a: tuple, b: tuple):
        sa, sb = samples.get(a) or {}, samples.get(b) or {}
        for kind in ("packets", "bytes"):  # packets when both have them (framing does not skew them)
            if sa.get(kind) and sb.get(kind):
                return correlate(sa[kind], sb[kind])
        return None

    for lk in links:
        for this, other in (("a", "b"), ("b", "a")):
            nid, port = lk[this]
            if port is not None:
                continue
            n = by_id[nid]
            free = [i for i in n.up_ports() if (nid, i) not in used]
            ospeed = by_id[lk[other][0]].ports.get(lk[other][1], {}).get("speed")
            same = [i for i in free if not ospeed or n.ports[i].get("speed") == ospeed] or free
            if len(same) > 1 and lk[other][1] is not None:
                scored = [(counters_score((nid, i), tuple(lk[other])), i) for i in same]
                good = sorted((sc, i) for sc, i in scored if sc is not None and sc <= MATCH)
                same = [good[0][1]] if good else same
            if len(same) == 1:
                lk[this] = [nid, same[0]]
                used.add((nid, same[0]))
                lk["speed"] = lk["speed"] or n.ports[same[0]].get("speed")

    # 5. nodes still unconnected: pair unexplained up ports
    def explained(nid, port):
        if (nid, port) in used:
            return True
        n = by_id[nid]
        return n.fdb is not None and port in n.fdb and port not in n.partial and not n.fdb[port] & set(owner)

    # 5. unexplained up ports: a traffic match anywhere; a speed-only guess
    #    just for devices that are not connected to anything yet
    def linked(nid):
        return any(nid in (lk["a"][0], lk["b"][0]) for lk in links) or \
            any(nid == sg["at"][0] or nid in sg["nodes"] for sg in segments)

    for n in nodes:
        lone = not linked(n.id)
        best = []
        for i in n.up_ports():
            if explained(n.id, i):
                continue
            for o in nodes:
                if o.id == n.id:
                    continue
                for j in o.up_ports():
                    if explained(o.id, j) or (o.fdb is not None and j in o.fdb and j not in o.partial):
                        continue  # o has a (full) table for j and n is not in it
                    if n.ports[i].get("speed") != o.ports[j].get("speed"):
                        continue
                    sc = counters_score((n.id, i), (o.id, j))
                    if sc is not None and sc >= MISMATCH:
                        continue
                    best.append((sc if sc is not None else 1.0, (n.id, i), (o.id, j), sc))
        best.sort(key=lambda b: b[0])
        if best and best[0][3] is not None and best[0][3] <= MATCH:
            add(best[0][1], best[0][2], "counters")
        elif lone and len(best) == 1:
            add(best[0][1], best[0][2], "speed", note="only port pair linking at the same speed")
    return {"links": links, "segments": segments, "hosts": hosts}


# ----------------------------------------------------------------------
# paths
# ----------------------------------------------------------------------
def paths(nodes: list[Node], topo: dict, root: str) -> dict[str, list[dict]]:
    """From root, the hops to every reachable node:
    {node id: [{"node", "in", "out", "via"}]} where in/out are the node's
    ports toward the root and away from it.  Unmanaged segments are hops
    with node "segment"."""
    adj: dict[str, list] = {}
    for lk in topo["links"]:
        a, b = lk["a"], lk["b"]
        adj.setdefault(a[0], []).append((a[1], b[0], b[1], lk["via"]))
        adj.setdefault(b[0], []).append((b[1], a[0], a[1], lk["via"]))
    for sg in topo["segments"]:
        for nid in sg["nodes"]:
            adj.setdefault(sg["at"][0], []).append((sg["at"][1], nid, None, "segment"))
            adj.setdefault(nid, []).append((None, sg["at"][0], sg["at"][1], "segment"))
    out = {root: [{"node": root, "in": None, "out": None, "via": None}]}
    queue = [root]
    while queue:
        cur = queue.pop(0)
        for my_port, nid, their_port, via in adj.get(cur, []):
            if nid in out:
                continue
            hops = [dict(h) for h in out[cur]]
            hops[-1]["out"] = my_port
            hops.append({"node": nid, "in": their_port, "out": None, "via": via})
            out[nid] = hops
            queue.append(nid)
    return out


def now() -> float:
    return time.time()
