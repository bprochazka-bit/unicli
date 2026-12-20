// UniCLI web: the physical topology as an SVG tree (from the API's "topology").
import { h, s, icon, fmt } from "./ui.js";

const NW = 168, NH = 50, GX = 22, GY = 92, PAD = 30;

function shortPort(label, name) {
  if (!label) return "";
  let t = label.startsWith(name) ? label.slice(name.length).trim() : label;
  return t.replace(/^\((.*)\)$/, "$1");
}

// topo: api topology; devices: api devices; opts: {onNode(id), compact}
export function topologySvg(topo, devices, opts = {}) {
  const byId = Object.fromEntries(devices.map(d => [d.mac, d]));
  const nodes = (topo.tree || []).map(t => ({ ...t, kids: [], parent: null }));
  // parents: the nearest earlier node one level up (the list is depth-first)
  const stack = [];
  for (const n of nodes) {
    while (stack.length && stack.at(-1).depth >= n.depth) stack.pop();
    if (stack.length && n.depth > 0) { n.parent = stack.at(-1); n.parent.kids.push(n); }
    stack.push(n);
  }
  for (const u of topo.unplaced || []) nodes.push({ id: u.id || u.mac || u.name, name: u.name, role: u.role || "device", depth: 0, kids: [], parent: null, unplaced: true });
  const hostCount = {};
  for (const x of topo.hosts || []) hostCount[x.at.id] = (hostCount[x.at.id] || 0) + x.count;
  // tidy layout: leaves left to right, parents centred over their children
  let slot = 0;
  const place = n => {
    if (!n.kids.length) n.x = slot++;
    else { n.kids.forEach(place); n.x = (n.kids[0].x + n.kids.at(-1).x) / 2; }
  };
  nodes.filter(n => !n.parent).forEach(r => { place(r); slot += 0.4; });
  const maxDepth = Math.max(0, ...nodes.map(n => n.depth));
  const W = Math.max(slot, 1) * (NW + GX) + PAD * 2, H = (maxDepth + 1) * (NH + GY) - GY + PAD * 2 + 20;
  const X = n => PAD + n.x * (NW + GX), Y = n => PAD + n.depth * (NH + GY);
  const svg = s("svg", { width: opts.fit ? "100%" : W, height: opts.fit ? null : H, viewBox: `0 0 ${W} ${H}`, role: "img",
    "aria-label": "network topology" });
  if (opts.fit) svg.style.maxHeight = "560px";
  const linkOf = (a, b) => (topo.links || []).find(l => (l.a.id === a && l.b.id === b) || (l.a.id === b && l.b.id === a));
  const edges = s("g"), labels = s("g"), ng = s("g");
  for (const n of nodes) {
    if (!n.parent) continue;
    const p = n.parent, l = linkOf(p.id, n.id);
    const x1 = X(p) + NW / 2, y1 = Y(p) + NH, x2 = X(n) + NW / 2, y2 = Y(n), my = (y1 + y2) / 2;
    const speed = l?.speed || 0;
    const cls = ["edge", n.via, speed >= 10000 ? "e10g" : null, byId[n.id] && byId[n.id].state === "adopted" && !byId[n.id].online ? "down" : null];
    const path = s("path", { class: cls.filter(Boolean).join(" "), d: `M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}` });
    path.append(s("title", `${p.name} → ${n.name}${speed ? `, ${fmt.speed(speed)}` : ""} (found by ${n.via || "?"})`));
    edges.append(path);
    const from = shortPort(n.from, p.name), to = shortPort(n.port, n.name);
    if (!opts.compact) {
      if (from) {   // the parent's end: a quarter down the curve, so siblings' labels part
        const lx = x1 + (x2 - x1) * 0.18, ly = y1 + (y2 - y1) * 0.3;
        labels.append(s("text", { class: "elabel", x: lx + (x2 >= x1 ? 4 : -4), y: ly, "text-anchor": x2 >= x1 ? "start" : "end" }, from));
      }
      if (to) labels.append(s("text", { class: "elabel", x: x2 + 4, y: y2 - 6 }, to + (speed ? ` · ${fmt.speed(speed)}` : "")));
    }
  }
  for (const n of nodes) {
    const d = byId[n.id];
    const off = d && d.state === "adopted" && !d.online;
    const g = s("g", { class: `node ${n.role}${off ? " offline" : ""}`, transform: `translate(${X(n)},${Y(n)})`, tabindex: 0 });
    g.append(s("rect", { width: NW, height: NH }));
    const ic = icon(n.role === "device" ? "device" : n.role, "icon");
    ic.setAttribute("x", 10); ic.setAttribute("y", 13); ic.setAttribute("width", 24); ic.setAttribute("height", 24);
    g.append(ic);
    const name = n.name.length > 19 ? n.name.slice(0, 18) + "…" : n.name;
    g.append(s("text", { x: 42, y: 21 }, name));
    const sub = [d?.ip || (n.role === "controller" ? "this controller" : ""), hostCount[n.id] ? `${hostCount[n.id]} hosts` : ""].filter(Boolean).join(" · ");
    g.append(s("text", { class: "sub", x: 42, y: 37 }, off ? "OFFLINE" : sub));
    g.append(s("title", `${n.name}${d ? `\n${d.model_display || d.model || ""}  ${d.ip || ""}\n${d.online ? "online" : "offline"}, firmware ${d.version || "?"}` : ""}${n.unplaced ? "\n(not placed: no link found)" : ""}`));
    if (opts.onNode && d) {
      g.addEventListener("click", () => opts.onNode(n.id));
      g.addEventListener("keydown", e => { if (e.key === "Enter") opts.onNode(n.id); });
    }
    ng.append(g);
  }
  svg.append(edges, labels, ng);
  return svg;
}

export function legend() {
  const item = (cls, label) => h("span", h("i", { class: cls }), label);
  return h("div", { class: "legend" },
    item("c3", "router"), item("c4", "switch"), item("c1", "access point"), item("c0", "controller / found by LLDP or declared"),
    item("c2", "other device"), item("c5", "offline"),
    h("span", { class: "muted" }, "green: found from MAC tables · thick cyan: 10G · dashed violet: shared segment or Wi-Fi"));
}
