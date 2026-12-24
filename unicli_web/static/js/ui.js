// UniCLI web: DOM, formatting, tables, dialogs, forms and charts.
// Everything is built with createElement/textContent: data never becomes markup.

const SVGNS = "http://www.w3.org/2000/svg";

export function add(el, ...kids) { return addList(el, kids); }
export function put(el, ...kids) { clear(el); return addList(el, kids); }

function addList(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
  return el;
}

function attrs(el, a, svg) {
  for (const [k, v] of Object.entries(a || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.setAttribute("class", Array.isArray(v) ? v.filter(Boolean).join(" ") : v);
    else if (k === "text") el.textContent = v;
    else if (k === "style") Object.assign(el.style, v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "value" && !svg) el.value = v;
    else if (k === "checked" && !svg) el.checked = !!v;
    else if (k === "href" && typeof v === "string" && !/^(#|\/|https?:)/.test(v)) continue;   // no javascript: URLs
    else el.setAttribute(k, v === true ? "" : v);
  }
  return el;
}

export function h(tag, a, ...kids) {
  if (a instanceof Node || typeof a !== "object" || Array.isArray(a) || a === null) { kids.unshift(a); a = {}; }
  return addList(attrs(document.createElement(tag), a, false), kids);
}

export function s(tag, a, ...kids) {
  if (a instanceof Node || typeof a !== "object" || Array.isArray(a) || a === null) { kids.unshift(a); a = {}; }
  return addList(attrs(document.createElementNS(SVGNS, tag), a, true), kids);
}

export function clear(el) { while (el.firstChild) el.firstChild.remove(); return el; }

// ---- icons (simple strokes) ------------------------------------------------
const ICONS = {
  dashboard: "M3 3h7v9H3zM14 3h7v5h-7zM14 12h7v9h-7zM3 16h7v5H3z",
  topology: "M12 4v5M6 15v-3h12v3M12 9a2 2 0 1 0 0-.01M6 17a2 2 0 1 0 0-.01M18 17a2 2 0 1 0 0-.01",
  devices: "M3 5h18v6H3zM3 13h18v6H3zM7 8h.01M7 16h.01",
  clients: "M4 18v-1a5 5 0 0 1 10 0v1M9 9a3 3 0 1 0 0-.01M16 11a2.5 2.5 0 1 0 0-.01M17 18h4v-1a4 4 0 0 0-5-3.9",
  networks: "M2 9a15 15 0 0 1 20 0M5 13a10 10 0 0 1 14 0M8.5 16.5a5 5 0 0 1 7 0M12 20h.01",
  dhcp: "M4 6h16M4 12h16M4 18h10M18 16l2 2-2 2",
  alerts: "M6 16V11a6 6 0 0 1 12 0v5l2 2H4zM10 21h4",
  events: "M6 3h9l4 4v14H6zM9 12h7M9 16h7M9 8h3",
  camera: "M3 7h12v10H3zM15 11l6-3v8l-6-3",
  backup: "M4 7h16v13H4zM4 7l2-3h12l2 3M9 12h6",
  firmware: "M12 3v12M7 10l5 5 5-5M4 20h16",
  radius: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z",
  templates: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM16.5 13v7M13 16.5h7",
  settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19 12a7 7 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 0 0-2-1.2L14 3h-4l-.5 2.6a7 7 0 0 0-2 1.2l-2.4-1-2 3.4 2 1.6a7 7 0 0 0 0 2.4l-2 1.6 2 3.4 2.4-1a7 7 0 0 0 2 1.2L10 21h4l.5-2.6a7 7 0 0 0 2-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z",
  actions: "M5 4l14 8-14 8z",
  search: "M11 18a7 7 0 1 0 0-14 7 7 0 0 0 0 14zM21 21l-5-5",
  refresh: "M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7",
  plus: "M12 5v14M5 12h14",
  download: "M12 4v11M7 10l5 5 5-5M5 20h14",
  pulse: "M3 12h4l3-7 4 14 3-7h4",
  logout: "M10 4H5v16h5M14 8l4 4-4 4M18 12H9",
  shield: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z",
  router: "M3 13h18v6H3zM7 16h.01M11 16h.01M8 13V9M16 13V9M5 7a10 10 0 0 1 14 0",
  switch: "M3 8h18v8H3zM6 12h1M9 12h1M12 12h1M15 12h1M18 12h1",
  ap: "M5 16h14M8 12a6 6 0 0 1 8 0M5 9a10 10 0 0 1 14 0M12 16v3",
  controller: "M4 4h16v11H4zM9 19h6M12 15v4",
  device: "M5 6h11v10H5zM16 9l4-2v8l-4-2",
  monitor: "M3 4h18v12H3zM8 20h8M12 16v4",
};
export function icon(name, cls) {
  return s("svg", { viewBox: "0 0 24 24", class: cls || null, "aria-hidden": "true" },
    s("path", { d: ICONS[name] || ICONS.device }));
}

// ---- formatting -------------------------------------------------------------
export const fmt = {
  bytes(n) {
    if (n === null || n === undefined || isNaN(n)) return "–";
    const u = ["B", "KB", "MB", "GB", "TB", "PB"]; let i = 0; n = Number(n);
    while (Math.abs(n) >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
  },
  bps(n) {
    if (n === null || n === undefined || isNaN(n)) return "–";
    const u = ["bps", "kbps", "Mbps", "Gbps", "Tbps"]; let i = 0; n = Number(n);
    while (Math.abs(n) >= 1000 && i < u.length - 1) { n /= 1000; i++; }
    return `${n.toFixed(n >= 100 || i === 0 ? 0 : 1)} ${u[i]}`;
  },
  dur(sec) {
    if (sec === null || sec === undefined) return "–";
    sec = Math.max(0, Math.round(sec));
    const d = Math.floor(sec / 86400), hh = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
    if (d) return `${d}d ${hh}h`; if (hh) return `${hh}h ${m}m`; if (m) return `${m}m ${sec % 60}s`; return `${sec}s`;
  },
  ago(ts) {
    if (!ts) return "never";
    const d = Date.now() / 1000 - ts;
    return d < 5 ? "just now" : d < 0 ? fmt.time(ts) : `${fmt.dur(d)} ago`;
  },
  time(ts) {
    if (!ts) return "–";
    const d = new Date(ts * 1000), now = new Date();
    const t = d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
    return d.toDateString() === now.toDateString() ? t : `${d.toLocaleDateString([], { month: "short", day: "numeric" })} ${t}`;
  },
  datetime(ts) { return ts ? new Date(ts * 1000).toLocaleString([], { hour12: false }) : "–"; },
  speed(m) { return !m ? "–" : m >= 1000 ? `${m / 1000}G` : `${m}M`; },
  num(n) { return n === null || n === undefined ? "–" : Number(n).toLocaleString(); },
};

// ---- pills and small pieces ------------------------------------------------
export function pill(text, kind) { return h("span", { class: `pill ${kind || "dim"}` }, text); }
export function dot(kind) { return h("span", { class: `dot ${kind || ""}` }); }
export function btn(label, onclick, opts = {}) {
  return h("button", { class: ["btn", opts.kind, opts.small && "small"], type: "button", onclick, title: opts.title || null,
    disabled: opts.disabled || null }, opts.icon ? icon(opts.icon) : null, label);
}
export function card(title, body, opts = {}) {
  return h("section", { class: ["card", opts.cls] },
    title !== null ? h("div", { class: "head" }, opts.icon ? icon(opts.icon) : null, h("h2", title),
      opts.extra || null, h("div", { class: "tools" }, opts.tools || [])) : null,
    h("div", { class: ["body", opts.flush && "flush"] }, body));
}
export function dl(pairs) {
  return h("dl", { class: "dl" }, pairs.filter(Boolean).map(([k, v]) => [h("dt", k), h("dd", v ?? "–")]));
}
export function bar(pct, kind) {
  const b = h("div", { class: ["bar", kind] }, h("i"));
  b.firstChild.style.width = `${Math.max(0, Math.min(100, pct || 0))}%`;
  return b;
}
export function json(v) { return h("pre", { class: "json" }, JSON.stringify(v, null, 2)); }

// ---- toasts -----------------------------------------------------------------
export function toast(msg, kind = "info", ms = 5000) {
  const t = h("div", { class: `toast ${kind}`, role: kind === "bad" ? "alert" : "status" }, msg);
  document.getElementById("toasts").append(t);
  setTimeout(() => t.remove(), kind === "bad" ? Math.max(ms, 9000) : ms);
  return t;
}

// ---- tables -----------------------------------------------------------------
// columns: [{key, label, render(row) -> node|string, sort(row) -> value, cls, title}]
export function table(columns, rows, opts = {}) {
  let sortKey = opts.sort || null, desc = !!opts.desc, filter = "";
  const tbody = h("tbody");
  const ths = columns.map(c => {
    const th = h("th", { class: [c.sort !== false && "sort", c.cls], title: c.title || null }, c.label);
    if (c.sort !== false) th.addEventListener("click", () => {
      if (sortKey === c.key) desc = !desc; else { sortKey = c.key; desc = false; }
      draw();
    });
    return th;
  });
  const val = (c, r) => c.sort ? c.sort(r) : r[c.key];
  function draw() {
    let list = rows;
    if (filter) {
      const f = filter.toLowerCase();
      list = list.filter(r => (opts.search ? opts.search(r) : Object.values(r).join(" ")).toLowerCase().includes(f));
    }
    if (sortKey) {
      const c = columns.find(x => x.key === sortKey);
      list = [...list].sort((a, b) => {
        let x = val(c, a), y = val(c, b);
        if (x === y) return 0; if (x === null || x === undefined) return 1; if (y === null || y === undefined) return -1;
        const r = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true });
        return desc ? -r : r;
      });
    }
    ths.forEach((th, i) => {
      th.querySelector(".arrow")?.remove();
      if (columns[i].key === sortKey) th.append(h("span", { class: "arrow" }, desc ? "▼" : "▲"));
    });
    clear(tbody);
    if (!list.length) tbody.append(h("tr", h("td", { colspan: columns.length, class: "empty" }, opts.empty || "Nothing here.")));
    for (const r of list.slice(0, opts.limit || 5000)) {
      const tr = h("tr", { class: opts.onRow ? "click" : null },
        columns.map(c => h("td", { class: c.cls }, c.render ? c.render(r) : (r[c.key] ?? "–"))));
      if (opts.onRow) tr.addEventListener("click", e => { if (!e.target.closest("button, a, input, select")) opts.onRow(r); });
      tbody.append(tr);
    }
    if (opts.count) opts.count.textContent = `${list.length}${list.length !== rows.length ? ` of ${rows.length}` : ""}`;
  }
  const el = h("div", { class: "tablewrap" }, h("table", h("thead", h("tr", ths)), tbody));
  el.update = newRows => { rows = newRows; draw(); };
  el.filter = text => { filter = text; draw(); };
  draw();
  return el;
}

export function searchBox(placeholder, onInput) {
  return h("input", { type: "search", placeholder, oninput: e => onInput(e.target.value) });
}

// ---- dialogs and forms ----------------------------------------------------------
export function dialog(title, body, opts = {}) {
  const err = h("span", { class: "error" });
  const d = h("dialog", { class: opts.wide ? "wide" : null },
    h("div", { class: "head" }, title, h("button", { class: "btn small x", type: "button", onclick: () => d.close() }, "✕")),
    h("div", { class: "body" }, body),
    opts.actions ? h("div", { class: "foot" }, err, opts.actions) : null);
  d.error = msg => { err.textContent = msg || ""; };
  d.addEventListener("close", () => { d.remove(); opts.onClose?.(); });
  document.body.append(d);
  d.showModal();
  return d;
}

export function confirm(text, opts = {}) {
  return new Promise(resolve => {
    let ok = false;
    const d = dialog(opts.title || "Are you sure?", h("p", text), {
      actions: [btn("Cancel", () => d.close()),
        btn(opts.ok || "Continue", () => { ok = true; d.close(); }, { kind: opts.danger ? "danger" : "primary" })],
      onClose: () => resolve(ok),
    });
  });
}

// fields: [{name, label, type: text|password|number|select|bool|textarea|json|list, value, options, hint, required}]
export function formFields(fields) {
  const inputs = {};
  const grid = h("div", { class: "form" });
  for (const f of fields) {
    let input;
    const v = f.value;
    if (f.type === "bool") input = h("input", { type: "checkbox", checked: !!v });
    else if (f.type === "tri") {
      input = h("select", h("option", { value: "" }, "(leave)"), h("option", { value: "true" }, "on"), h("option", { value: "false" }, "off"));
      input.value = v === true ? "true" : v === false ? "false" : "";
    } else if (f.type === "select") {
      input = h("select", (f.options || []).map(o => Array.isArray(o) ? h("option", { value: o[0] }, o[1]) : h("option", { value: o }, o)));
      if (v !== undefined && v !== null) input.value = String(v);
    } else if (f.type === "textarea" || f.type === "json") {
      input = h("textarea", { class: f.big ? "big" : null, spellcheck: "false" });
      input.value = f.type === "json" && v !== undefined && typeof v !== "string" ? JSON.stringify(v, null, 2) : (v ?? "");
    } else {
      input = h("input", { type: f.type === "password" ? "password" : f.type === "number" ? "number" : "text",
        placeholder: f.placeholder || null, autocomplete: f.type === "password" ? "new-password" : "off", step: f.step || null });
      if (v !== undefined && v !== null) input.value = Array.isArray(v) ? v.join(", ") : String(v);
    }
    inputs[f.name] = input;
    const label = h("label", f.label || f.name);
    add(grid, f.type === "textarea" || f.type === "json" ? h("div", { class: "full" }, label, input) : [label, input]);
    if (f.hint) add(grid, h("div", { class: "hint" }, f.hint));
  }
  grid.values = () => {
    const out = {};
    for (const f of fields) {
      const i = inputs[f.name];
      let v;
      if (f.type === "bool") v = i.checked;
      else if (f.type === "tri") v = i.value === "" ? undefined : i.value === "true";
      else if (f.type === "number") v = i.value.trim() === "" ? undefined : Number(i.value);
      else if (f.type === "json") {
        if (i.value.trim() === "") v = undefined;
        else try { v = JSON.parse(i.value); } catch (e) { throw new Error(`${f.label || f.name}: not valid JSON (${e.message})`); }
      } else if (f.type === "list") v = i.value.trim() === "" ? undefined : i.value.split(",").map(x => x.trim()).filter(Boolean);
      else v = i.value === "" ? undefined : i.value;
      if (f.required && (v === undefined || v === "")) throw new Error(`${f.label || f.name} is required`);
      if (v !== undefined) out[f.name] = v;
    }
    return out;
  };
  grid.inputs = inputs;
  return grid;
}

// A form in a dialog; submit(values) may return a promise; an error stays in the dialog.
export function formDialog(title, fields, submit, opts = {}) {
  const form = formFields(fields);
  const go = btn(opts.ok || "Save", null, { kind: opts.danger ? "danger" : "primary" });
  const d = dialog(title, [opts.intro ? h("p", { class: "muted" }, opts.intro) : null, form],
    { wide: opts.wide, actions: [btn("Cancel", () => d.close()), go] });
  go.addEventListener("click", async () => {
    d.error("");
    let vals;
    try { vals = form.values(); } catch (e) { d.error(e.message); return; }
    go.disabled = true;
    try { await submit(vals); d.close(); } catch (e) { d.error(e.message); } finally { go.disabled = false; }
  });
  const first = form.querySelector("input, select, textarea");
  if (first) setTimeout(() => first.focus(), 30);
  return d;
}

// ---- charts -------------------------------------------------------------------
let tip;
function showTip(x, y, nodes) {
  if (!tip) { tip = h("div", { class: "charttip" }); document.body.append(tip); }
  put(tip, nodes);
  tip.style.display = "block";
  tip.style.left = `${Math.min(x + 14, window.innerWidth - tip.offsetWidth - 8)}px`;
  tip.style.top = `${y + 14}px`;
}
function hideTip() { if (tip) tip.style.display = "none"; }

function niceMax(v) {
  if (!(v > 0)) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v))), n = v / p;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 5 ? 5 : 10) * p;
}

// series: [{name, points: [[t, v], ...]}]; opts: {height, yFmt, area, legend}
// Drawn at the box's real width (and again when it changes), so text stays crisp.
export function lineChart(series, opts = {}) {
  const box = h("div");
  const wrap = h("div", box, series.length > 1 || opts.legend ? h("div", { class: "legend" },
    series.map((x, i) => h("span", h("i", { class: `c${i % 6}` }), x.name))) : null);
  let lastW = 0;
  const ro = new ResizeObserver(() => {
    const w = Math.round(box.clientWidth);
    if (w > 0 && Math.abs(w - lastW) > 2) { lastW = w; requestAnimationFrame(() => put(box, drawLine(series, opts, w))); }
  });
  ro.observe(box);
  return wrap;
}

function drawLine(series, opts, W) {
  const H = opts.height || 220, L = 64, R = 12, T = 10, B = 24;
  const pts = series.flatMap(x => x.points);
  const svg = s("svg", { class: "chart", width: W, height: H, viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": opts.label || "chart" });
  if (!pts.length) { svg.append(s("text", { x: W / 2, y: H / 2, "text-anchor": "middle", fill: "#5d6c86" }, "no data yet")); return svg; }
  const t0 = Math.min(...pts.map(p => p[0])), t1 = Math.max(...pts.map(p => p[0])) || t0 + 1;
  const ymax = niceMax(Math.max(...pts.map(p => p[1]), opts.min || 0));
  const X = t => L + (t - t0) / Math.max(t1 - t0, 1) * (W - L - R), Y = v => T + (1 - v / ymax) * (H - T - B);
  const yf = opts.yFmt || (v => String(Math.round(v)));
  const g = s("g", { class: "grid" }), ax = s("g", { class: "axis" });
  const nt = Math.round(ymax / 10 ** Math.floor(Math.log10(ymax))) === 2 ? 4 : 5;
  for (let i = 0; i <= nt; i++) {
    const v = ymax * i / nt, y = Y(v);
    g.append(s("line", { x1: L, x2: W - R, y1: y, y2: y }));
    ax.append(s("text", { x: L - 6, y: y + 4, "text-anchor": "end" }, yf(v)));
  }
  const ticks = Math.max(2, Math.min(6, Math.floor(W / 110)));
  const long = t1 - t0 > 86400;
  for (let i = 0; i <= ticks; i++) {
    const t = t0 + (t1 - t0) * i / ticks, dt = new Date(t * 1000);
    ax.append(s("text", { x: X(t), y: H - 6, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle" },
      long ? dt.toLocaleDateString([], { month: "short", day: "numeric" }) : dt.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false })));
  }
  svg.append(g, ax);
  series.forEach((x, i) => {
    if (!x.points.length) return;
    const d = x.points.map((p, j) => `${j ? "L" : "M"}${X(p[0]).toFixed(1)},${Y(p[1]).toFixed(1)}`).join("");
    if (opts.area !== false) svg.append(s("path", { class: `area f${i % 6}`,
      d: `${d}L${X(x.points.at(-1)[0]).toFixed(1)},${Y(0)}L${X(x.points[0][0]).toFixed(1)},${Y(0)}Z` }));
    svg.append(s("path", { class: `line s${i % 6}`, d }));
  });
  const cursor = s("line", { class: "cursor", y1: T, y2: H - B, x1: -10, x2: -10 });
  svg.append(cursor);
  svg.addEventListener("mousemove", e => {
    const r = svg.getBoundingClientRect(), x = (e.clientX - r.left) / r.width * W;
    const t = t0 + (x - L) / (W - L - R) * (t1 - t0);
    cursor.setAttribute("x1", x); cursor.setAttribute("x2", x);
    const rows = series.map((sr, i) => {
      let best = null;
      for (const p of sr.points) if (!best || Math.abs(p[0] - t) < Math.abs(best[0] - t)) best = p;
      return best ? h("div", h("span", { class: "legend" }, h("i", { class: `c${i % 6}` })), `${sr.name}: ${yf(best[1])}`) : null;
    });
    showTip(e.clientX, e.clientY, [h("div", { class: "muted" }, fmt.datetime(t)), rows]);
  });
  svg.addEventListener("mouseleave", () => { hideTip(); cursor.setAttribute("x1", -10); cursor.setAttribute("x2", -10); });
  return svg;
}

export function sparkline(values, opts = {}) {
  const W = 120, H = 46;
  const svg = s("svg", { class: "spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", "aria-hidden": "true" });
  if (values.length < 2) return svg;
  const max = Math.max(...values, opts.min || 0) || 1, min = Math.min(...values, 0);
  const X = i => i / (values.length - 1) * W, Y = v => H - 3 - (v - min) / (max - min || 1) * (H - 8);
  const d = values.map((v, i) => `${i ? "L" : "M"}${X(i).toFixed(1)},${Y(v).toFixed(1)}`).join("");
  svg.append(s("path", { class: "a", d: `${d}L${W},${H}L0,${H}Z` }), s("path", { d }));
  return svg;
}

// Byte counters [{ts, rx_bytes, tx_bytes}] -> rates in bit/s per interval.
export function rates(samples, keys = ["rx_bytes", "tx_bytes"]) {
  const out = keys.map(() => []);
  for (let i = 1; i < samples.length; i++) {
    const a = samples[i - 1], b = samples[i], dt = b.ts - a.ts;
    if (dt <= 0) continue;
    keys.forEach((k, j) => {
      const d = (b[k] ?? 0) - (a[k] ?? 0);
      if (d >= 0) out[j].push([b.ts, d * 8 / dt]);     // a counter reset gives no point
    });
  }
  return out;
}
