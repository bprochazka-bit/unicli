// UniCLI web: the shell (login, navigation, top bar, search) and the router.
import { h, add, put, s, clear, icon, fmt, dot, toast } from "./ui.js";
import { session, isAdmin, loadSession, login, logout, call, whenLoggedOut } from "./api.js";

const NAV = [
  ["Overview", [["dashboard", "Dashboard", "dashboard"], ["topology", "Network topology", "topology"]]],
  ["Inventory", [["devices", "Devices", "devices"], ["clients", "Clients", "clients"]]],
  ["Network", [["networks", "Networks & Wi-Fi", "networks"], ["dhcp", "DHCP", "dhcp"], ["radius", "RADIUS & 802.1X", "radius"]]],
  ["Monitoring", [["alerts", "Alerts", "alerts"], ["events", "Event log", "events"], ["cameras", "Cameras", "camera"]]],
  ["Maintenance", [["backups", "Backups", "backup"], ["firmware", "Firmware & drift", "firmware"], ["templates", "Switch templates", "templates"]]],
  ["System", [["settings", "Settings", "settings"], ["actions", "All actions (API)", "actions"]]],
];
const PAGES = { dashboard: 1, topology: 1, devices: 1, device: 1, clients: 1, networks: 1, dhcp: 1, radius: 1, alerts: 1,
  events: 1, cameras: 1, backups: 1, firmware: 1, templates: 1, settings: 1, actions: 1 };

// state every page may use; refreshed by the shell
export const shared = { status: null, devices: [], alertsOpen: 0, hosts: [], hostsAt: 0 };
export function deviceName(mac) { return shared.devices.find(d => d.mac === mac)?.name || mac; }
export function go(path) {           // to a page, or (the same one) reload it
  if (location.hash === `#/${path}`) route(); else location.hash = `#/${path}`;
}

const root = document.getElementById("root");
let timers = [], page = null, navLinks = {}, chips = {}, fabric, footSvc, alertBadge;

function brand() {
  return h("div", { class: "brand" },
    h("img", { src: "/static/icon.svg", alt: "", width: 34, height: 34 }),
    h("div", h("b", "UniCLI"), h("span", `CONTROLLER • v${session.version || ""}`)));
}

// ---- login ----------------------------------------------------------------------
function showLogin(msg) {
  stopTimers();
  const user = h("input", { type: "text", autocomplete: "username", placeholder: "user name", required: true });
  const pw = h("input", { type: "password", autocomplete: "current-password", placeholder: "password", required: true });
  const err = h("div", { class: "error" }, msg || "");
  const go = h("button", { class: "btn primary", type: "submit" }, "Log in");
  const form = h("form", {}, brand(), user, pw, err, go);
  form.addEventListener("submit", async e => {
    e.preventDefault(); err.textContent = ""; go.disabled = true;
    try { await login(user.value, pw.value); start(); }
    catch (x) { err.textContent = x.message; pw.value = ""; pw.focus(); }
    finally { go.disabled = false; }
  });
  put(root, h("div", { class: "login" }, form));
  user.focus();
}
whenLoggedOut(() => showLogin("Your session ended; log in again."));

// ---- the shell ----------------------------------------------------------------------
function shell() {
  const nav = h("nav", { class: "nav", "aria-label": "main" });
  navLinks = {};
  for (const [sect, items] of NAV) {
    add(nav, h("div", { class: "sect" }, sect));
    for (const [id, label, ic] of items) {
      const a = h("a", { href: `#/${id}` }, icon(ic), label);
      if (id === "alerts") { alertBadge = h("span", { class: "badge hidden" }); add(a, alertBadge); }
      navLinks[id] = a; add(nav, a);
    }
  }
  fabric = h("div", { class: "fabric" }, dot(), "NETWORK: …");
  footSvc = h("div");
  const side = h("aside", { class: "side" }, brand(), fabric, nav,
    h("div", { class: "sidefoot" }, footSvc, h("div", `Signed in as ${session.user} (${session.role})`)));

  const q = h("input", { type: "search", placeholder: "Search devices and clients by name, MAC or IP…  (/)", "aria-label": "search" });
  const results = h("div", { class: "results hidden" });
  setupSearch(q, results);
  chips = { dev: h("span", { class: "chip" }), alerts: h("a", { class: "chip", href: "#/alerts" }), up: h("span", { class: "chip" }) };
  const top = h("header", { class: "top" },
    h("div", { class: "search" }, icon("search"), q, results),
    chips.dev, chips.alerts, chips.up,
    h("div", { class: "user" },
      h("div", { class: "avatar", "aria-hidden": "true" }, (session.user || "?").slice(0, 1).toUpperCase()),
      h("div", h("div", session.user), h("div", { class: "muted" }, session.role === "admin" ? "admin" : "read-only")),
      h("button", { class: "btn small", type: "button", title: "Log out", onclick: async () => { await logout(); showLogin("Logged out."); } },
        icon("logout"))));
  const content = h("main", { class: "content", id: "content" });
  put(root, h("div", { class: "app" }, side, h("div", { class: "main" }, top, content)));
  document.addEventListener("keydown", e => {
    if (e.key === "/" && !e.target.closest("input, textarea, select")) { e.preventDefault(); q.focus(); }
  });
}

async function refreshShared() {
  try {
    const [st, devs, al] = await Promise.all([call("status"), call("devices"), call("alerts", { limit: 500 })]);
    shared.status = st; shared.devices = devs;
    shared.alertsOpen = al.filter(a => !a.acked).length;
    const adopted = devs.filter(d => d.state === "adopted"), online = adopted.filter(d => d.online);
    const healthy = online.length === adopted.length;
    put(fabric, dot(healthy ? "ok" : "bad"), "NETWORK: ",
      h("b", { class: healthy ? "ok" : "bad" }, healthy ? "HEALTHY" : `${adopted.length - online.length} DEVICE(S) DOWN`));
    put(chips.dev, dot(healthy ? "ok" : "bad"), "Devices ", h("b", `${online.length}/${adopted.length}`), " online");
    put(chips.alerts, dot(shared.alertsOpen ? "warn" : "ok"), "Open alerts ", h("b", String(shared.alertsOpen)));
    put(chips.up, icon("pulse"), "Service up ", h("b", fmt.dur(st.uptime)));
    alertBadge.textContent = shared.alertsOpen; alertBadge.classList.toggle("hidden", !shared.alertsOpen);
    put(footSvc, dot("ok"), `Service: ${st.mode}, ${st.drivers.length} drivers`);
  } catch (e) {
    put(footSvc, dot("bad"), `Service: ${e.message}`);
    put(fabric, dot("bad"), "NETWORK: ", h("b", { class: "bad" }, "UNKNOWN"));
  }
}

async function loadHosts() {
  if (Date.now() - shared.hostsAt < 60000) return shared.hosts;
  try { shared.hosts = (await call("hosts", { max_age: 7 * 86400, leases: false })).hosts; shared.hostsAt = Date.now(); }
  catch { /* keep the old list */ }
  return shared.hosts;
}

function setupSearch(q, results) {
  let sel = -1, items = [];
  const close = () => { results.classList.add("hidden"); sel = -1; };
  q.addEventListener("input", async () => {
    const t = q.value.trim().toLowerCase();
    if (!t) return close();
    const hosts = await loadHosts();
    const match = (...xs) => xs.some(x => x && String(x).toLowerCase().includes(t));
    items = [
      ...shared.devices.filter(d => match(d.name, d.mac, d.ip, d.model_display)).slice(0, 8)
        .map(d => [`device/${d.mac}`, "device", d.name, `${d.model_display || d.model || ""} ${d.ip || ""}`]),
      ...hosts.filter(x => !x.managed && match(x.name, x.label, x.mac, x.ip, x.hostname, x.vendor)).slice(0, 12)
        .map(x => [`clients/${x.mac}`, "client", x.name || x.mac, `${x.mac} ${x.ip || ""} ${x.where || ""}`]),
    ];
    clear(results);
    if (!items.length) add(results, h("div", { class: "empty" }, "No match."));
    items.forEach(([path, kind, name, sub], i) => add(results, 
      h("a", { href: `#/${path}`, onclick: () => { close(); q.value = ""; } },
        icon(kind === "device" ? "devices" : "clients"), h("b", name), h("span", { class: "muted" }, sub))));
    results.classList.remove("hidden"); sel = -1;
  });
  q.addEventListener("keydown", e => {
    const links = [...results.querySelectorAll("a")];
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault(); sel = Math.max(0, Math.min(links.length - 1, sel + (e.key === "ArrowDown" ? 1 : -1)));
      links.forEach((l, i) => l.classList.toggle("sel", i === sel));
    } else if (e.key === "Enter" && links.length) { links[Math.max(sel, 0)].click(); }
    else if (e.key === "Escape") { close(); q.blur(); }
  });
  q.addEventListener("blur", () => setTimeout(close, 200));
}

// ---- router --------------------------------------------------------------------------
function stopTimers() { timers.forEach(clearInterval); timers = []; }

route.gen = 0;
async function route() {
  if (!session.user) return;
  const parts = (location.hash.replace(/^#\/?/, "") || "dashboard").split("/").map(decodeURIComponent);
  const name = PAGES[parts[0]] ? parts[0] : "dashboard";
  const gen = ++route.gen;
  const live = () => gen === route.gen;
  stopTimers();
  page?.destroy?.();
  for (const [id, a] of Object.entries(navLinks)) a.classList.toggle("on", id === name || (name === "device" && id === "devices"));
  const content = document.getElementById("content");
  put(content, h("div", { class: "empty" }, "Loading…"));
  const ctx = {
    args: parts.slice(1),
    every(fn, ms) { if (live()) timers.push(setInterval(() => { if (!document.hidden && !document.querySelector("dialog[open]")) fn(); }, ms)); },
    title(t, ...extra) { return h("div", { class: "pagehead" }, h("h1", t), extra); },
  };
  try {
    const mod = await import(`./pages/${name}.js`);
    const el = h("div", { class: "stack" });
    const pg = await mod.render(el, ctx) || null;
    if (!live()) { pg?.destroy?.(); return; }
    page = pg;
    put(content, el);
    content.scrollTop = 0;
  } catch (e) {
    console.error(e);
    if (!live()) return;
    put(content, h("div", { class: "card" }, h("div", { class: "body bad" }, `This page failed: ${e.message}`)));
  }
}

async function start() {
  shell();
  await refreshShared();
  if (!start.ticking) {
    start.ticking = setInterval(() => { if (session.user && !document.hidden) refreshShared(); }, 15000);
  }
  window.onhashchange = route;
  route();
}

(async () => {
  if (await loadSession()) start(); else showLogin();
})();

export { isAdmin, toast, s };
