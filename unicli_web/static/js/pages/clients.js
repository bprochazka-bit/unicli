// Clients: every host on the network (one row per MAC), new hosts, history, and per-host actions.
import { h, add, put, card, fmt, pill, table, btn, dl, formDialog, dialog, confirm, toast, dot, searchBox } from "../ui.js";
import { call, isAdmin, act, change } from "../api.js";
import { go } from "../app.js";

export function hostName(x) { return x.label || x.name || x.hostname || null; }

function where(x) {
  if (x.link === "wifi") return h("span", x.at || x.where || "?", h("span", { class: "muted" }, ` · ${x.ssid || "?"} ${x.band || ""}${x.signal ? ` ${x.signal} dBm` : ""}`));
  if (x.where) return x.at ? h("a", { href: `#/device/${encodeURIComponent(x.at)}` }, x.where) : x.where;
  return h("span", { class: "muted" }, "–");
}

function dhcpCell(x) {
  return [x.reserved ? pill(`reserved ${x.reserved.ip || ""}`, "info") : x.dhcp ? pill(x.dhcp, "dim") : null,
    x.internet === false ? pill("no internet", "warn") : null, x.mac_auth ? pill("MAC auth", "info") : null];
}

export async function render(root, ctx) {
  const view = ["all", "new", "history"].includes(ctx.args[0]) ? ctx.args[0] : "all";
  const focus = ctx.args[0] && !["all", "new", "history"].includes(ctx.args[0]) ? ctx.args[0] : null;
  const tabs = h("div", { class: "tabs" }, [["all", "All clients"], ["new", "New hosts"], ["history", "Changes"]].map(([id, l]) =>
    h("a", { href: `#/clients/${id}`, class: id === view ? "on" : null }, l)));
  const count = h("span", { class: "badge dim" });
  add(root, ctx.title("Clients", count), tabs);

  if (view === "new") {
    const days = 7, rows = await call("hosts_new", { days });
    add(root, card(`First seen in the last ${days} days`, table([
      { key: "first_seen", label: "First seen", render: x => fmt.datetime(x.first_seen) },
      { key: "name", label: "Name", render: x => h("a", { href: `#/clients/${x.mac}` }, x.name || x.mac) },
      { key: "mac", label: "MAC", render: x => h("span", { class: "mono" }, x.mac) },
      { key: "vendor", label: "Vendor", render: x => x.vendor || "–" },
      { key: "ip", label: "IP", render: x => x.ip || "–" },
      { key: "at", label: "Where", render: x => `${x.at || "–"}${x.port ? ` port ${x.port}` : ""}${x.ssid ? ` ${x.ssid}` : ""}` },
      { key: "online", label: "", render: x => x.online ? pill("online", "ok") : pill("offline", "dim") },
    ], rows, { sort: "first_seen", desc: true, empty: "No new hosts.", count }), { flush: true }));
    return;
  }
  if (view === "history") {
    const rows = await call("host_history", { limit: 1000 });
    add(root, card("What changed (newest first)", table([
      { key: "ts", label: "Time", render: x => h("span", { class: "nowrap" }, fmt.datetime(x.ts)) },
      { key: "mac", label: "Host", render: x => h("a", { href: `#/clients/${x.mac}` }, x.name || x.mac) },
      { key: "kind", label: "Change", render: x => pill(x.kind, x.kind === "offline" ? "dim" : x.kind === "new" ? "info" : x.kind === "online" ? "ok" : "warn") },
      { key: "old", label: "From", render: x => x.old ?? "" }, { key: "new", label: "To", render: x => x.new ?? "" },
    ], rows, { sort: "ts", desc: true, count }), { flush: true }));
    return;
  }

  let age = 86400, onlineOnly = false, tbl, rows = [];
  const ageSel = h("select", { onchange: e => { age = Number(e.target.value); load(); } },
    [[300, "seen in 5 minutes"], [3600, "seen in the last hour"], [86400, "seen in 24 hours"], [7 * 86400, "seen in 7 days"], [30 * 86400, "seen in 30 days"]]
      .map(([v, l]) => h("option", { value: v }, l)));
  ageSel.value = String(age);
  const onl = h("label", { class: "check" }, h("input", { type: "checkbox", onchange: e => { onlineOnly = e.target.checked; draw(); } }), "online only");
  const box = h("div");
  const warn = h("div");
  add(root, warn, card(null, [h("div", { class: "tablebar" }, searchBox("Filter by name, MAC, IP, vendor, place…", t => tbl?.filter(t)), ageSel, onl), box], { flush: true }));

  function draw() {
    const list = onlineOnly ? rows.filter(x => x.online) : rows;
    if (!tbl) {
      tbl = table([
        { key: "online", label: "", render: x => dot(x.online ? "ok" : ""), sort: x => x.online ? 0 : 1 },
        { key: "name", label: "Name", render: x => h("b", hostName(x) || h("span", { class: "muted" }, "–")), sort: x => hostName(x) || "~" },
        { key: "mac", label: "MAC", render: x => h("span", { class: "mono" }, x.mac, x.random ? h("span", { class: "muted" }, " (random)") : null) },
        { key: "vendor", label: "Vendor", render: x => x.vendor || "–" },
        { key: "ip", label: "IP", render: x => h("span", { class: "mono" }, x.ip || "–"), sort: x => (x.ip || "~").split(".").map(p => p.padStart(3, "0")).join(".") },
        { key: "network", label: "Network", render: x => x.network || (x.vlan === "0" ? "untagged" : x.vlan ? `VLAN ${x.vlan}` : "–") },
        { key: "where", label: "Where", render: where, sort: x => x.where || "~" },
        { key: "dhcp", label: "DHCP / access", render: dhcpCell, sort: x => x.reserved ? 0 : 1 },
        { key: "last_seen", label: "Last seen", render: x => x.online ? h("span", { class: "ok" }, "now") : fmt.ago(x.last_seen) },
      ], list, { onRow: x => hostDialog(x, load), sort: "online", count,
        search: x => [hostName(x), x.mac, x.ip, x.vendor, x.where, x.ssid, x.network].join(" ") });
      put(box, tbl);
    } else tbl.update(list);
  }
  async function load() {
    const r = await call("hosts", { max_age: age, leases: true });
    rows = r.hosts.filter(x => !x.managed);
    put(warn, r.warnings?.length ? card(null, r.warnings.map(w => h("div", { class: "warn" }, w))) : null);
    draw();
  }
  await load();
  if (focus) { const x = rows.find(r => r.mac === focus); if (x) hostDialog(x, load); else act(async () => hostDialog((await call("hosts", { max_age: 365 * 86400 })).hosts.find(r => r.mac === focus) || { mac: focus }, load)); }
  ctx.every(() => act(load), 20000);
}

export async function hostDialog(x, after) {
  const hist = h("div", "loading…");
  const acts = [];
  const done = () => { d.close(); after?.(); };
  if (isAdmin()) {
    acts.push(btn("Name…", () => formDialog("Name this host", [{ name: "label", label: "Name", value: x.label || "", hint: "empty: forget the name" }],
      v => call("host_label", { mac: x.mac, label: v.label || null }).then(() => { toast("named", "ok"); done(); }))));
    if (x.reserved) acts.push(btn("Unreserve", async () => {
      if (await confirm(`Drop the DHCP reservation of ${x.mac}?`)) act(async () => { await call("host_unreserve", { mac: x.mac }); toast("reservation removed", "ok"); done(); });
    }));
    else acts.push(btn("Reserve address…", () => formDialog("Reserve an address (router DHCP)", [
      { name: "ip", label: "Address", value: x.ip || "", hint: "empty: its current one" }, { name: "name", label: "Name", value: hostName(x) || "" }],
    v => call("host_reserve", { mac: x.mac, ...v }).then(r => { toast(`reserved ${r.ip || ""}`, "ok"); done(); }))));
    acts.push(btn(x.internet === false ? "Allow internet" : "Block internet…", async () => {
      const allow = x.internet === false;
      if (!allow && !await confirm(`Block ${hostName(x) || x.mac} from the internet? It needs an address reservation; the router keeps it to its own subnet (DNS, DHCP and time from the router still work).`, { ok: "Block", danger: true })) return;
      act(async () => { await call("host_internet", { mac: x.mac, allow }); toast(allow ? "internet allowed" : "internet blocked", "ok"); done(); }, "internet");
    }, { kind: x.internet === false ? null : "danger" }));
    acts.push(x.mac_auth ? btn("Remove MAC auth", () => act(async () => { await call("host_mac_auth_remove", { mac: x.mac }); toast("removed", "ok"); done(); }))
      : btn("Allow by MAC (RADIUS)…", () => formDialog("RADIUS MAC authentication", [{ name: "vlan", label: "VLAN", type: "number", hint: "empty: the port's own" },
        { name: "name", label: "Name", value: hostName(x) || "" }], v => call("host_mac_auth", { mac: x.mac, ...v }).then(() => { toast("allowed", "ok"); done(); }))));
  }
  acts.push(btn("Close", () => d.close()));
  const d = dialog(hostName(x) || x.mac, [dl([
    ["MAC", h("span", { class: "mono" }, x.mac)], ["Vendor", x.vendor], ["Name", hostName(x)], ["Its own name", x.hostname],
    ["IP", x.ip], ["Network", x.network || x.vlan], ["Where", where(x)], ["Connection", x.link],
    ["DHCP", x.reserved ? `reserved ${x.reserved.ip}` : x.dhcp || "–"], ["Lease ends", x.expire ? fmt.datetime(x.expire) : "–"],
    ["Internet", x.internet === false ? h("span", { class: "warn" }, "blocked") : "allowed"],
    ["First seen", fmt.datetime(x.first_seen)], ["Last seen", x.online ? "now" : fmt.datetime(x.last_seen)],
    ["Seen by", (x.seen_by || []).join(", ")],
  ]), h("h4", "History"), hist], { wide: true, actions: acts });
  const rows = await act(() => call("host_history", { mac: x.mac, limit: 200 }));
  if (rows) put(hist, table([
    { key: "ts", label: "Time", render: r => fmt.datetime(r.ts) }, { key: "kind", label: "Change", render: r => pill(r.kind, "dim") },
    { key: "old", label: "From", render: r => r.old ?? "" }, { key: "new", label: "To", render: r => r.new ?? "" },
  ], rows, { sort: "ts", desc: true, empty: "No changes recorded." }));
}
