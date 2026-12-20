// Dashboard: the state of the whole network at a glance.
import { h, add, put, clear, card, icon, fmt, bar, table, pill, sparkline, lineChart, rates, btn } from "../ui.js";
import { call, isAdmin, act } from "../api.js";
import { shared, go } from "../app.js";
import { topologySvg, legend } from "../topology.js";

function kpi(label, ic) {
  const value = h("div", { class: "value" }), sub = h("div", { class: "sub" }), foot = h("div", { class: "foot" }), spark = h("div", { class: "spark" });
  const el = h("section", { class: "card kpi" }, h("div", { class: "label" }, icon(ic), label), value, sub, foot, spark);
  return { el, value, sub, foot, spark };
}

// The router's internet port (its WAN), else all its ports together.
function wanSeries(st, ports) {
  const wan = ports.find(p => /\bwan\b/i.test(p.name || ""));
  const rows = st.ports.filter(p => !wan || p.port === wan.port);
  const byTs = {};
  for (const r of rows) {
    const t = Math.round(r.ts);
    const b = byTs[t] ||= { ts: r.ts, rx_bytes: 0, tx_bytes: 0 };
    b.rx_bytes += r.rx_bytes || 0; b.tx_bytes += r.tx_bytes || 0;
  }
  const [rx, tx] = rates(Object.values(byTs).sort((a, b) => a.ts - b.ts));
  return { wan, rx, tx };
}

export async function render(root, ctx) {
  const k = { dev: kpi("Network devices", "devices"), cli: kpi("Clients online", "clients"),
    wan: kpi("Internet traffic", "pulse"), al: kpi("Alerts & service", "shield") };
  const topoBox = h("div", { class: "topo" }), trafficBox = h("div"), linkBars = h("div", { class: "bars" }), netTiles = h("div", { class: "tiles" });
  const evBox = h("div"), alBox = h("div");
  add(root, 
    h("div", { class: "grid g4" }, k.dev.el, k.cli.el, k.wan.el, k.al.el),
    h("div", { class: "grid g21" },
      card("Network topology", [topoBox, h("div", { class: "legendbar" }, legend())], { flush: true, tools: [btn("Open", () => go("topology"), { small: true })] }),
      h("div", { class: "stack" },
        card("Internet traffic (last hour)", trafficBox),
        card("Clients by connection", linkBars),
        card("Site networks", netTiles))),
    h("div", { class: "grid g21" },
      card("Recent events", evBox, { flush: true, tools: [btn("All events", () => go("events"), { small: true })] }),
      card("Open alerts", alBox, { flush: true, tools: [btn("All alerts", () => go("alerts"), { small: true })] })));

  let router = null;
  async function fast() {
    const [devs, hostsR, alerts, events, st] = await Promise.all([call("devices"), call("hosts", { max_age: 86400, leases: false }),
      call("alerts", { limit: 200 }), call("events", { limit: 12 }), call("status")]);
    shared.devices = devs;
    const adopted = devs.filter(d => d.state === "adopted"), online = adopted.filter(d => d.online);
    const pending = devs.filter(d => d.state !== "adopted").length;
    const errors = adopted.filter(d => d.provision_error || d.in_sync === false).length;
    k.dev.value.textContent = `${online.length} / ${adopted.length} online`;
    put(k.dev.sub, adopted.length - online.length ? pill(`${adopted.length - online.length} offline`, "bad") : pill("all online", "ok"), " ",
      errors ? pill(`${errors} not in sync`, "warn") : null, " ", pending ? pill(`${pending} not adopted`, "info") : null);
    put(k.dev.foot, bar(adopted.length ? online.length / adopted.length * 100 : 0, "green"),
      h("span", { class: "nowrap" }, `${st.pending_commands} queued`));
    k.dev.foot.firstChild.style.flex = "1";

    const hosts = hostsR.hosts.filter(x => !x.managed);
    const on = hosts.filter(x => x.online);
    const wifi = on.filter(x => x.link === "wifi"), wired = on.filter(x => x.link === "wired");
    k.cli.value.textContent = fmt.num(on.length);
    k.cli.sub.textContent = `${wired.length} wired · ${wifi.length} Wi-Fi · ${on.length - wired.length - wifi.length} elsewhere`;
    put(k.cli.foot, h("span", `${hosts.length} seen in 24 h`), h("a", { href: "#/clients" }, "All clients →"));
    const bands = { "2g": "Wi-Fi 2.4 GHz", "5g": "Wi-Fi 5 GHz", "6g": "Wi-Fi 6 GHz" };
    const groups = [["Wired", wired.length], ...Object.entries(bands).map(([b, l]) => [l, wifi.filter(x => x.band === b).length]),
      ["Other / behind unmanaged", on.length - wired.length - wifi.length]].filter(g => g[1] || g[0] === "Wired");
    put(linkBars, groups.map(([l, n]) => [h("span", l), bar(on.length ? n / on.length * 100 : 0), h("b", { class: "right" }, String(n))]));
    const nets = {};
    for (const x of on) { const key = x.network || (x.vlan === "0" ? "untagged" : `VLAN ${x.vlan ?? "?"}`); nets[key] = (nets[key] || 0) + 1; }
    put(netTiles, Object.entries(nets).sort((a, b) => b[1] - a[1]).map(([n, c]) =>
      h("div", { class: "tile" }, h("span", { class: "muted" }, n), h("b", `${c} online`))));
    if (!Object.keys(nets).length) add(netTiles, h("div", { class: "muted" }, "No clients online."));

    const open = alerts.filter(a => !a.acked);
    k.al.value.textContent = open.length ? `${open.length} open` : "No open alerts";
    put(k.al.sub, `service up ${fmt.dur(st.uptime)} · ${st.mode} · ${st.drivers.length} drivers`);
    put(k.al.foot, h("span", open.length ? `latest ${fmt.ago(open[0].ts)}` : "all quiet"),
      h("span", st.discovery ? "discovery on" : "discovery off"));

    put(evBox, table([
      { key: "ts", label: "Time", render: e => h("span", { class: "nowrap" }, fmt.time(e.ts)) },
      { key: "mac", label: "Device", render: e => e.mac ? h("a", { href: `#/device/${e.mac}` }, shared.devices.find(d => d.mac === e.mac)?.name || e.mac) : "controller" },
      { key: "kind", label: "Type", render: e => pill(e.kind, e.kind.match(/fail|error|offline|lost/) ? "bad" : e.kind.match(/online|adopt|done|ok/) ? "ok" : "info") },
      { key: "message", label: "Description" },
    ], events, { sort: "ts", desc: true, empty: "No events." }));
    put(alBox, open.length ? table([
      { key: "ts", label: "Time", render: a => h("span", { class: "nowrap" }, fmt.time(a.ts)) },
      { key: "message", label: "Alert" },
      { key: "ack", label: "", sort: false, render: a => isAdmin() ? btn("Ack", () => act(async () => { await call("alert_ack", { ids: [a.id] }); fast(); }), { small: true }) : "" },
    ], open.slice(0, 8), { sort: "ts", desc: true }) : h("div", { class: "empty" }, "No open alerts."));
    return devs;
  }

  async function topo(devs) {
    const t = await call("topology");
    router = devs.find(d => d.name === t.root && d.role === "router") || devs.find(d => d.role === "router");
    put(topoBox, topologySvg(t, devs, { onNode: id => go(`device/${id}`), fit: true }));
  }

  async function traffic() {
    if (!router) { put(trafficBox, h("div", { class: "muted" }, "No router adopted.")); k.wan.value.textContent = "–"; return; }
    const [st, ports] = await Promise.all([call("stats", { device: router.mac, since: 3600 }), call("ports", { device: router.mac })]);
    const { wan, rx, tx } = wanSeries(st, ports);
    k.wan.value.textContent = rx.length ? `↓ ${fmt.bps(rx.at(-1)[1])}` : "–";
    k.wan.sub.textContent = tx.length ? `↑ ${fmt.bps(tx.at(-1)[1])}` : "";
    put(k.wan.foot, h("span", `${router.name} ${wan ? wan.name : "(all ports)"}`),
      h("span", rx.length ? `peak ↓ ${fmt.bps(Math.max(...rx.map(p => p[1])))}` : ""));
    put(k.wan.spark, sparkline(rx.slice(-30).map(p => p[1])));
    put(trafficBox, lineChart([{ name: "download", points: rx }, { name: "upload", points: tx }],
      { yFmt: fmt.bps, height: 200, legend: true }));
  }

  const devs = await fast();
  await act(() => topo(devs), "topology");
  await act(traffic, "traffic");
  ctx.every(() => act(fast), 15000);
  ctx.every(() => act(async () => { await topo(shared.devices); await traffic(); }), 60000);
}
