// DHCP: who serves each site network, reservations, leases, the servers' log, probing for others, taking over.
import { h, add, put, card, fmt, pill, table, btn, formDialog, dialog, json, confirm, toast, searchBox } from "../ui.js";
import { call, isAdmin, act } from "../api.js";

const vname = vid => vid === "0" ? "untagged" : `VLAN ${vid}`;

export async function render(root, ctx) {
  const tab = ["servers", "leases", "log"].includes(ctx.args[0]) ? ctx.args[0] : "servers";
  add(root, ctx.title("DHCP", h("div", { class: "row grow" }),
    isAdmin() ? btn("Probe for DHCP servers…", probe, { icon: "search" }) : null),
  h("div", { class: "tabs" }, [["servers", "Servers & reservations"], ["leases", "Leases"], ["log", "Log"]].map(([id, l]) =>
    h("a", { href: `#/dhcp/${id}`, class: id === tab ? "on" : null }, l))));
  const box = h("div", { class: "stack" });
  add(root, box);

  async function servers() {
    const r = await call("dhcp");
    put(box, Object.entries(r.networks).map(([vid, n]) => card(`${vname(vid)}: ${n.name}`, [
      n.warnings?.length ? n.warnings.map(w => h("div", { class: "warn" }, `⚠ ${w}`)) : null,
      h("p", { class: "muted" }, n.dhcp ? `Range ${n.dhcp.start} – ${n.dhcp.end}` : "DHCP off for this network"),
      table([
        { key: "device_name", label: "Server", render: x => h("a", { href: `#/device/${x.device}` }, x.device_name) },
        { key: "backend", label: "Backend" }, { key: "interface", label: "Interface" },
        { key: "range", label: "Range", render: x => x.start ? `${x.start} – ${x.end}` : "–" },
        { key: "fixed", label: "Fixed", render: x => String(x.fixed ?? 0) },
        { key: "state", label: "State", render: x => [x.active ? pill("serving", "ok") : pill("not serving", "bad"), " ",
          x.ours ? pill("UniCLI's", "info") : pill("not UniCLI's", "warn"), x.why ? h("span", { class: "muted" }, ` ${x.why}`) : null] },
      ], n.servers, { empty: "No DHCP server serves this network." }),
      h("h4", "Reservations"),
      table([
        { key: "mac", label: "MAC", render: x => h("a", { href: `#/clients/${x.mac}`, class: "mono" }, x.mac) },
        { key: "ip", label: "Address", render: x => h("span", { class: "mono" }, x.ip) },
        { key: "name", label: "Name", render: x => x.name || "–" },
        { key: "internet", label: "", render: x => x.internet === false ? pill("no internet", "warn") : "" },
        { key: "x", label: "", sort: false, render: x => isAdmin() ? btn("Remove", async () => {
          if (await confirm(`Remove the reservation of ${x.mac} (${x.ip})?`, { danger: true, ok: "Remove" }))
            act(async () => { await call("dhcp_unreserve", { vlan: vid, mac: x.mac }); toast("removed", "ok"); servers(); }, "unreserve");
        }, { small: true, kind: "danger" }) : "" },
      ], n.reservations || [], { empty: "No reservations." }),
    ], { tools: isAdmin() ? [
      btn("Reserve…", () => formDialog(`${vname(vid)}: reserve an address`, [
        { name: "mac", label: "MAC", required: true }, { name: "ip", label: "Address", required: true }, { name: "name", label: "Name" }],
      v => call("dhcp_reserve", { vlan: vid, ...v }).then(() => { toast("reserved", "ok"); servers(); })), { small: true, icon: "plus" }),
      btn("Take over…", () => formDialog(`${vname(vid)}: UniCLI manages its DHCP`, [
        { name: "router", label: "Router", hint: "empty: the site's router" }, { name: "dry_run", label: "Only show the plan", type: "bool", value: true }],
      async v => dialog("Take-over", json(await call("dhcp_takeover", { vlan: vid, ...v })), { wide: true }),
      { intro: "UniCLI takes the router's existing DHCP range for this network into its own configuration (back up the router first)." }), { small: true }),
    ] : [] })), r.other?.length ? card("Other DHCP servers", json(r.other)) : null);
  }

  async function leases() {
    const rows = await call("dhcp_leases");
    let tbl;
    put(box, card(null, [h("div", { class: "tablebar" }, searchBox("Filter…", t => tbl.filter(t))), tbl = table([
      { key: "ip", label: "Address", render: x => h("span", { class: "mono" }, x.ip), sort: x => x.ip.split(".").map(p => p.padStart(3, "0")).join(".") },
      { key: "mac", label: "MAC", render: x => h("a", { href: `#/clients/${x.mac}`, class: "mono" }, x.mac) },
      { key: "hostname", label: "Host name", render: x => x.hostname || "–" },
      { key: "network", label: "Network" }, { key: "where", label: "Where", render: x => x.where || "–" },
      { key: "fixed", label: "Kind", render: x => x.fixed ? pill("fixed", "info") : pill("dynamic", "dim") },
      { key: "active", label: "", render: x => x.active ? pill("active", "ok") : pill("expired", "dim") },
      { key: "expire", label: "Ends", render: x => x.expire ? fmt.datetime(x.expire) : "never" },
      { key: "server", label: "Server", render: x => `${x.server} (${x.backend})` },
    ], rows, { sort: "ip", empty: "No leases." })], { flush: true }));
  }

  async function log() {
    let q = "";
    const out = h("div");
    const go = async () => {
      const rows = await call("dhcp_log", { query: q || null, limit: 500 });
      put(out, table([
        { key: "ts", label: "Time", render: x => h("span", { class: "nowrap" }, fmt.datetime(x.ts)) },
        { key: "event", label: "Event", render: x => pill(x.event, x.event === "ack" ? "ok" : x.event === "nak" ? "bad" : "dim") },
        { key: "ip", label: "Address", render: x => x.ip || "–" },
        { key: "mac", label: "MAC", render: x => h("span", { class: "mono" }, x.mac || "–") },
        { key: "hostname", label: "Host name", render: x => x.hostname || "" },
        { key: "interface", label: "Interface" }, { key: "server", label: "Server", render: x => `${x.server} ${x.backend}` },
        { key: "detail", label: "Detail", render: x => x.detail || "" },
      ], rows, { sort: "ts", desc: true, empty: "Nothing logged." }));
    };
    const input = h("input", { type: "search", placeholder: "MAC, address or name (empty: everything)" });
    input.addEventListener("keydown", e => { if (e.key === "Enter") { q = input.value.trim(); act(go); } });
    put(box, card("The DHCP servers' log", [h("div", { class: "tablebar" }, input, btn("Search", () => { q = input.value.trim(); act(go); }, { small: true })), out], { flush: true }));
    await go();
  }

  function probe() {
    formDialog("Probe for DHCP servers", [
      { name: "network", label: "Site network", hint: "a VLAN id, 0, or empty for all probed ones" },
      { name: "interface", label: "Interface", hint: "empty: the configured one" },
      { name: "timeout", label: "Wait (s)", type: "number", value: 5 },
    ], async v => {
      if (v.network !== undefined && /^\d+$/.test(v.network)) v.network = Number(v.network);
      dialog("DHCP servers that answered", json(await call("dhcp_probe", v)), { wide: true });
    }, { ok: "Probe", intro: "Sends a DHCP discover (no lease is taken) and lists every server that answers." });
  }

  await { servers, leases, log }[tab]();
  if (tab === "servers") ctx.every(() => act(servers), 30000);
}
