// Network topology: the map, every link and how it was found, declared cables.
import { h, add, put, card, fmt, pill, table, btn, formDialog, dialog, json, confirm, toast } from "../ui.js";
import { call, isAdmin, act } from "../api.js";
import { go } from "../app.js";
import { topologySvg, legend } from "../topology.js";

export async function render(root, ctx) {
  const mapBox = h("div", { class: "topo" }), linksBox = h("div"), segBox = h("div");
  add(root, ctx.title("Network topology", h("div", { class: "row grow" }),
    isAdmin() ? btn("Declare a cable…", addLink, { icon: "plus" }) : null,
    isAdmin() ? btn("Find a link by probing…", probe, { icon: "search" }) : null),
  card("Physical map", [mapBox, h("div", { class: "legendbar" }, legend())], { flush: true }),
  h("div", { class: "grid g21" }, card("Links", linksBox, { flush: true }), card("Shared segments and hosts", segBox)));

  async function load() {
    const [t, devs] = await Promise.all([call("topology"), call("devices")]);
    put(mapBox, topologySvg(t, devs, { onNode: id => go(`device/${id}`) }));
    put(linksBox, table([
      { key: "a", label: "From", render: l => end(l.a), sort: l => l.a.label },
      { key: "b", label: "To", render: l => end(l.b), sort: l => l.b.label },
      { key: "speed", label: "Speed", render: l => fmt.speed(l.speed) },
      { key: "via", label: "Found by", render: l => pill(l.via === "manual" ? "declared" : l.via, l.via === "manual" ? "info" : l.trusted ? "ok" : "warn") },
      { key: "note", label: "Note", render: l => l.note || "" },
      { key: "x", label: "", sort: false, render: l => isAdmin() && l.via === "manual" ? btn("Remove", async () => {
        if (await confirm(`Remove the declared cable ${l.a.label} – ${l.b.label}?`, { danger: true, ok: "Remove" }))
          act(async () => { await call("link_remove", { device: l.a.id === "controller" ? "controller" : l.a.name, port: l.a.port }); load(); }, "remove");
      }, { small: true, kind: "danger" }) : "" },
    ], t.links, { sort: "a", empty: "No links found yet." }));
    put(segBox,
      t.segments.length ? h("div", { class: "stack" }, t.segments.map(sg => h("div", { class: "tile" },
        h("span", { class: "muted" }, `behind ${sg.at.label} (an unmanaged switch or bridge)`),
        h("b", sg.devices.join(", ") || "–"), sg.hosts ? h("span", { class: "muted" }, `${sg.hosts} other hosts`) : null))) : null,
      h("h4", "Hosts per port"),
      table([{ key: "at", label: "Where", render: x => x.at.label, sort: x => x.at.label }, { key: "count", label: "Hosts" }], t.hosts, { sort: "count", desc: true }),
      t.unplaced?.length ? [h("h4", "Not placed (no link found)"), json(t.unplaced)] : null,
      h("p", { class: "muted" }, `${t.declared} declared cable(s); the root is ${t.root || "?"}.`));
  }
  function end(e) {
    const name = e.id && e.id !== "controller" ? h("a", { href: `#/device/${e.id}` }, e.name) : h("b", e.name);
    return h("span", name, " ", h("span", { class: "muted" }, e.label.slice(e.name.length).trim()));
  }
  function addLink() {
    formDialog("Declare a cable", [
      { name: "a", label: "Device A", required: true, hint: "a device's name or MAC, or controller" },
      { name: "a_port", label: "Port on A", required: true, hint: "a port number, or the controller's interface" },
      { name: "b", label: "Device B", required: true }, { name: "b_port", label: "Port on B", required: true },
    ], async v => {
      const num = x => /^\d+$/.test(x) ? Number(x) : x;
      await call("link_add", { a: v.a, a_port: num(v.a_port), b: v.b, b_port: num(v.b_port) });
      toast("cable declared", "ok"); load();
    }, { intro: "For a cable UniCLI cannot find by itself (no LLDP, or between unmanaged ports)." });
  }
  function probe() {
    formDialog("Find a link by probing", [
      { name: "interface", label: "Controller interface", required: true, placeholder: "enp2s0" },
      { name: "target", label: "Address to ping", hint: "empty: the router" },
      { name: "dry_run", label: "Only show", type: "bool", value: true, hint: "unticked: declare the link it finds" },
    ], async v => { const r = await call("link_probe", v); dialog("Probe result", json(r), { wide: true }); load(); },
    { ok: "Probe", intro: "Sends a burst of pings from this interface and watches which switch port's counters move." });
  }
  await load();
  ctx.every(() => act(load), 60000);
}
