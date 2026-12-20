// Event log: what the controller and the devices did.
import { h, add, put, card, fmt, pill, table, searchBox } from "../ui.js";
import { call, act } from "../api.js";
import { shared } from "../app.js";

export async function render(root, ctx) {
  let device = ctx.args[0] || "", limit = 500, tbl;
  const sel = h("select", { onchange: e => { device = e.target.value; load(); } }, h("option", { value: "" }, "every device"),
    shared.devices.map(d => h("option", { value: d.mac }, d.name)));
  sel.value = device;
  const lim = h("select", { onchange: e => { limit = Number(e.target.value); load(); } }, [200, 500, 2000, 10000].map(n => h("option", { value: n }, `last ${n}`)));
  lim.value = String(limit);
  const box = h("div"), count = h("span", { class: "badge dim" });
  add(root, ctx.title("Event log", count), card(null, [h("div", { class: "tablebar" }, searchBox("Filter…", t => tbl?.filter(t)), sel, lim), box], { flush: true }));
  async function load() {
    const rows = await call("events", { limit, device: device || null });
    const cols = [
      { key: "ts", label: "Time", render: e => h("span", { class: "nowrap" }, fmt.datetime(e.ts)) },
      { key: "mac", label: "Device", render: e => e.mac ? h("a", { href: `#/device/${e.mac}` }, shared.devices.find(d => d.mac === e.mac)?.name || e.mac) : h("span", { class: "muted" }, "controller") },
      { key: "kind", label: "Type", render: e => pill(e.kind, /fail|error|offline|lost|refused/.test(e.kind) ? "bad" : /online|adopt|provision|done/.test(e.kind) ? "ok" : "info") },
      { key: "message", label: "Description" },
    ];
    if (!tbl) { tbl = table(cols, rows, { sort: "ts", desc: true, count, empty: "No events.", search: e => `${e.kind} ${e.message} ${shared.devices.find(d => d.mac === e.mac)?.name || ""}` }); put(box, tbl); }
    else tbl.update(rows);
  }
  await load();
  ctx.every(() => act(load), 15000);
}
