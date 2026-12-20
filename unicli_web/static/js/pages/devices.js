// Devices: everything UniCLI knows, discovery and adoption.
import { h, add, put, clear, card, fmt, pill, table, btn, searchBox, formDialog, dialog, toast, icon } from "../ui.js";
import { call, isAdmin, act } from "../api.js";
import { go } from "../app.js";

export function stateCell(d) {
  if (d.state !== "adopted") return pill(d.state, "info");
  if (!d.online) return pill("offline", "bad");
  if (d.provision_error) return pill("error", "bad");
  if (d.in_sync === false || d.pending_commands) return pill("syncing", "warn");
  return pill("online", "ok");
}

export function adoptDialog(target, drivers, after) {
  return formDialog(`Adopt ${target || "a device"}`, [
    { name: "device", label: "Device", value: target || "", required: true, hint: "MAC, IP address or name (a router: its address)" },
    { name: "driver", label: "Driver", type: "select", options: [["", "(found by discovery)"], ...drivers.map(d => [d.name, d.title || d.name])] },
    { name: "username", label: "Its login", hint: "only if it is not at factory defaults" },
    { name: "password", label: "Its password", type: "password" },
    { name: "template", label: "Template", hint: "a switch template to apply (optional)" },
  ], async v => {
    const r = await call("adopt", v);
    toast(`adopted ${r.mac || v.device}${r.note ? ": " + r.note : ""}`, "ok", 9000);
    after?.();
  }, { ok: "Adopt" });
}

export async function render(root, ctx) {
  const count = h("span", { class: "badge dim" });
  const box = h("div");
  let tbl;
  const drivers = await call("drivers");
  const head = ctx.title("Devices", count,
    h("div", { class: "row grow" }),
    isAdmin() ? btn("Discover", discover, { icon: "search" }) : null,
    isAdmin() ? btn("Adopt…", () => adoptDialog("", drivers, load), { icon: "plus", kind: "primary" }) : null);
  add(root, head, card(null, [h("div", { class: "tablebar" }, searchBox("Filter…", t => tbl.filter(t))), box], { flush: true }),
    card("Drivers", table([
      { key: "title", label: "Driver", render: d => h("span", h("b", d.title || d.name), h("span", { class: "muted" }, ` (${d.name})`)) },
      { key: "role", label: "Role" },
      { key: "discovering", label: "Discovery", render: d => d.discovering ? pill("on", "ok") : pill("off", "dim") },
      { key: "capabilities", label: "Can", render: d => d.capabilities.join(", ") },
    ], drivers), { flush: true }));

  async function load() {
    const devs = await call("devices");
    const rows = devs.map(d => ({ ...d, model_: d.model_display || d.model }));
    if (!tbl) {
      tbl = table([
        { key: "name", label: "Name", render: d => h("a", { href: `#/device/${d.mac}` }, h("b", d.name || d.mac)) },
        { key: "state", label: "Status", render: stateCell, sort: d => d.state !== "adopted" ? 3 : !d.online ? 0 : d.provision_error ? 1 : 2 },
        { key: "model_", label: "Model" },
        { key: "driver", label: "Driver" },
        { key: "ip", label: "IP", render: d => h("span", { class: "mono" }, d.ip || "–"), sort: d => (d.ip || "").split(".").map(x => x.padStart(3, "0")).join(".") },
        { key: "mac", label: "MAC", render: d => h("span", { class: "mono" }, d.mac) },
        { key: "version", label: "Firmware", render: d => h("span", { class: "mono" }, d.version || "–") },
        { key: "uptime", label: "Uptime", render: d => fmt.dur(d.uptime) },
        { key: "last_seen", label: "Last seen", render: d => fmt.ago(d.last_seen) },
      ], rows, { onRow: d => go(`device/${d.mac}`), sort: "name", count, empty: "No devices yet: discover them, or adopt one by address." });
      put(box, tbl);
    } else tbl.update(rows);
  }

  async function discover() {
    const t = toast("Discovering (a few seconds)…", "info", 20000);
    const found = await act(() => call("discover", { timeout: 4 }), "discover");
    t.remove();
    if (!found) return;
    const d = dialog(`Discovery: ${found.length} answered`, table([
      { key: "name", label: "Name", render: x => x.name || x.hostname || "–" },
      { key: "model", label: "Model", render: x => x.model_display || x.model || "–" },
      { key: "ip", label: "IP", render: x => h("span", { class: "mono" }, x.ip || "–") },
      { key: "mac", label: "MAC", render: x => h("span", { class: "mono" }, x.mac) },
      { key: "driver", label: "Driver" },
      { key: "state", label: "State", render: x => pill(x.state || "new", x.state === "adopted" ? "ok" : "info") },
      { key: "go", label: "", sort: false, render: x => x.state === "adopted" ? "" :
        btn("Adopt", () => { d.close(); adoptDialog(x.mac, drivers, load); }, { small: true, kind: "primary" }) },
    ], found, { empty: "Nothing answered." }), { wide: true });
    load();
  }

  await load();
  ctx.every(() => act(load), 10000);
}
