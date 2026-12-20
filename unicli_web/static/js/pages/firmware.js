// Firmware (is newer out? upgrade, the image cache) and configuration drift.
import { h, add, put, card, fmt, pill, table, btn, dl, formDialog, dialog, json, confirm, toast } from "../ui.js";
import { call, change, isAdmin, act } from "../api.js";
import { shared } from "../app.js";

export async function render(root, ctx) {
  const fwBox = h("div"), cacheBox = h("div"), driftBox = h("div"), cfgBox = h("span", { class: "muted" });
  add(root, ctx.title("Firmware & drift", h("div", { class: "row grow" }),
    btn("Look for new firmware", () => act(async () => { const t = toast("checking online…", "info", 60000); await call("firmware_check", { fresh: true }).finally(() => t.remove()); load(); }, "check"), { icon: "refresh" }),
    isAdmin() ? btn("Check drift now", () => act(async () => { const r = await call("drift", {}); dialog("Drift check", json(r), { wide: true }); load(); }, "drift")) : null),
  card("Firmware", [fwBox], { flush: true, tools: [cfgBox] }),
  h("div", { class: "grid g2" }, card("Configuration drift", driftBox, { flush: true }), card("Image cache (on the controller)", cacheBox, { flush: true })));

  async function load() {
    const [st, drift] = await Promise.all([call("firmware_status"), call("drift_status")]);
    put(cfgBox, `checked ${st.time ? fmt.ago(st.time) : "never"}`);
    put(fwBox, table([
      { key: "name", label: "Device", render: x => h("a", { href: `#/device/${x.mac}` }, x.name) },
      { key: "model", label: "Model" }, { key: "current", label: "Running", render: x => h("span", { class: "mono" }, x.current || "–") },
      { key: "latest", label: "Latest", render: x => h("span", { class: "mono" }, x.latest || "–") },
      { key: "available", label: "", render: x => x.available ? pill("update available", "warn") : x.latest ? pill("up to date", "ok") : pill("unknown", "dim") },
      { key: "note", label: "Note", render: x => x.note || "" },
      { key: "u", label: "", sort: false, render: x => isAdmin() && x.available ? btn("Upgrade", async () => {
        if (await confirm(`Upgrade ${x.name} from ${x.current} to ${x.latest}? It restarts.`, { danger: true, ok: "Upgrade" }))
          act(() => change("upgrade", { device: x.mac }, `upgrade ${x.name}`, { timeout: 900 }), "upgrade");
      }, { small: true, kind: "primary" }) : "" },
    ], st.devices, { sort: "name" }));
    put(driftBox, table([
      { key: "name", label: "Device", render: x => h("a", { href: `#/device/${x.mac}` }, x.name) },
      { key: "items", label: "Drift", render: x => x.items.length ? h("span", { class: "warn" }, x.items.join("; ")) : pill("matches", "ok") },
      { key: "since", label: "Since", render: x => x.since ? fmt.datetime(x.since) : "" },
      { key: "f", label: "", sort: false, render: x => isAdmin() && x.items.length ? btn("Put it back", async () => {
        if (await confirm(`Push UniCLI's configuration to ${x.name} again?`)) act(async () => { dialog("Fix", json(await call("drift", { device: x.mac, fix: true }))); load(); });
      }, { small: true }) : "" },
    ], Object.entries(drift.devices).map(([mac, v]) => ({ mac, name: shared.devices.find(d => d.mac === mac)?.name || mac, ...v })), { sort: "name" }));
    if (isAdmin()) {
      const cache = await call("firmware_cache");
      put(cacheBox, table([
        { key: "name", label: "Image", render: x => h("span", { class: "mono" }, x.name) }, { key: "size", label: "Size", render: x => fmt.bytes(x.size) },
        { key: "at", label: "Fetched", render: x => fmt.datetime(x.at) }, { key: "used", label: "Last used", render: x => x.used ? fmt.ago(x.used) : "never" },
      ], cache, { empty: "No images cached." }), h("div", { class: "pad row" },
        btn("Settings…", () => formDialog("Firmware settings", [
          { name: "fetch", label: "Who downloads images", type: "select", options: [["controller", "the controller (then serves them)"], ["device", "each device itself"]] },
          { name: "keep", label: "Images kept", type: "number" }], v => call("firmware_config", v).then(() => toast("saved", "ok"))), { small: true }),
        btn("Fetch an image…", () => formDialog("Fetch a firmware image", [{ name: "url", label: "URL", required: true }, { name: "sha256", label: "SHA-256" }],
          v => call("firmware_fetch", v).then(r => { dialog("Fetched", json(r)); load(); })), { small: true })));
    }
  }
  await load();
}
