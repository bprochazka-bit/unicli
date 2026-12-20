// Alerts: open and past alerts, the rules that raise them, and where they are sent.
import { h, add, put, card, fmt, pill, table, btn, dl, formDialog, dialog, json, confirm, toast, searchBox } from "../ui.js";
import { call, isAdmin, act } from "../api.js";
import { shared } from "../app.js";

const KIND_PILL = { "device-offline": "bad", "rogue-dhcp": "bad", "dhcp-down": "bad", "backup-failed": "bad", "archive-failed": "bad",
  "config-drift": "warn", "host-moved": "warn", "new-host": "info", "camera-motion": "info", "firmware-available": "info", "device-online": "ok" };

export function picture(device, start, end) {
  const img = h("img", { alt: "picture from the recording", src: `/api/camera/picture?device=${encodeURIComponent(device)}&start=${start}&end=${end}` });
  img.addEventListener("error", () => img.replaceWith(h("div", { class: "ph" }, "no picture")));
  return img;
}

export async function render(root, ctx) {
  const all = ctx.args[0] === "all";
  let tbl;
  const box = h("div"), rulesBox = h("div"), notifyBox = h("div");
  add(root, ctx.title("Alerts", h("div", { class: "row grow" }),
    isAdmin() ? btn("Acknowledge all", async () => {
      if (await confirm("Acknowledge every open alert?")) act(async () => { await call("alert_ack", { all: true }); load(); });
    }) : null),
  h("div", { class: "tabs" }, h("a", { href: "#/alerts", class: all ? null : "on" }, "Open"), h("a", { href: "#/alerts/all", class: all ? "on" : null }, "All (history)")),
  card(null, [h("div", { class: "tablebar" }, searchBox("Filter…", t => tbl?.filter(t))), box], { flush: true }),
  h("div", { class: "grid g2" }, card("Rules", rulesBox, { flush: true }),
    card("Notifiers", notifyBox, { flush: true, tools: isAdmin() ? [btn("Add…", addNotifier, { small: true, icon: "plus" }),
      btn("Send a test", () => act(async () => { const r = await call("alert_test"); toast(`test sent: ${JSON.stringify(r)}`, "ok", 9000); }, "test"), { small: true })] : [] })));

  async function load() {
    let rows = await call("alerts", { all, limit: 1000 });
    if (!all) rows = rows.filter(a => !a.acked);
    const cols = [
      { key: "ts", label: "Time", render: a => h("span", { class: "nowrap" }, fmt.datetime(a.ts)) },
      { key: "kind", label: "Kind", render: a => pill(a.kind, KIND_PILL[a.kind] || "dim") },
      { key: "message", label: "Alert", render: a => h("span", a.message, a.label ? h("span", { class: "muted" }, ` (${a.label})`) : null) },
      { key: "mac", label: "About", render: a => a.mac ? h("a", { href: shared.devices.some(d => d.mac === a.mac) ? `#/device/${a.mac}` : `#/clients/${a.mac}` }, shared.devices.find(d => d.mac === a.mac)?.name || a.mac) : "–" },
      { key: "acked", label: "State", render: a => a.acked ? pill(`acknowledged ${fmt.ago(a.acked)}`, "dim") : pill("open", "warn") },
      { key: "x", label: "", sort: false, render: a => h("span", { class: "nowrap" }, a.kind === "camera-motion" && a.data?.camera && isAdmin() ? btn("Picture", () => {
        const end = a.data.end || a.data.start + 60;
        dialog(a.message, [picture(a.data.camera, a.data.start, end), h("p", h("a", { href: `#/cameras/${encodeURIComponent(a.data.camera)}` }, "Open the camera's recordings →"))], { wide: true });
      }, { small: true }) : null, " ", !a.acked && isAdmin() ? btn("Ack", () => act(async () => { await call("alert_ack", { ids: [a.id] }); load(); }), { small: true }) : null) },
    ];
    if (!tbl) { tbl = table(cols, rows, { sort: "ts", desc: true, empty: all ? "No alerts recorded." : "No open alerts." }); put(box, tbl); }
    else tbl.update(rows);
  }

  async function rules() {
    const cfg = await call("alert_config");
    put(rulesBox, table([
      { key: "kind", label: "Rule", render: r => h("div", h("b", r.kind), h("div", { class: "muted" }, cfg.kinds[r.kind] || "")) },
      { key: "enabled", label: "", render: r => r.enabled ? pill("on", "ok") : pill("off", "dim") },
      { key: "opts", label: "Options", render: r => h("span", { class: "muted" }, Object.entries(r).filter(([k]) => !["kind", "enabled"].includes(k))
        .map(([k, v]) => `${k}: ${v === null ? "–" : Array.isArray(v) ? v.join(",") : v}`).join(" · ")) },
      { key: "x", label: "", sort: false, render: r => isAdmin() ? btn("Change", () => ruleForm(r), { small: true }) : "" },
    ], Object.entries(cfg.rules).map(([kind, v]) => ({ kind, ...v }))));
    put(notifyBox, table([
      { key: "index", label: "#" }, { key: "type", label: "Type" }, { key: "describe", label: "Sends to" },
      { key: "x", label: "", sort: false, render: n => isAdmin() ? [btn("Show address", () => act(async () => {
        const full = (await call("alert_config", { show: true })).notify.find(x => x.index === n.index);
        dialog(`Notifier ${n.index}`, dl([["Type", full.type], ["Address", h("span", { class: "mono" }, full.target)], ["Subscribe", full.subscribe || "–"]]));
      }), { small: true }), " ", btn("Remove", async () => {
        if (await confirm(`Stop sending alerts to ${n.describe}?`, { danger: true })) act(async () => { await call("alert_notify_remove", { index: n.index }); rules(); });
      }, { small: true, kind: "danger" })] : "" },
    ], cfg.notify, { empty: "Alerts are only listed here: add a notifier to get them on a phone or elsewhere." }));
  }

  function ruleForm(r) {
    const fields = [{ name: "enabled", label: "Enabled", type: "bool", value: r.enabled }];
    for (const [k, v] of Object.entries(r)) {
      if (["kind", "enabled"].includes(k)) continue;
      if (typeof v === "boolean") fields.push({ name: k, label: k, type: "bool", value: v });
      else if (typeof v === "number") fields.push({ name: k, label: k, type: "number", value: v });
      else if (k === "networks" || k === "nets") fields.push({ name: "nets", label: "networks", type: "list", value: v || [], hint: "VLAN ids (0: untagged); empty: all" });
    }
    formDialog(`Rule ${r.kind}`, fields, async v => {
      if ("nets" in v || fields.some(f => f.name === "nets")) v.nets = (v.nets || []).map(Number);
      await call("alert_rule", { kind: r.kind, ...v });
      toast("saved", "ok"); rules();
    });
  }

  function addNotifier() {
    formDialog("Add a notifier", [
      { name: "type", label: "Type", type: "select", options: [["webhook", "webhook / ntfy (an http(s) URL)"], ["command", "command (root only)"]] },
      { name: "target", label: "URL or command", required: true, hint: "e.g. https://ntfy.sh/your-topic (ntfy gets titles, priorities and pictures)" },
      { name: "format", label: "Format", type: "select", options: ["json", "text"] },
    ], async v => { await call("alert_notify_add", v); toast("added", "ok"); rules(); });
  }

  await load();
  if (isAdmin()) await act(rules, "rules");
  else { put(rulesBox, h("div", { class: "empty" }, "Admins only.")); put(notifyBox, h("div", { class: "empty" }, "Admins only.")); }
  ctx.every(() => act(load), 15000);
}
