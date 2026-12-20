// Switch templates: one configuration for many switches.
import { h, add, put, card, table, btn, formDialog, dialog, json, confirm, toast } from "../ui.js";
import { call, isAdmin, act } from "../api.js";
import { shared } from "../app.js";

export async function render(root, ctx) {
  const box = h("div");
  add(root, ctx.title("Switch templates", h("div", { class: "row grow" }),
    isAdmin() ? btn("Save a switch as a template…", () => formDialog("New template from a switch", [
      { name: "name", label: "Template name", required: true },
      { name: "device", label: "Switch", type: "select", options: shared.devices.filter(d => d.role === "switch" && d.state === "adopted").map(d => [d.mac, d.name]) },
      { name: "description", label: "Description" }, { name: "name_pattern", label: "Name pattern", hint: "names for switches it is applied to, e.g. edge-{n}" },
    ], v => call("template_save", v).then(() => { toast("saved", "ok"); load(); })), { icon: "plus", kind: "primary" }) : null,
    isAdmin() ? btn("New (JSON)…", () => edit("", {}), { icon: "plus" }) : null),
  card(null, box, { flush: true }));

  async function load() {
    if (!isAdmin()) { put(box, h("div", { class: "empty" }, "Templates hold configurations (and secrets): admins only.")); return; }
    const t = await call("templates");
    put(box, table([
      { key: "name", label: "Template", render: x => h("b", x.name) },
      { key: "description", label: "Description", render: x => x.description || "–" },
      { key: "model", label: "For", render: x => x.model || x.driver || "–" },
      { key: "x", label: "", sort: false, render: x => [btn("Apply…", () => apply(x.name), { small: true, kind: "primary" }), " ",
        btn("Edit", async () => edit(x.name, await call("template_get", { name: x.name })), { small: true }), " ",
        btn("Remove", async () => { if (await confirm(`Remove template ${x.name}?`, { danger: true })) act(async () => { await call("template_remove", { name: x.name }); load(); }); }, { small: true, kind: "danger" })] },
    ], Object.entries(t).map(([name, v]) => ({ name, ...(typeof v === "object" ? v : { description: String(v) }) })),
    { empty: "No templates. Configure one switch the way you want, then save it as a template." }));
  }
  function edit(name, tpl) {
    formDialog(name ? `Template ${name}` : "New template", [
      { name: "name", label: "Name", value: name, required: true },
      { name: "template", label: "Template", type: "json", value: tpl, big: true, required: true },
    ], v => call("template_set", v).then(() => { toast("saved", "ok"); load(); }), { wide: true });
  }
  function apply(name) {
    formDialog(`Apply ${name}`, [
      { name: "device", label: "Switch", type: "select", options: shared.devices.filter(d => d.role === "switch" && d.state === "adopted").map(d => [d.mac, d.name]) },
      { name: "dry_run", label: "Only show what changes", type: "bool", value: true },
    ], async v => dialog(v.dry_run ? "What would change" : "Applied", json(await call("template_apply", { name, ...v })), { wide: true }), { ok: "Apply" });
  }
  await load();
}
