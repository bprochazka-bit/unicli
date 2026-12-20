// Every API call the CLI can make, as a form: built from the service's own method signatures.
import { h, add, put, card, table, btn, json, searchBox, pill, toast } from "../ui.js";
import { call, methods, isAdmin, act } from "../api.js";
import { formFields } from "../ui.js";
import { go } from "../app.js";

function fieldFor(p) {
  const t = p.type.replace(/\s/g, "");
  const opt = t.includes("None") || !p.required;
  const base = { name: p.name, label: p.name, required: p.required };
  const hintDefault = p.keep ? "empty: keep the current value" : p.default !== undefined && p.default !== null ? `default ${JSON.stringify(p.default)}` : null;
  if (p.any) return { ...base, name: "__more", label: "other settings", type: "json", hint: "a JSON object of further keyword arguments" };
  if (/^bool/.test(t)) return t.includes("None") || p.keep ? { ...base, type: "tri", hint: hintDefault } : { ...base, type: "bool", value: p.default };
  if (/^(int|float)(\|None)?$/.test(t)) return { ...base, type: "number", value: p.default ?? undefined, hint: hintDefault, step: t.startsWith("float") ? "any" : null };
  if (/^(list|dict)|Any/.test(t)) return { ...base, type: "json", value: p.default ?? undefined, hint: hintDefault || "JSON" };
  return { ...base, type: /pass|secret|token|psk/i.test(p.name) ? "password" : "text", value: typeof p.default === "string" ? p.default : undefined,
    hint: [t && !opt ? null : null, hintDefault, t.includes("int") && t.includes("str") ? "a number or a name" : null].filter(Boolean).join("; ") || null };
}

function coerce(p, v) {
  const t = p.type.replace(/\s/g, "");
  if (typeof v === "string" && /int/.test(t) && /^-?\d+$/.test(v)) return Number(v);
  return v;
}

export async function render(root, ctx) {
  const all = await methods();
  const list = isAdmin() ? all : all.filter(m => m.readonly);
  const sel = ctx.args[0] ? list.find(m => m.name === ctx.args[0]) : null;
  add(root, ctx.title("All actions (API)", h("span", { class: "badge dim" }, String(list.length))));
  if (!sel) {
    let tbl;
    add(root, h("p", { class: "muted" }, "Everything the unicli command line can do goes through these calls; the other pages cover the common ones. Changes are logged."),
      card(null, [h("div", { class: "tablebar" }, searchBox("Find an action…", t => tbl.filter(t))), tbl = table([
        { key: "name", label: "Action", render: m => h("b", { class: "mono" }, m.name) },
        { key: "readonly", label: "", render: m => m.readonly ? pill("read", "dim") : pill("change", "warn") },
        { key: "doc", label: "What it does", render: m => h("span", { class: "muted" }, (m.doc.split("\n\n")[0] || "").replace(/\n/g, " ").slice(0, 180)) },
        { key: "params", label: "Parameters", render: m => h("span", { class: "mono muted" }, m.params.map(p => p.required ? p.name : `[${p.name}]`).join(" ")) },
      ], list, { onRow: m => go(`actions/${m.name}`), sort: "name", search: m => `${m.name} ${m.doc}` })], { flush: true }));
    return;
  }
  const fields = sel.params.map(fieldFor);
  const form = formFields(fields);
  const out = h("div");
  const run = async () => {
    let v;
    try { v = form.values(); } catch (e) { toast(e.message, "bad"); return; }
    const params = {};
    for (const p of sel.params) {
      const key = p.any ? "__more" : p.name;
      if (v[key] === undefined) continue;
      if (p.any) Object.assign(params, v[key]); else params[p.name] = coerce(p, v[key]);
    }
    const t0 = performance.now();
    put(out, h("div", { class: "muted" }, "running…"));
    const r = await act(() => call(sel.name, params), sel.name);
    if (r !== undefined) put(out, h("div", { class: "muted" }, `${sel.name} returned in ${Math.round(performance.now() - t0)} ms`), json(r));
    else put(out, null);
  };
  add(root, h("div", { class: "row" }, btn("← All actions", () => go("actions"), { small: true })),
    card(sel.name, [sel.doc ? h("pre", { class: "doc" }, sel.doc) : null, sel.params.length ? form : h("p", { class: "muted" }, "No parameters."),
      h("div", { class: "row" }, btn(sel.readonly ? "Run" : "Run (changes things)", run, { kind: sel.readonly ? "primary" : "danger" }))],
    { tools: [sel.readonly ? pill("read-only", "dim") : pill("makes changes", "warn")] }),
    card("Result", out));
  if (sel.readonly && !sel.params.some(p => p.required)) await run();
}
