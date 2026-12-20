// Backups: the schedule, past runs, what each holds, restoring a device.
import { h, add, put, card, fmt, pill, table, btn, dl, formDialog, dialog, json, confirm, toast } from "../ui.js";
import { call, isAdmin, act } from "../api.js";

export async function render(root, ctx) {
  const cfgBox = h("div"), runsBox = h("div");
  add(root, ctx.title("Backups", h("div", { class: "row grow" }),
    isAdmin() ? btn("Back up now", () => act(async () => {
      const t = toast("backing up every device…", "info", 120000);
      const r = await call("backup_now", {}).finally(() => t.remove());
      toast(`backup ${r.id}: ${r.errors?.length ? r.errors.length + " error(s)" : "all fine"}`, r.errors?.length ? "warn" : "ok", 9000); load();
    }, "backup"), { kind: "primary" }) : null),
  card("Schedule", cfgBox), card("Backup runs", runsBox, { flush: true }));

  async function load() {
    const r = await call("backup_list");
    const c = r.config;
    put(cfgBox, h("div", { class: "row" }, dl([
      ["Schedule", c.schedule === "off" ? pill("off", "dim") : `${c.schedule}${c.schedule === "daily" ? ` at ${c.at}` : c.schedule === "hourly" ? ` every ${c.every} h` : ""}`],
      ["Keep", `${c.keep} runs`], ["Directory", h("span", { class: "mono" }, c.dir)], ["Devices", c.devices ? c.devices.join(", ") : "all"],
      ["UniCLI's own state", c.state ? "included" : "not included"], ["Last run", c.last ? fmt.datetime(c.last) : "never"]]),
    h("div", { class: "grow" }), isAdmin() ? btn("Change…", () => formDialog("Backup schedule", [
      { name: "schedule", label: "Schedule", type: "select", options: ["off", "daily", "hourly"], value: c.schedule },
      { name: "at", label: "Daily at", value: c.at, hint: "HH:MM" }, { name: "every", label: "Hourly: every (h)", type: "number", value: c.every },
      { name: "keep", label: "Keep (runs)", type: "number", value: c.keep },
      { name: "state", label: "Include UniCLI's state", type: "bool", value: c.state },
    ], v => call("backup_config", v).then(() => { toast("saved", "ok"); load(); }), { intro: "Only root may change the directory." }), { small: true }) : null));
    put(runsBox, table([
      { key: "time", label: "Time", render: x => fmt.datetime(x.time) },
      { key: "why", label: "Why", render: x => pill(x.why, x.why === "scheduled" ? "dim" : "info") },
      { key: "devices", label: "Devices", render: x => String(x.devices?.length ?? 0) },
      { key: "errors", label: "Result", render: x => x.errors?.length ? pill(`${x.errors.length} error(s)`, "bad") : pill("ok", "ok") },
      { key: "size", label: "Size", render: x => fmt.bytes(x.size) },
      { key: "id", label: "Run", render: x => h("span", { class: "mono" }, x.id) },
    ], r.runs, { onRow: x => show(x.id), sort: "time", desc: true, empty: "No backups yet." }));
  }

  async function show(id) {
    const r = await act(() => call("backup_show", { run: id }), "backup");
    if (!r) return;
    const d = dialog(`Backup ${id}`, [dl([["Time", fmt.datetime(r.time)], ["Why", r.why], ["Path", h("span", { class: "mono" }, r.path)], ["UniCLI state", r.state || "–"]]),
      r.errors?.length ? r.errors.map(e => h("div", { class: "bad" }, e)) : null,
      table([
        { key: "name", label: "Device", render: x => h("a", { href: `#/device/${x.mac}` }, x.name) },
        { key: "model", label: "Model" }, { key: "files", label: "Files", render: x => h("span", { class: "mono" }, (x.files || []).join(", ")) },
        { key: "error", label: "", render: x => x.error ? h("span", { class: "bad" }, x.error) : pill("ok", "ok") },
        { key: "r", label: "", sort: false, render: x => isAdmin() && !x.error ? btn("Restore", async () => {
          if (!await confirm(`Restore ${x.name}'s configuration from ${id}? Its current configuration is replaced.`, { danger: true, ok: "Restore" })) return;
          d.close();
          act(async () => { const res = await call("backup_restore", { device: x.mac, run: id }); dialog(`Restore ${x.name}`, json(res)); }, "restore");
        }, { small: true, kind: "danger" }) : "" },
      ], r.devices)], { wide: true });
  }
  await load();
}
