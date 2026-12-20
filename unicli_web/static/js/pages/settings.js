// Controller settings: service status, drivers, the device SSH login, metrics, the signed-in user.
import { h, add, put, card, fmt, pill, table, btn, dl, formDialog, dialog, toast } from "../ui.js";
import { call, isAdmin, act, session } from "../api.js";

export async function render(root, ctx) {
  const stBox = h("div"), drvBox = h("div"), sshBox = h("div"), metBox = h("div");
  add(root, ctx.title("Controller"),
    h("div", { class: "grid g2" }, card("Service", stBox), card("You", dl([["Signed in as", session.user], ["Role", session.role === "admin" ? pill("admin", "info") : pill("read-only", "dim")],
      ["Web interface", `unicli-web ${session.version || ""}`]]))),
    card("Drivers", drvBox, { flush: true }),
    h("div", { class: "grid g2" }, card("Device SSH login", sshBox), card("Prometheus metrics", metBox)));

  const st = await call("status");
  put(stBox, dl([["Mode", st.mode === "service" ? pill("service (always running)", "ok") : pill("on-demand", "warn")], ["Uptime", fmt.dur(st.uptime)],
    ["Inform URL", h("span", { class: "mono" }, st.inform_url || "–")], ["Devices", `${st.online} online of ${st.adopted} adopted (${st.devices} known)`],
    ["Pending commands", String(st.pending_commands)], ["Discovery", st.discovery ? "listening" : "off"], ["Site networks", String(st.site_networks)],
    ["Site key", st.site_key ? pill("set (device logins derive from it)", "ok") : pill("none", "dim")]]));
  const ds = await call("drivers");
  put(drvBox, table([
    { key: "name", label: "Driver", render: d => h("b", d.name) }, { key: "title", label: "Devices" },
    { key: "role", label: "Site role", render: d => d.role || "–" },
    { key: "discovering", label: "Listening", render: d => d.discovering ? pill("yes", "ok") : pill("no", "dim") },
    { key: "capabilities", label: "Can", render: d => h("span", { class: "muted" }, d.capabilities.join(" ")) },
  ], ds));

  if (!isAdmin()) { put(sshBox, h("div", { class: "muted" }, "Admins only.")); put(metBox, h("div", { class: "muted" }, "Admins only.")); return; }
  const creds = await call("ssh_creds");
  const pw = h("span", { class: "mono" }, "••••••••");
  put(sshBox, dl([["User", h("span", { class: "mono" }, creds.username)], ["Password", h("span", pw, " ",
    btn("show", e => { const hidden = pw.textContent.startsWith("•"); pw.textContent = hidden ? creds.password : "••••••••"; e.target.textContent = hidden ? "hide" : "show"; }, { small: true }))]]),
  h("p", { class: "muted" }, "UniCLI sets this login on every UniFi device it adopts."),
  st.site_key ? null : btn("Change…", () => formDialog("Device SSH login", [{ name: "username", label: "User", value: creds.username },
    { name: "password", label: "Password", type: "password", required: true }],
  v => call("ssh_creds", v).then(() => { toast("saved; devices get it at their next provisioning", "ok", 8000); })), { small: true }));
  const m = await call("metrics_config");
  put(metBox, dl([["Listening", m.listen ? h("span", { class: "mono" }, m.listen) : pill("off", "dim")], ["Bearer token", m.token ? "set" : "none"],
    ["Running", m.running ? pill("yes", "ok") : pill("no", "dim")]]),
  btn("Change…", () => formDialog("Prometheus /metrics", [
    { name: "listen", label: "Listen on", value: m.listen, hint: "ADDR:PORT, empty: off (root only: it opens a port)" },
    { name: "token", label: "Bearer token", type: "password", hint: "empty: keep" }],
  v => call("metrics_config", { listen: v.listen ?? "", ...(v.token ? { token: v.token } : {}) }).then(r => dialog("Metrics", dl(Object.entries(r).map(([k, x]) => [k, String(x)]))))), { small: true }));
}
