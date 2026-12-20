// RADIUS: server profiles, the built-in server, its users, MAC addresses and client certificates.
import { h, add, put, card, fmt, pill, table, btn, dl, formDialog, dialog, json, confirm, toast } from "../ui.js";
import { call, isAdmin, act } from "../api.js";

export function saveFile(name, bytes, type = "application/octet-stream") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([bytes], { type }));
  a.download = name;
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}
const b64bytes = b => Uint8Array.from(atob(b), c => c.charCodeAt(0));
const vlanOf = v => v === undefined || v === "" ? undefined : v === "none" ? null : Number(v);

export async function render(root, ctx) {
  if (!isAdmin()) { add(root, ctx.title("RADIUS & 802.1X"), card(null, h("div", { class: "muted" }, "RADIUS settings hold secrets: admins only."))); return; }
  const srvBox = h("div"), profBox = h("div"), userBox = h("div"), macBox = h("div"), certBox = h("div");
  add(root, ctx.title("RADIUS & 802.1X"),
    h("div", { class: "grid g2" }, card("Built-in RADIUS server", srvBox), card("Server profiles", profBox, { flush: true,
      tools: [btn("Add…", () => profForm(), { small: true, icon: "plus" })] })),
    card("Users (PEAP / TTLS)", userBox, { flush: true, tools: [btn("Add user…", () => userForm(), { small: true, icon: "plus" })] }),
    h("div", { class: "grid g2" },
      card("Allowed MAC addresses (MAC authentication)", macBox, { flush: true, tools: [btn("Add…", () => macForm(), { small: true, icon: "plus" })] }),
      card("Client certificates (EAP-TLS)", certBox, { flush: true, tools: [btn("Issue…", certForm, { small: true, icon: "plus" })] })));

  async function server() {
    const r = await call("radius_server");
    put(srvBox, dl([["State", [r.enabled ? pill("enabled", "ok") : pill("disabled", "dim"), " ", r.running ? pill("running", "ok") : pill("not running", r.enabled ? "bad" : "dim")]],
      ["Listens on", (r.listen || []).join(", ") || "–"], ["Server certificate", r.certificate ? `${r.certificate.subject} (expires ${r.certificate.expires})` : "–"], ["Server CA", r.ca ? `${r.ca.subject} (expires ${r.ca.expires})` : "–"],
      ["Clients (APs, switches)", String((r.clients || []).length)]]),
    h("div", { class: "row" }, btn(r.enabled ? "Disable" : "Enable", () => act(async () => { await call("radius_server", { enable: !r.enabled }); server(); }), { small: true }),
      btn("Listen on…", () => formDialog("Listen addresses", [{ name: "listen", label: "Addresses", type: "list", value: r.listen || [] }],
        v => call("radius_server", { listen: v.listen || [] }).then(server)), { small: true }),
      btn("New server certificate", async () => {
        if (await confirm("Make a new server certificate? Clients that pinned the old one must trust the new one.")) act(async () => { await call("radius_server", { new_certs: true }); server(); });
      }, { small: true }),
      btn("Details", () => dialog("Built-in server", json(r), { wide: true }), { small: true })));
  }
  async function profiles() {
    const r = await call("radius_list");
    const srv = l => (l || []).map(x => `${x.ip}:${x.port}`).join(", ") || "–";
    put(profBox, table([
      { key: "name", label: "Profile", render: x => h("b", x.name) },
      { key: "auth", label: "Authentication", render: x => srv(x.auth) }, { key: "acct", label: "Accounting", render: x => srv(x.acct) },
      { key: "x", label: "", sort: false, render: x => x.name === "local" ? pill("built in", "dim") : [btn("Edit", () => profForm(x), { small: true }), " ",
        btn("Remove", async () => { if (await confirm(`Remove profile ${x.name}?`, { danger: true })) act(async () => { await call("radius_remove", { name: x.name }); profiles(); }); }, { small: true, kind: "danger" })] },
    ], Object.entries(r).map(([name, v]) => ({ name, ...v })), { empty: "No profiles." }));
  }
  function profForm(x) {
    formDialog(x ? `Profile ${x.name}` : "Add a RADIUS profile", [
      { name: "name", label: "Name", value: x?.name, required: true },
      { name: "auth", label: "Auth servers", type: "list", value: (x?.auth || []).map(s => `${s.ip}:${s.port}`), hint: "IP[:PORT], comma separated (default port 1812)" },
      { name: "acct", label: "Accounting servers", type: "list", value: (x?.acct || []).map(s => `${s.ip}:${s.port}`), hint: "default port 1813" },
      { name: "secret", label: "Shared secret", type: "password", hint: x ? "empty: keep the secrets" : "the same for every server" },
    ], async v => {
      const list = (l, port) => l?.map(s => { const [ip, p] = s.split(":"); return { ip, port: Number(p || port), ...(v.secret ? { secret: v.secret } : {}) }; });
      await call("radius_set", { name: v.name, auth: v.secret || !x ? list(v.auth, 1812) : undefined, acct: v.secret || !x ? list(v.acct, 1813) : undefined });
      toast("saved", "ok"); profiles();
    });
  }
  async function users() {
    const r = await call("radius_user_list");
    put(userBox, table([
      { key: "name", label: "User", render: x => h("b", x.name) }, { key: "vlan", label: "VLAN", render: x => x.vlan ?? "the port's / SSID's" },
      { key: "x", label: "", sort: false, render: x => [btn("Edit", () => userForm(x), { small: true }), " ", btn("Remove", async () => {
        if (await confirm(`Remove user ${x.name}?`, { danger: true })) act(async () => { await call("radius_user_remove", { name: x.name }); users(); });
      }, { small: true, kind: "danger" })] },
    ], Object.entries(r).map(([name, v]) => ({ name, ...v })), { empty: "No users." }));
  }
  function userForm(x) {
    formDialog(x ? `User ${x.name}` : "Add a RADIUS user", [
      { name: "name", label: "Name", value: x?.name, required: true },
      { name: "password", label: "Password", type: "password", hint: x ? "empty: keep it" : "" },
      { name: "vlan", label: "VLAN", value: x?.vlan ?? "", hint: "a VLAN id, none, or empty to keep" },
    ], v => call("radius_user_set", { name: v.name, password: v.password ?? null, ...(vlanOf(v.vlan) !== undefined ? { vlan: vlanOf(v.vlan) } : {}), create: !x })
      .then(() => { toast("saved", "ok"); users(); }));
  }
  async function macs() {
    const r = await call("radius_mac_list");
    put(macBox, table([
      { key: "mac", label: "MAC", render: x => h("a", { href: `#/clients/${x.mac}`, class: "mono" }, x.mac) },
      { key: "name", label: "Name", render: x => x.name || "–" }, { key: "vlan", label: "VLAN", render: x => x.vlan ?? "–" },
      { key: "x", label: "", sort: false, render: x => [btn("Edit", () => macForm(x), { small: true }), " ", btn("Remove", () => act(async () => { await call("radius_mac_remove", { mac: x.mac }); macs(); }), { small: true, kind: "danger" })] },
    ], Object.entries(r).map(([mac, v]) => ({ mac, ...v })), { empty: "No MAC addresses." }));
  }
  function macForm(x) {
    formDialog(x ? `MAC ${x.mac}` : "Allow a MAC address", [
      { name: "mac", label: "MAC", value: x?.mac, required: true }, { name: "name", label: "Name", value: x?.name || "" },
      { name: "vlan", label: "VLAN", value: x?.vlan ?? "", hint: "a VLAN id, none, or empty to keep" },
    ], v => call("radius_mac_set", { mac: v.mac, name: v.name ?? null, ...(vlanOf(v.vlan) !== undefined ? { vlan: vlanOf(v.vlan) } : {}), create: !x })
      .then(() => { toast("saved", "ok"); macs(); }));
  }
  async function certs() {
    const r = await call("radius_cert_list");
    put(certBox, table([
      { key: "name", label: "Name", render: x => h("b", x.name) }, { key: "vlan", label: "VLAN", render: x => x.vlan ?? "–" },
      { key: "expires", label: "Expires", render: x => typeof x.expires === "number" ? fmt.datetime(x.expires) : x.expires || "–" },
      { key: "x", label: "", sort: false, render: x => btn("Revoke", async () => {
        if (await confirm(`Revoke ${x.name}'s certificate? It can no longer log in.`, { danger: true, ok: "Revoke" })) act(async () => { await call("radius_cert_revoke", { name: x.name }); certs(); });
      }, { small: true, kind: "danger" }) },
    ], Object.entries(r.certs || {}).map(([name, v]) => ({ name, ...v })), { empty: "No certificates issued." }),
    h("div", { class: "pad muted" }, `Client CA: ${r.client_ca?.subject || "–"} (expires ${r.client_ca?.expires || "–"}) · ${r.revoked || 0} revoked `,
      btn("CA certificate", () => act(async () => { const ca = await call("radius_ca"); saveFile("unicli-radius-ca.pem", ca.ca, "application/x-pem-file"); }), { small: true })));
  }
  function certForm() {
    formDialog("Issue a client certificate (EAP-TLS)", [
      { name: "name", label: "Name", required: true, hint: "the identity it logs in with" }, { name: "vlan", label: "VLAN", hint: "empty: none" },
      { name: "days", label: "Valid (days)", type: "number", value: 730 }, { name: "format", label: "Format", type: "select", options: ["p12", "pem"] },
    ], async v => {
      const r = await call("radius_cert_issue", { name: v.name, days: v.days, format: v.format, ...(v.vlan ? { vlan: Number(v.vlan) } : {}) });
      saveFile(`${v.name}.${v.format}`, b64bytes(r.data));
      if (r.password) dialog("Certificate issued", [h("p", `Saved ${v.name}.${v.format}. Its password (shown once):`), h("pre", { class: "json" }, r.password)]);
      else toast(`saved ${v.name}.${v.format}`, "ok");
      certs();
    }, { intro: "The file holds the only copy of the private key; the browser saves it." });
  }
  for (const [fn, n] of [[server, "server"], [profiles, "profiles"], [users, "users"], [macs, "MACs"], [certs, "certificates"]]) await act(fn, n);
}
