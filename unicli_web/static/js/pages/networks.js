// Site networks (VLANs, router interface, DHCP range, SSIDs), whether each device carries them, and the UniFi mesh.
import { h, add, put, card, pill, table, btn, dl, formDialog, confirm, toast, dialog, json } from "../ui.js";
import { call, isAdmin, act } from "../api.js";

const SECURITY = ["wpa2", "wpa2/wpa3", "wpa3", "wpa2-enterprise", "wpa2/wpa3-enterprise", "wpa3-enterprise"];
const vname = vid => vid === "0" ? "untagged" : `VLAN ${vid}`;

export async function render(root, ctx) {
  const box = h("div", { class: "stack" }), meshBox = h("div");
  add(root, ctx.title("Networks & Wi-Fi", h("div", { class: "row grow" }),
    isAdmin() ? btn("Add network…", () => netForm(null), { icon: "plus", kind: "primary" }) : null), box,
  card("UniFi wireless mesh", meshBox));

  async function load() {
    const [nets, st] = await Promise.all([isAdmin() ? call("networks") : Promise.resolve(null), call("network_status")]);
    const vids = Object.keys(nets || st).sort((a, b) => Number(a) - Number(b));
    put(box, vids.map(vid => {
      const n = nets?.[vid], s = st[vid] || { devices: [] };
      const tools = isAdmin() ? [btn("Edit…", () => netForm(vid, n), { small: true }), btn("Add SSID…", () => ssidForm(vid, null), { small: true, icon: "plus" }),
        btn("Remove", async () => {
          if (await confirm(`Remove ${vname(vid)} (${n?.name}) from the site? Its router interface, DHCP and SSIDs go.`, { danger: true, ok: "Remove" }))
            act(async () => { await call("network_remove", { vlan: Number(vid) }); toast("removed", "ok"); load(); }, "remove");
        }, { small: true, kind: "danger" })] : [];
      return card(`${vname(vid)}: ${n?.name || s.name || ""}`, [
        h("div", { class: "grid g2" },
          dl([["Router address", n?.subnet || "–"], ["DHCP", n ? (n.dhcp ? `${n.dhcp.start} – ${n.dhcp.end}` : "off") : "–"],
            ["Guest", n?.guest ? "yes (internet only, clients isolated)" : "no"], ["Reservations", n ? String(n.reservations?.length || 0) : "–"],
            ["State", s.converged ? pill("every device carries it", "ok") : pill("not everywhere yet", "warn")]]),
          h("div", s.dhcp_warnings?.map(w => h("div", { class: "warn" }, w)), s.paths?.length ? h("div", { class: "muted" }, `paths: ${s.paths.join("; ")}`) : null)),
        n ? [h("h4", "SSIDs"), table([
          { key: "name", label: "SSID", render: x => h("b", x.name) },
          { key: "security", label: "Security", render: x => x.security || "wpa2" },
          { key: "bands", label: "Bands", render: x => (x.bands || []).join(", ") },
          { key: "flags", label: "", render: x => [x.hidden ? pill("hidden", "dim") : null, x.isolation ? pill("isolated", "dim") : null,
            x.mac_auth ? pill("MAC auth", "info") : null, x.radius ? pill(`RADIUS ${x.radius}`, "info") : null] },
          { key: "pw", label: "Passphrase", sort: false, render: x => x.passphrase ? secret(x.passphrase) : "–" },
          { key: "e", label: "", sort: false, render: x => isAdmin() ? [btn("Edit", () => ssidForm(vid, x), { small: true }), " ",
            btn("Remove", async () => {
              if (await confirm(`Take SSID ${x.name} off the air?`, { danger: true, ok: "Remove" }))
                act(async () => { await call("network_remove_ssid", { vlan: Number(vid), ssid: x.name }); toast("removed", "ok"); load(); });
            }, { small: true, kind: "danger" })] : "" },
        ], n.ssids || [], { empty: "No SSIDs." })] : null,
        h("h4", "Devices"),
        table([
          { key: "name", label: "Device", render: x => h("a", { href: `#/device/${x.mac}` }, x.name) },
          { key: "role", label: "Role" },
          { key: "state", label: "State", render: x => pill(x.state, x.state === "ok" ? "ok" : x.state === "n/a" ? "dim" : "warn") },
          { key: "detail", label: "Detail" },
        ], s.devices || []),
      ], { tools });
    }));
  }
  function secret(v) {
    const el = h("span", { class: "mono" }, "••••••••");
    return h("span", el, " ", btn("show", e => { el.textContent = el.textContent.startsWith("•") ? v : "••••••••"; e.target.textContent = el.textContent.startsWith("•") ? "show" : "hide"; }, { small: true }));
  }
  function netForm(vid, n) {
    formDialog(vid === null ? "Add a site network" : `${vname(vid)}: change`, [
      vid === null ? { name: "vlan", label: "VLAN", required: true, hint: "an id 1–4094, or 0 for the untagged network" } : null,
      { name: "name", label: "Name", value: n?.name, required: vid === null },
      { name: "subnet", label: "Router address", value: n?.subnet || "", hint: "the router's address and prefix, e.g. 10.20.0.1/24 (empty: no router part)" },
      { name: "dhcp", label: "DHCP", value: n ? (n.dhcp ? `${n.dhcp.start}-${n.dhcp.end}` : "off") : "on", hint: "START-END, on (default range) or off" },
      { name: "guest", label: "Guest network", type: "tri", value: n ? !!n.guest : undefined },
    ].filter(Boolean), async v => {
      const vlan = vid === null ? Number(v.vlan) : Number(vid);
      const d = v.dhcp === undefined ? null : ["off", "no", "none"].includes(v.dhcp) ? false : ["on", "yes", "auto"].includes(v.dhcp) ? true
        : { start: v.dhcp.split("-")[0].trim(), end: (v.dhcp.split("-")[1] || "").trim() };
      await call("network_set", { vlan, name: v.name ?? null, subnet: v.subnet ?? (vid === null ? null : ""), dhcp: d, guest: v.guest ?? null });
      toast("saved; devices are being updated", "ok"); load();
    }, { intro: "UniCLI sets the router interface and DHCP, the switches' VLANs and the access points' SSIDs together." });
  }
  function ssidForm(vid, x) {
    formDialog(x ? `SSID ${x.name}` : `${vname(vid)}: add SSID`, [
      { name: "name", label: "SSID", value: x?.name, required: true },
      { name: "passphrase", label: "Passphrase", type: "password", hint: x ? "empty: keep it" : "8–63 characters (not for enterprise)" },
      { name: "security", label: "Security", type: "select", options: SECURITY, value: x?.security || "wpa2" },
      { name: "bands", label: "Bands", type: "list", value: x?.bands || ["2g", "5g"], hint: "2g, 5g, 6g" },
      { name: "hidden", label: "Hidden", type: "bool", value: x?.hidden },
      { name: "isolation", label: "Client isolation", type: "bool", value: x?.isolation },
      { name: "radius", label: "RADIUS profile", value: x?.radius || "", hint: "enterprise or MAC auth: a profile, or local" },
      { name: "radius_vlan", label: "RADIUS VLAN", type: "select", options: [["", "off"], "optional", "required"], value: x?.radius_vlan || "" },
      { name: "mac_auth", label: "MAC auth", type: "bool", value: x?.mac_auth },
    ], async v => {
      const ssid = { name: v.name, bands: v.bands, hidden: v.hidden || null, security: v.security, isolation: v.isolation,
        mac_auth: v.mac_auth, radius: v.radius || null, radius_vlan: v.radius_vlan || null };
      ssid.passphrase = v.passphrase ?? x?.passphrase ?? null;
      await call("network_set", { vlan: Number(vid), ssids: [ssid] });
      toast("saved; access points are being updated", "ok"); load();
    });
  }
  async function mesh() {
    const m = await call("mesh");
    put(meshBox, h("div", { class: "row" }, dl([["Mesh", m.enabled ? pill("on", "ok") : pill("off", "dim")], ["Backhaul SSID", m.essid || "–"]]),
      h("div", { class: "grow" }),
      isAdmin() ? btn(m.enabled ? "Turn off" : "Turn on", () => act(async () => { await call("mesh", { action: m.enabled ? "off" : "on" }); mesh(); }, "mesh")) : null),
    table([
      { key: "name", label: "Access point", render: x => h("a", { href: `#/device/${x.mac}` }, x.name) },
      { key: "takes_part", label: "Takes part", render: x => x.takes_part ? "yes" : "no" },
      { key: "uplink", label: "Uplink", render: x => x.uplink === "wired" ? pill("wired", "ok") : pill(`mesh via ${x.uplink}`, "info") },
      { key: "uplink_dev", label: "Interface" },
    ], m.aps || [], { empty: "No UniFi access points." }),
    m.candidates?.length ? [h("h4", "Waiting to join over the air"), table([
      { key: "mac", label: "MAC", render: x => h("span", { class: "mono" }, x.mac || x) },
      { key: "j", label: "", render: x => isAdmin() ? btn("Adopt over mesh", () => act(async () => {
        toast("offered; joining takes about 5 minutes", "info", 9000); dialog("Mesh adoption", json(await call("mesh_adopt", { device: x.mac || x })));
      }), { small: true, kind: "primary" }) : "" },
    ], m.candidates)] : null);
  }
  await load();
  await act(mesh, "mesh");
  ctx.every(() => act(load), 30000);
}
