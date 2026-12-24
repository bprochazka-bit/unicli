// One device: overview, ports, clients, configuration, events, raw status, and its commands.
import { h, add, put, clear, card, fmt, pill, table, btn, dl, json, lineChart, rates, formDialog, dialog, confirm, toast, bar, formFields } from "../ui.js";
import { call, change, isAdmin, act } from "../api.js";
import { go } from "../app.js";
import { stateCell, adoptDialog } from "./devices.js";

const TABS = [["overview", "Overview"], ["ports", "Ports"], ["clients", "Clients"], ["config", "Configuration"], ["events", "Events"], ["raw", "Raw status"]];

function portSpeed(p) {
  if (!p.up) return h("span", { class: "muted" }, p.enabled === false ? "disabled" : "down");
  return h("span", { class: p.speed >= 10000 ? "info" : p.speed < 1000 ? "warn" : "ok" },
    `${fmt.speed(p.speed)}${p.full_duplex === false ? " half" : ""}`);
}

function vlanText(p) {
  if (p.native_vlan === null && !p.tagged) return "–";
  const t = p.tagged === "all" ? "all" : Array.isArray(p.tagged) ? (p.tagged.join(",") || "none") : (p.tagged || "none");
  return `${p.native_vlan ?? "none"} / ${t}`;
}

export async function render(root, ctx) {
  const [mac, tab = "overview"] = ctx.args;
  let d = await call("device", { device: mac });
  const drivers = await call("drivers");
  const caps = new Set(drivers.find(x => x.name === d.driver)?.capabilities || []);
  const adopted = d.state === "adopted";
  const head = ctx.title(d.name || d.mac, stateCell(d),
    h("span", { class: "muted" }, `${d.model_display || d.model || ""} · ${d.driver} · ${d.ip || "no address"}`),
    h("div", { class: "row grow" }), actionsBar());
  const tabs = h("div", { class: "tabs" }, TABS.map(([id, label]) =>
    h("a", { href: `#/device/${mac}/${id}`, class: id === tab ? "on" : null }, label)));
  const body = h("div", { class: "stack" });
  add(root, h("div", h("a", { href: "#/devices", class: "crumb" }, "← Devices")), head, tabs, body);

  function actionsBar() {
    if (!isAdmin()) return null;
    if (!adopted) return btn("Adopt…", () => adoptDialog(d.mac, drivers, () => go(`device/${d.mac}`)), { kind: "primary", icon: "plus" });
    const b = [];
    if (caps.has("locate")) b.push(btn(d.locating ? "Stop locating" : "Locate", () => act(() => change("locate", { device: mac, on: !d.locating }, "locate"), "locate"), { small: true }));
    b.push(btn("Poll now", () => act(() => change("kick", { device: mac }, "poll", { wait: false }), "poll"), { small: true }));
    b.push(btn("Re-provision", () => act(() => change("provision", { device: mac }, "provision"), "provision"), { small: true }));
    b.push(btn("More…", moreActions, { small: true }));
    if (caps.has("reboot")) b.push(btn("Reboot", async () => {
      if (await confirm(`Reboot ${d.name}? It is unreachable for a minute or two.`, { danger: true, ok: "Reboot" }))
        act(() => change("reboot", { device: mac }, "reboot", { timeout: 300 }), "reboot");
    }, { small: true, kind: "danger" }));
    return b;
  }

  function moreActions() {
    const items = [
      ["Rename", () => formDialog("Rename", [{ name: "name", label: "Name", value: d.name, required: true }],
        v => change("rename", { device: mac, ...v }, "rename").then(() => go(`device/${mac}`)))],
      ["Back up now", () => act(async () => { toast("backing up…"); const r = await call("backup_now", { devices: [mac] }); toast(`backup ${r.id || "done"}${r.errors?.length ? ": " + r.errors.join("; ") : ""}`, r.errors?.length ? "bad" : "ok"); }, "backup")],
      ["Check for drift", () => act(async () => { const r = await call("drift", { device: mac }); dialog("Drift", json(r), { wide: true }); }, "drift")],
      ["Check firmware", () => act(async () => { const r = await call("firmware_check", { device: mac, fresh: true }); dialog("Firmware", json(r), { wide: true }); }, "firmware")],
      ["Its login (secret)", () => act(async () => dialog("Device login", json(await call("login", { device: mac }))), "login")],
      ["Management address", () => formDialog("Management address", [
        { name: "mode", label: "Mode", type: "select", options: ["dhcp", "static"], value: "dhcp" },
        { name: "address", label: "Address/prefix", placeholder: "192.0.2.10/24", hint: "static only" },
        { name: "gateway", label: "Gateway" }, { name: "dns", label: "DNS", type: "list", hint: "comma separated" },
      ], v => change("set_section", { device: mac, section: "network", value: v.mode === "dhcp" ? { mode: "dhcp" } :
        { mode: "static", ip: v.address, gateway: v.gateway, dns: v.dns || [] } }, "management address"),
      { intro: "The address UniCLI reaches the device at. A wrong static address cuts it off." })],
    ];
    if (caps.has("upgrade")) items.push(["Upgrade firmware", () => formDialog("Upgrade firmware", [
      { name: "url", label: "Image URL", hint: "empty: the latest known (unicli firmware)" },
      { name: "sha256", label: "SHA-256" },
      { name: "fetch", label: "Who downloads", type: "select", options: [["", "(configured)"], ["controller", "the controller"], ["device", "the device"]] },
    ], v => change("upgrade", { device: mac, ...v }, "upgrade", { timeout: 900 }), { ok: "Upgrade", danger: true })]);
    if (d.role === "ap") items.push(["Site networks it serves", async () => {
      const nets = await call("networks");
      formDialog("Networks this AP broadcasts", [{ name: "networks", label: "Networks", type: "text",
        hint: `all, none, or VLAN ids (comma separated). Site networks: ${Object.entries(nets).map(([v, n]) => `${v}=${n.name}`).join(", ")}` }],
      v => { const t = (v.networks || "").trim(); return change("serve", { device: mac, networks: t === "all" ? true : t === "none" || !t ? false : t.split(",").map(x => Number(x.trim())) }, "serve"); });
    }]);
    if (d.driver === "unifi" && d.role === "ap") items.push(["Mesh: pin uplink", () => formDialog("Mesh uplink",
      [{ name: "parent", label: "Parent AP", value: "auto", hint: "a name, or auto" }], v => call("mesh_pin", { device: mac, ...v }).then(() => toast("pinned", "ok")))]);
    if (d.driver === "omada-eap") {
      items.push(["Omada mode", () => formDialog("Omada controller mode", [{ name: "mode", label: "Mode", type: "select", options: ["controller", "standalone"] }],
        v => call("omada_mode", { device: mac, ...v }).then(r => dialog("Omada mode", json(r))), { danger: true, intro: "Standalone makes the AP factory-reset: its SSIDs are lost." })]);
      items.push(["Omada radio", () => formDialog("Radio", [{ name: "band", label: "Band", type: "select", options: ["2g", "5g", "6g"] },
        { name: "dfs", label: "DFS channels", type: "tri" }], v => call("omada_radio", { device: mac, ...v }).then(r => dialog("Radio", json(r))))]);
    }
    items.push(["Forget (factory-reset)", async () => {
      const keep = await confirm(`Forget ${d.name}? UniCLI factory-resets it (if it can) and drops it with its history.`, { danger: true, ok: "Forget and reset" });
      if (keep) act(async () => { await call("forget", { device: mac, reset: true }); toast("forgotten", "ok"); go("devices"); }, "forget");
    }]);
    const dd = dialog(`${d.name}: commands`, h("div", { class: "stack" }, items.map(([label, fn]) =>
      btn(label, () => { dd.close(); fn(); }, { kind: label.startsWith("Forget") ? "danger" : null }))));
  }

  // ---- a GL.iNet KVM: what it captures and controls ----
  function kvmCard() {
    const yn = v => v === true ? pill("yes", "ok") : v === false ? pill("no", "dim") : "–";
    const shot = h("div");
    const hd = d.hdmi || {}, u = d.usb, x = d.atx, m = d.media;
    const tools = [];
    if (isAdmin()) {
      tools.push(btn("Screenshot", () => act(async () => {
        const r = await call("kvm_snapshot", { device: mac });
        put(shot, h("img", { class: "screen", alt: `screen of the computer on ${d.name}`, src: `data:image/jpeg;base64,${r.jpeg}` }),
          h("div", { class: "muted" }, `taken ${fmt.datetime(r.ts)}`));
      }, "screenshot"), { small: true, icon: "monitor" }));
      if (u) tools.push(btn(u.jiggler ? "Jiggler off" : "Jiggler on", () => act(async () => {
        await call("kvm_jiggler", { device: mac, on: !u.jiggler }); toast(`mouse jiggler ${u.jiggler ? "off" : "on"}`, "ok"); go(`device/${mac}`);
      }, "jiggler"), { small: true }));
      if (m && m.connected) tools.push(btn("Eject media", async () => {
        if (!await confirm(`Eject ${m.image} from the computer on ${d.name}?`, { ok: "Eject" })) return;
        act(async () => { await call("kvm_media", { device: mac }); toast("ejected", "ok"); go(`device/${mac}`); }, "eject");
      }, { small: true }));
      else if (m && m.images.length) tools.push(btn("Connect media…", () => formDialog(`Virtual media on ${d.name}`, [
        { key: "image", label: "Image", type: "select", options: m.images },
        { key: "cdrom", label: "As a CD-ROM (off: a flash drive)", type: "bool", value: true },
      ], async v => { await call("kvm_media", { device: mac, image: v.image, cdrom: v.cdrom }); toast(`${v.image} connected`, "ok"); go(`device/${mac}`); },
      { ok: "Connect" }), { small: true }));
      if (x) for (const [a, label, danger] of [["on", "Power on", false], ["off", "Power off", true], ["reset", "Reset", true], ["force-off", "Force off", true]]) {
        tools.push(btn(label, async () => {
          if (danger && !await confirm(`${label}: the computer on ${d.name}?`, { danger: true, ok: label })) return;
          act(async () => { const r = await call("kvm_power", { device: mac, action: a }); toast(r.note || `pressed ${r.pressed}`, "ok"); }, "power");
        }, { small: true, kind: danger ? "danger" : null }));
      }
    }
    return card("KVM", [h("div", { class: "grid g2" }, dl([
      ["HDMI", hd.idle ? h("span", { class: "muted" }, "capture idle (no one is watching)") : hd.signal ? [pill("signal", "ok"), ` ${hd.resolution || ""}`] : hd.signal === false ? pill("no signal", "warn") : "–"],
      ["Being watched", yn(hd.watched)],
      ["USB to the computer", u ? (u.connected ? pill("connected", "ok") : pill("not connected", "warn")) : "–"],
      ["Keyboard / mouse", u ? [yn(u.keyboard), " ", yn(u.mouse)] : "–"],
      ["Mouse jiggler", u ? yn(u.jiggler) : "–"],
    ]), dl([
      ["ATX power", x ? pill(x.power, x.power === "on" ? "ok" : "dim") : h("span", { class: "muted" }, "no ATX board")],
      ["Virtual media", m ? (m.connected ? pill(`connected: ${m.image}`, "info") : pill("not connected", "dim")) : "–"],
      ["Images", m ? (m.images.join(", ") || "none") : "–"],
      ["kvmd", d.kvmd || "–"],
    ])), shot], { tools });
  }

  // ---- tabs ----
  const tabsRender = {
    async overview() {
      const charts = h("div"), info = card("Device", dl([
        ["Name", d.name], ["Model", `${d.model_display || ""} (${d.model || "?"})`], ["MAC", h("span", { class: "mono" }, d.mac)],
        ["IP", d.ip], ["Firmware", d.version], ["Driver", d.driver], ["Role", d.role], ["State", d.state],
        ["Online", d.online ? "yes" : "no"], ["Uptime", fmt.dur(d.uptime)], ["Last seen", fmt.datetime(d.last_seen)],
        ["In sync", d.in_sync ? "yes" : d.in_sync === false ? "no (changes pending)" : "–"],
        ["Queued commands", String(d.pending_commands ?? 0)], d.provision_error ? ["Provisioning", h("span", { class: "bad" }, d.provision_error)] : null,
        d.cpu !== undefined ? ["CPU", d.cpu === null ? "–" : `${d.cpu}%`] : null, d.mem !== undefined ? ["Memory", d.mem === null ? "–" : `${d.mem}%`] : null,
        d.temperature ? ["Temperature", `${d.temperature} °C`] : null, d.total_max_power ? ["PoE budget", `${d.total_max_power} W`] : null,
        d.uplink ? ["Uplink", d.uplink] : null, d.inform_url ? ["Inform URL", d.inform_url] : null,
      ]));
      add(body, h("div", { class: "grid g2" }, info, card("Resources (last 6 h)", charts)));
      if (!adopted) return;
      if (d.driver === "glkvm") add(body, kvmCard());
      const st = await call("stats", { device: mac, since: 6 * 3600 });
      const ser = k => st.device.filter(x => x[k] !== null && x[k] !== undefined).map(x => [x.ts, Number(x[k])]);
      const series = [["CPU %", ser("cpu")], ["memory %", ser("mem")], ["PoE W", ser("poe_budget_used")], ["°C", ser("temperature")]]
        .filter(x => x[1].length).map(([name, points]) => ({ name, points }));
      put(charts, lineChart(series, { height: 220, legend: true }));
      const byTs = {};
      for (const p of st.ports) { const b = byTs[Math.round(p.ts)] ||= { ts: p.ts, rx_bytes: 0, tx_bytes: 0 }; b.rx_bytes += p.rx_bytes || 0; b.tx_bytes += p.tx_bytes || 0; }
      const [rx, tx] = rates(Object.values(byTs).sort((a, b) => a.ts - b.ts));
      if (st.ports.length) add(body, card("Traffic through all ports (last 6 h)", lineChart([{ name: "received", points: rx }, { name: "sent", points: tx }], { yFmt: fmt.bps, legend: true })));
    },

    async ports() {
      const ports = await call("ports", { device: mac });
      const panel = h("div", { class: "panel" }, ports.map(p => {
        const el = h("div", { class: ["port", p.up && "up", p.up && p.speed >= 10000 && "g10", p.up && p.speed < 1000 && "slow",
          p.enabled === false && "off", p.uplink && "uplink", p.poe_enable && "poe"], title: `${p.name}: ${p.up ? fmt.speed(p.speed) : "down"}`,
          tabindex: 0, onclick: () => portDialog(p) }, String(p.port));
        el.addEventListener("keydown", e => { if (e.key === "Enter") portDialog(p); });
        return el;
      }));
      add(body, card("Front panel", [panel, h("div", { class: "legend" }, h("span", "green: up · cyan: 10G · amber: below 1G · dot: uplink · ⚡ PoE on · struck out: disabled"))]),
        card("Ports", table([
          { key: "port", label: "#" },
          { key: "name", label: "Name" },
          { key: "up", label: "Link", render: portSpeed, sort: p => p.up ? p.speed : -1 },
          { key: "media", label: "Media" },
          { key: "vlan", label: "VLAN nat/tag", render: vlanText, sort: p => p.native_vlan ?? -1 },
          { key: "poe", label: "PoE", render: p => p.poe_capable ? `${p.poe_mode || ""}${p.poe_enable ? ` ${p.poe_power} W` : ""}` : "–" },
          { key: "stp_state", label: "STP", render: p => p.stp_state || "–" },
          { key: "macs", label: "MACs" },
          { key: "rx_bytes", label: "RX", render: p => fmt.bytes(p.rx_bytes) },
          { key: "tx_bytes", label: "TX", render: p => fmt.bytes(p.tx_bytes) },
          { key: "err", label: "Errors", render: p => { const n = (p.rx_errors || 0) + (p.tx_errors || 0); return n ? h("span", { class: "bad" }, String(n)) : "0"; }, sort: p => (p.rx_errors || 0) + (p.tx_errors || 0) },
          { key: "mode", label: "Mode", render: p => [p.uplink ? pill("uplink", "info") : null, p.lag ? pill(`LAG ${p.lag}`, "info") : null,
            p.dot1x_mode ? pill(`802.1X ${p.dot1x_status || p.dot1x_mode}`, "warn") : null, p.role ? pill(p.role, "dim") : null] },
        ], ports, { onRow: portDialog }), { flush: true }));
    },

    async clients() {
      const cl = await call("clients", { device: mac, max_age: 3600 });
      add(body, card("Clients seen here in the last hour", table([
        { key: "mac", label: "MAC", render: c => h("a", { href: `#/clients/${c.mac}`, class: "mono" }, c.mac) },
        { key: "hostname", label: "Name", render: c => c.hostname || "–" },
        { key: "vendor", label: "Vendor", render: c => c.vendor || "–" },
        { key: "ip", label: "IP", render: c => h("span", { class: "mono" }, c.ip || "–") },
        { key: "port", label: "Port / SSID", render: c => c.ssid ? `${c.ssid} (${c.band || "?"})` : c.port ?? "–" },
        { key: "vlan", label: "VLAN", render: c => c.vlan ?? "–" },
        { key: "signal", label: "Signal", render: c => c.signal ? `${c.signal} dBm` : "–" },
        { key: "uplink", label: "", render: c => c.uplink ? pill("via uplink", "dim") : "" },
        { key: "last_seen", label: "Last seen", render: c => fmt.ago(c.last_seen) },
      ], cl, { sort: "last_seen", desc: true, empty: "No clients." }), { flush: true }));
    },

    async config() {
      if (!isAdmin()) { add(body, card(null, h("div", { class: "muted" }, "Device configurations hold secrets: admins only."))); return; }
      if (!adopted) { add(body, card(null, h("div", { class: "muted" }, "Adopt the device first."))); return; }
      const cfg = await call("get_config", { device: mac });
      if (Array.isArray(cfg.vlans)) {
        add(body, card("VLANs", table([
          { key: "id", label: "VLAN", render: v => String(v.id ?? v.vlan ?? v) },
          { key: "name", label: "Name", render: v => v.name || "–" },
          { key: "x", label: "", sort: false, render: v => btn("Remove", async () => {
            if (await confirm(`Remove VLAN ${v.id ?? v} from ${d.name}?`, { danger: true, ok: "Remove" }))
              act(() => change("set_vlan", { device: mac, vlan: v.id ?? v, remove: true }, "VLAN").then(() => go(`device/${mac}/config`)), "VLAN");
          }, { small: true, kind: "danger" }) },
        ], cfg.vlans.map(v => typeof v === "object" ? v : { id: v })), {
          flush: true, tools: [btn("Add VLAN", () => formDialog("Add VLAN", [{ name: "vlan", label: "VLAN id", type: "number", required: true }, { name: "name", label: "Name" }],
            v => change("set_vlan", { device: mac, ...v }, "VLAN").then(() => go(`device/${mac}/config`))), { small: true, icon: "plus" })] }));
      }
      const sections = Object.keys(cfg).sort();
      add(body, card("Configuration sections", table([
        { key: "name", label: "Section", render: x => h("b", x.name) },
        { key: "summary", label: "Value", render: x => h("span", { class: "mono muted" }, JSON.stringify(x.value).slice(0, 140)) },
        { key: "e", label: "", sort: false, render: x => btn("Edit", () => editSection(x.name, x.value), { small: true }) },
      ], sections.map(n => ({ name: n, value: cfg[n] })), { onRow: x => editSection(x.name, x.value) }), {
        flush: true, tools: [btn("Edit all (JSON)", () => formDialog(`${d.name}: whole configuration`,
          [{ name: "config", label: "Configuration", type: "json", value: cfg, big: true, required: true }],
          v => change("set_config", { device: mac, config: v.config }, "configuration").then(() => go(`device/${mac}/config`)), { wide: true }), { small: true })] }));
      function editSection(name, value) {
        formDialog(`${d.name}: ${name}`, [{ name: "value", label: name, type: "json", value, big: true }],
          v => change("set_section", { device: mac, section: name, value: v.value ?? null }, name).then(() => go(`device/${mac}/config`)), { wide: true });
      }
    },

    async events() {
      const ev = await call("events", { limit: 300, device: mac });
      add(body, card("Events", table([
        { key: "ts", label: "Time", render: e => h("span", { class: "nowrap" }, fmt.datetime(e.ts)) },
        { key: "kind", label: "Type", render: e => pill(e.kind, "info") },
        { key: "message", label: "Description" },
      ], ev, { sort: "ts", desc: true, empty: "No events." }), { flush: true }));
    },

    async raw() {
      if (!isAdmin()) { add(body, card(null, h("div", { class: "muted" }, "The raw status can hold secrets: admins only."))); return; }
      add(body, card("Last status the device reported", json(await call("raw", { device: mac }))));
    },
  };

  async function portDialog(p) {
    const chart = h("div", "loading…");
    const parts = [h("div", { class: "grid g2" },
      dl([["Port", `${p.port} ${p.name || ""}`], ["Link", portSpeed(p)], ["Media", p.media], ["VLAN native / tagged", vlanText(p)],
        ["PoE", p.poe_capable ? `${p.poe_mode} ${p.poe_enable ? p.poe_power + " W" : "off"} ${p.poe_class || ""}` : "–"],
        ["STP", p.stp_state], ["MACs learned", String(p.macs ?? "–")], ["802.1X", p.dot1x_mode ? `${p.dot1x_mode} (${p.dot1x_status})` : "–"]]),
      dl([["Received", `${fmt.bytes(p.rx_bytes)} · ${fmt.num(p.rx_packets)} packets`], ["Sent", `${fmt.bytes(p.tx_bytes)} · ${fmt.num(p.tx_packets)} packets`],
        ["Errors", `${p.rx_errors ?? "–"} in / ${p.tx_errors ?? "–"} out`], ["LAG", p.lag ?? "–"]])), h("h4", "Traffic (last 6 h)"), chart];
    const actions = [];
    if (isAdmin() && adopted) {
      actions.push(btn("Change…", () => { dd.close(); portForm(p); }, { kind: "primary" }));
      if (caps.has("power_cycle") && p.poe_capable) actions.push(btn("PoE power-cycle", async () => {
        if (await confirm(`Cut and restore power on port ${p.port}?`, { danger: true })) act(() => change("power_cycle", { device: mac, port: p.port }, "power cycle"), "power cycle");
      }, { kind: "danger" }));
      if (caps.has("clear_counters")) actions.push(btn("Clear counters", () => act(() => change("clear_counters", { device: mac, port: p.port }, "clear counters"), "clear"), {}));
    }
    actions.push(btn("Close", () => dd.close()));
    const dd = dialog(`${d.name} port ${p.port}`, parts, { wide: true, actions });
    const st = await act(() => call("stats", { device: mac, port: p.port, since: 6 * 3600 }), "stats");
    if (!st) return;
    const [rx, tx] = rates(st.ports.filter(x => x.port === p.port));
    put(chart, lineChart([{ name: "received", points: rx }, { name: "sent", points: tx }], { yFmt: fmt.bps, legend: true, height: 200 }));
  }

  function portForm(p) {
    const fields = [
      { name: "name", label: "Name", value: p.name },
      { name: "enabled", label: "Enabled", type: "tri", value: undefined, hint: `now: ${p.enabled === false ? "disabled" : "enabled"}` },
      { name: "native_vlan", label: "Native VLAN", value: "", hint: `now ${p.native_vlan ?? "none"}; a VLAN id, or none` },
      { name: "tagged", label: "Tagged VLANs", value: "", hint: `now ${vlanText(p).split(" / ")[1]}; all, none, or ids (comma separated)` },
      { name: "speed", label: "Speed", value: "", hint: "auto, or e.g. 1000-full, 100-full" },
      { name: "isolation", label: "Isolation", type: "tri" },
    ];
    if (p.poe_capable) fields.push({ name: "poe", label: "PoE", type: "select", options: [["", "(leave)"], "auto", "off", "pasv24", "passthrough"] });
    if (p.dot1x_mode !== undefined && caps.has("dot1x")) fields.push({ name: "dot1x", label: "802.1X", type: "select",
      options: [["", "(leave)"], "force_authorized", "auto", "multi_host", "mac_based", "force_unauthorized"] });
    formDialog(`${d.name} port ${p.port}: change`, fields, v => {
      const ch = {};
      if (v.name !== undefined && v.name !== p.name) ch.name = v.name;
      if (v.enabled !== undefined) ch.enabled = v.enabled;
      if (v.native_vlan !== undefined) ch.native_vlan = v.native_vlan === "none" ? null : Number(v.native_vlan);
      if (v.tagged !== undefined) ch.tagged = ["all", "none"].includes(v.tagged) ? v.tagged : v.tagged.split(",").map(x => Number(x.trim())).filter(x => x);
      if (v.speed !== undefined) ch.speed = v.speed;
      if (v.isolation !== undefined) ch.isolation = v.isolation;
      if (v.poe) ch.poe = v.poe;
      if (v.dot1x) ch.dot1x = v.dot1x;
      if (!Object.keys(ch).length) throw new Error("nothing to change");
      return change("set_port", { device: mac, port: p.port, changes: ch }, `port ${p.port}`).then(() => go(`device/${mac}/ports`));
    }, { intro: "Only the fields you fill in change." });
  }

  await (tabsRender[tab] || tabsRender.overview)();
  if (tab === "overview" || tab === "ports") ctx.every(async () => {
    const nd = await act(() => call("device", { device: mac }));
    if (nd && (nd.online !== d.online || nd.state !== d.state)) go(`device/${mac}/${tab}`);
  }, 15000);
}
