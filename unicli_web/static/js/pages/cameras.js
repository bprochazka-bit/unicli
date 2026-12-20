// Cameras: recordings by day (picture, play, download), the SD card and the clip archive.
import { h, add, put, card, fmt, pill, table, btn, dl, formDialog, dialog, json, toast, bar } from "../ui.js";
import { call, isAdmin, act } from "../api.js";
import { shared, go } from "../app.js";
import { picture } from "./alerts.js";

function dayStart(yyyymmdd) {
  const y = +yyyymmdd.slice(0, 4), m = +yyyymmdd.slice(4, 6) - 1, d = +yyyymmdd.slice(6, 8);
  return new Date(y, m, d).getTime() / 1000;
}
const clipUrl = (dev, c, fmtq) => `/api/camera/clip?device=${encodeURIComponent(dev)}&start=${c.start}&end=${c.end}${fmtq ? `&format=${fmtq}` : ""}`;

export async function render(root, ctx) {
  const cams = shared.devices.filter(d => d.driver === "tapo");
  add(root, ctx.title("Cameras"));
  if (!cams.length) { add(root, card(null, h("div", { class: "muted" }, "No cameras adopted (unicli camera onboard sets up a Tapo camera without its cloud)."))); return; }
  const cam = cams.find(c => c.mac === ctx.args[0] || c.name === ctx.args[0]) || cams[0];
  if (cams.length > 1) add(root, h("div", { class: "tabs" }, cams.map(c => h("a", { href: `#/cameras/${c.mac}`, class: c === cam ? "on" : null }, c.name))));
  const info = h("div"), arch = h("div"), clipsBox = h("div");
  add(root, h("div", { class: "grid g2" }, card(`${cam.name}`, info, { tools: [btn("Device page", () => go(`device/${cam.mac}`), { small: true })] }),
    card("Clip archive (all cameras)", arch)), clipsBox);

  const today = new Date(); today.setHours(0, 0, 0, 0);
  let day = ctx.args[1] || null;

  async function load() {
    const start = day ? dayStart(day) : today.getTime() / 1000;
    const r = await call("camera_clips", { device: cam.mac, start, end: start + 86400 });
    const sd = r.sd_card || {};
    put(info, dl([["Status", cam.online ? pill("online", "ok") : pill("offline", "bad")], ["Address", cam.ip], ["Firmware", cam.version],
      ["SD card", sd.status ? [pill(sd.status, sd.status === "ok" ? "ok" : "warn"), ` ${fmt.bytes(sd.free)} free of ${fmt.bytes(sd.total)}`] : "–"],
      ["Recording since", sd.record_start ? fmt.datetime(sd.record_start) : "–"]]),
    sd.total ? bar((1 - sd.free / sd.total) * 100, sd.free / sd.total < 0.1 ? "amber" : null) : null,
    isAdmin() ? h("div", { class: "row" }, btn("Stream address (RTSP)", () => act(async () => dialog("RTSP / ONVIF", json(await call("camera_rtsp", { device: cam.mac }))), "rtsp"), { small: true })) : null);
    const days = (r.days || []).slice().sort().reverse();
    const daySel = h("select", { onchange: e => go(`cameras/${cam.mac}/${e.target.value}`) },
      days.map(d => h("option", { value: d }, new Date(dayStart(d) * 1000).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" }))));
    daySel.value = day || days[0] || "";
    const clips = (r.clips || []).slice().sort((a, b) => b.start - a.start);
    put(clipsBox, card(`Recordings (${clips.length})`, clips.length ? h("div", { class: "thumbs" }, clips.map(c => tile(c))) : h("div", { class: "muted" }, "No recordings that day."),
      { tools: [h("span", { class: "muted" }, "Day"), daySel] }));
  }

  function tile(c) {
    const ph = h("div", { class: "ph", title: "show the picture (downloads 20 s of the clip)" }, isAdmin() ? "▶ show picture" : "");
    if (isAdmin()) ph.addEventListener("click", () => ph.replaceWith(picture(cam.mac, c.start, c.end)));
    return h("div", { class: "thumb" }, ph, h("div", { class: "meta" },
      h("b", fmt.time(c.start)), h("span", { class: "muted" }, fmt.dur(c.seconds || c.end - c.start)),
      c.person ? pill("person", "warn") : pill(c.kind || "motion", "dim"), c.downloaded ? pill("archived", "ok") : null,
      h("div", { class: "grow" }),
      isAdmin() ? btn("Play", () => play(c), { small: true }) : null,
      isAdmin() ? h("a", { class: "btn small", href: clipUrl(cam.mac, c), title: "the camera's MPEG-TS (video and audio)" }, "↓") : null));
  }

  function play(c) {
    const v = h("video", { controls: true, autoplay: true, preload: "auto" });
    const msg = h("p", { class: "muted" }, "Fetching the recording from the camera (this takes a while for long clips)…");
    v.addEventListener("loadeddata", () => msg.remove());
    v.addEventListener("error", () => { msg.textContent = "The browser cannot play it here (is ffmpeg installed for unicli-web?): download it instead."; msg.className = "warn"; });
    v.src = clipUrl(cam.mac, c, "mp4");
    dialog(`${cam.name}: ${fmt.datetime(c.start)}`, [msg, v], { wide: true, onClose: () => { v.pause(); v.removeAttribute("src"); v.load(); } });
  }

  async function archive() {
    const a = await call("camera_archive");
    put(arch, dl([["Archive", a.enabled ? pill("on", "ok") : pill("off", "dim")], ["Directory", h("span", { class: "mono" }, a.dir)],
      ["Kept", `${a.keep_days} days, at least ${a.min_free_gb} GB free`], ["Free space", fmt.bytes(a.free)],
      ...a.cameras.map(c => [c.name, `${c.clips} clips, ${fmt.bytes(c.bytes)}${c.newest ? `, newest ${fmt.ago(c.newest)}` : ""}`])]),
    isAdmin() ? btn("Change…", () => formDialog("Clip archive", [
      { name: "enabled", label: "Archive every clip", type: "bool", value: a.enabled },
      { name: "keep_days", label: "Keep (days)", type: "number", value: a.keep_days },
      { name: "min_free_gb", label: "Keep free (GB)", type: "number", value: a.min_free_gb, step: "0.5" },
    ], v => call("camera_archive", v).then(() => { toast("saved", "ok"); archive(); }), { intro: "Only root may change the directory." }), { small: true }) : null);
  }

  await load();
  if (isAdmin()) await act(archive, "archive");
  else put(arch, h("div", { class: "muted" }, "Admins only."));
  ctx.every(() => act(load), 60000);
}
