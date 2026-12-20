// UniCLI web: talking to unicli-web (which passes calls on to the UniCLI service).
import { toast } from "./ui.js";

export const session = { user: null, role: null, csrf: null, version: "" };
export const isAdmin = () => session.role === "admin";
let onLoggedOut = () => {};
export function whenLoggedOut(fn) { onLoggedOut = fn; }

async function request(url, opts = {}) {
  const r = await fetch(url, { credentials: "same-origin", cache: "no-store", ...opts });
  let body = null;
  try { body = await r.json(); } catch { /* not JSON */ }
  if (r.status === 401 && url !== "/api/login") { session.user = null; onLoggedOut(); }
  if (!r.ok) throw new Error(body?.error || `${r.status} ${r.statusText}`);
  return body;
}

export async function loadSession() {
  try { Object.assign(session, await request("/api/session")); return true; } catch { return false; }
}

export async function login(user, password) {
  Object.assign(session, await request("/api/login", { method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ user, password }) }));
}

export async function logout() {
  try { await request("/api/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); }
  finally { session.user = null; }
}

// One API method of the UniCLI service: call("devices"), call("set_port", {...}).
export async function call(method, params = {}) {
  const r = await request("/api/call", { method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": session.csrf || "" },
    body: JSON.stringify({ method, params }) });
  return r.result;
}

let methodsCache = null;
export async function methods() {
  if (!methodsCache) methodsCache = await request("/api/methods");
  return methodsCache;
}

// A change or command for a device: queue it, then wait (as the CLI does) until
// the device has it. Reports in toasts; returns the call's result.
export async function change(method, params, what, opts = {}) {
  const r = await call(method, params);
  if (opts.wait === false || !r || !r.mac) { toast(`${what}: done`, "ok"); return r; }
  const t = toast(`${what}: waiting for the device…`, "info", 120000);
  try {
    const w = await call("wait", { device: r.mac, timeout: opts.timeout || 60, kick: true });
    t.remove();
    if (w.ok) toast(`${what}: done`, "ok");
    else toast(`${what}: still ${w.status}; the service keeps trying`, "warn", 9000);
  } catch (e) { t.remove(); toast(`${what}: ${e.message}`, "bad"); }
  return r;
}

// Run something and report a failure in a toast (for buttons).
export async function act(fn, label) {
  try { return await fn(); } catch (e) { toast(`${label ? label + ": " : ""}${e.message}`, "bad"); return undefined; }
}
