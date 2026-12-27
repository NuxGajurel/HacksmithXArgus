// The desktop shell. The page only ever talks to argus-app://app; this process passes its calls on to the local engine
// with a key made fresh at every start, so no website and no other program can drive HACKSMITH.
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { readFile } from "node:fs/promises";
import { createServer } from "node:net";
import { join } from "node:path";
import { createClerkBridge } from "@clerk/electron";
import { storage } from "@clerk/electron/storage";
import { app, BrowserWindow, dialog, ipcMain, Menu, nativeImage, nativeTheme, net, Notification, protocol, safeStorage, session, shell, Tray } from "electron";
import { FREE, PRO_KINDS, readLicense } from "./license.js";
import { reportHtml } from "./report.js";
import { clean, DEFAULTS, due } from "./schedule.js";
import { download, newer, readRelease, safeUrl } from "./update.js";

const SCHEME = "argus-app", ORIGIN = `${SCHEME}://app`, HOME = "MY-COMPUTER";
const CASE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,39}$/;
const config = JSON.parse(readFileSync(join(__dirname, "../config.json"), "utf8"));
const accounts = !!(config.clerkPublishableKey && config.cloudUrl && config.licensePublicKey);
const clerkHost = Buffer.from(config.clerkPublishableKey.split("_")[2] || "", "base64").toString().replace(/\$$/, "");
// The app was called ARGUS before 0.3.0. People who had it keep their folder, so no case, setting or sign-in is lost.
const old = join(app.getPath("appData"), "ARGUS");
if (!app.commandLine.hasSwitch("user-data-dir") && existsSync(join(old, "data"))) app.setPath("userData", old);
const clerk = createClerkBridge({ storage: storage(), renderer: { scheme: SCHEME, host: "app" } });

let win, tray, engine, port, key, up, quitting = false, restarts = 0, license = null, licenseText = "", settings = { ...DEFAULTS }, seen = null, told = false, working = false, release = null, looked = 0, update = { status: "idle" };
const file = n => join(app.getPath("userData"), n);
const save = (n, data) => { writeFileSync(file(n + ".new"), data); renameSync(file(n + ".new"), file(n)); };
const load = n => existsSync(file(n)) ? readFileSync(file(n)) : null;
const current = () => license && license.until > Date.now() ? license : (license = readLicense(licenseText, config.licensePublicKey)) || FREE;
const has = f => current().features.includes(f);
const state = () => ({ accounts, clerkKey: accounts ? config.clerkPublishableKey : "", plan: current().plan, features: [...current().features], until: current().until, signedIn: !!current().sub, settings, version: app.getVersion(), update });
const changed = () => { if (win && !win.isDestroyed()) win.webContents.send("argus:changed", state()); };

// ---- the engine ----
const freePort = () => new Promise((ok, no) => { const s = createServer(); s.on("error", no); s.listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => ok(p)); }); });
async function startEngine() {
  port = await freePort(); key = randomBytes(32).toString("hex");
  const data = file("data"); mkdirSync(data, { recursive: true });
  const env = { ...process.env, PORT: String(port), ARGUS_KEY: key, ARGUS_DATA: data, PYTHONUTF8: "1" };
  const [cmd, args] = app.isPackaged ? [join(process.resourcesPath, "engine", "argus-engine.exe"), []] : ["py", [join(process.env.ARGUS_SOURCE || join(__dirname, "../.."), "argus.py")]];
  engine = spawn(cmd, args, { env, windowsHide: true, stdio: ["pipe", "ignore", "pipe"] });
  let err = ""; engine.stderr.on("data", d => { err = (err + d).slice(-4000); });
  const me = engine, dead = new Promise(ok => { me.on("error", ok); me.on("exit", ok); });
  dead.then(() => { if (err) console.error(err); if (quitting || me !== engine) return; engine = null; if (restarts++ < 3) (up = startEngine()).then(() => win?.reload()).catch(fail); else fail(); });
  for (let i = 0; i < 1200 && engine === me; i++) { if ((await ask("/api/cases").catch(() => null))?.ok) return; await new Promise(r => setTimeout(r, 125)); }
  throw new Error("engine did not start");
}
const fail = () => { if (!quitting) { dialog.showErrorBox("HACKSMITH can't start its scanner", "Your antivirus may have stopped part of HACKSMITH. Restart HACKSMITH, and reinstall it if this keeps happening."); app.quit(); } };
const ask = (path, o = {}) => net.fetch(`http://127.0.0.1:${port}${path}`, { ...o, headers: { ...o.headers, "X-Argus-Key": key, ...(o.method === "POST" ? { "X-Argus": "1" } : {}) } });
const act = (name, body) => ask("/api/act?case=" + encodeURIComponent(name), { method: "POST", body: JSON.stringify(body) }).then(r => r.ok, () => false);

// ---- the page ----
// The page itself comes straight from disk, so the window opens at once. Only its questions wait for the engine.
const FILES = { "/": ["dashboard.html", "text/html"], "/stage.js": ["stage.js", "text/javascript"], "/vendor/three.module.js": ["vendor/three.module.js", "text/javascript"], "/vendor/three.core.js": ["vendor/three.core.js", "text/javascript"], "/vendor/Geist.woff2": ["vendor/Geist.woff2", "font/woff2"] };
const pageDir = () => app.isPackaged ? join(process.resourcesPath, "engine", "_internal") : process.env.ARGUS_SOURCE || join(__dirname, "../..");
function csp(html) {
  const hashes = [...html.matchAll(/<script(?:\s+type="module")?>([\s\S]*?)<\/script>/g)].map(m => `'sha256-${createHash("sha256").update(m[1]).digest("base64")}'`).join(" ");
  const c = accounts ? `https://${clerkHost}` : "", cf = accounts ? "https://challenges.cloudflare.com" : "";
  return `default-src 'none'; script-src 'self' ${hashes} ${c} ${c && "https://*.protect.clerk.com"} ${cf}; connect-src 'self' ${c} ${c && "https://*.protect.clerk.com:*"}; img-src 'self' data: blob: ${accounts ? "https://img.clerk.com" : ""}; style-src 'self' 'unsafe-inline'; font-src 'self' data:; worker-src 'self' blob:; frame-src ${cf || "'none'"}; form-action 'self'; base-uri 'none'`;
}
async function serve(request) {
  const u = new URL(request.url);
  if (u.host !== "app") return new Response("", { status: 404 });
  if (u.pathname === "/account.js") return new Response(readFileSync(join(__dirname, "account.js")), { headers: { "Content-Type": "text/javascript; charset=utf-8" } });
  const post = request.method === "POST", own = !post && FILES[u.pathname];
  if (own) {
    const body = await readFile(join(pageDir(), own[0])), headers = { "Content-Type": own[1] + (own[1].startsWith("text/") ? "; charset=utf-8" : ""), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
    return new Response(body, { headers: u.pathname === "/" ? { ...headers, "Content-Security-Policy": csp(body.toString()) } : headers });
  }
  let body;
  if (post) {
    body = Buffer.from(await request.arrayBuffer());
    if (u.pathname === "/api/act") {
      let kind; try { kind = JSON.parse(body.toString()).kind; } catch { return new Response("{}", { status: 400 }); }
      if (kind === "folder") return new Response("{}", { status: 403 });       // only through the folder picker
      if (PRO_KINDS[kind] && !has(PRO_KINDS[kind])) return new Response("{}", { status: 402 });
    }
  } else if (request.method !== "GET") return new Response("", { status: 405 });
  await up?.catch(() => null);
  const r = await ask(u.pathname + u.search, { method: post ? "POST" : "GET", body, headers: request.headers.get("X-Argus") ? { "X-Argus": "1" } : {} }).catch(() => null);
  if (!r) return new Response("{}", { status: 503 });
  const headers = { "Content-Type": r.headers.get("Content-Type") || "application/octet-stream", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
  if (u.pathname === "/api/overview" && r.ok && !has("history")) { const d = await r.json(); return new Response(JSON.stringify({ ...d, history: [], locked: d.history.length }), { headers }); }
  return new Response(r.body, { status: r.status, headers });
}
const outside = url => { if (/^https:\/\//i.test(url) || url === "windowsdefender://threat") shell.openExternal(url); };
const bar = dark => ({ color: dark ? "#0f0f10" : "#ffffff", symbolColor: dark ? "#f4f4f3" : "#121212", height: 48 });

function openWindow() {
  if (win && !win.isDestroyed()) { win.show(); win.focus(); return; }
  win = new BrowserWindow({ width: 1240, height: 820, minWidth: 860, minHeight: 600, show: false, title: "HACKSMITH", icon: join(__dirname, "icon.png"), backgroundColor: bar(nativeTheme.shouldUseDarkColors).color, titleBarStyle: "hidden", titleBarOverlay: bar(nativeTheme.shouldUseDarkColors),
    webPreferences: { preload: join(__dirname, "preload.cjs"), contextIsolation: true, sandbox: true, nodeIntegration: false } });
  win.once("ready-to-show", () => win.show());
  win.webContents.setWindowOpenHandler(({ url }) => { outside(url); return { action: "deny" }; });
  for (const e of ["will-navigate", "will-redirect"]) win.webContents.on(e, (ev, url) => { if (!url.startsWith(ORIGIN + "/")) { ev.preventDefault(); outside(url); } });
  win.on("focus", () => { if (looked && !update.version && Date.now() - looked > 5 * 60_000) checkUpdate(); });   // coming back to the window is a good moment to look
  win.on("close", e => {
    if (quitting || !(settings.auto && has("auto-protect"))) return;
    e.preventDefault(); win.hide();
    if (!told) { told = true; note("HACKSMITH is still protecting this computer", "Find it next to the clock. Right-click it to quit."); }
  });
  win.loadURL(ORIGIN + "/");
}
// Run from source, Windows would add a Start menu entry called "Electron" that opens an empty window.
const note = (title, body) => { if (!app.isPackaged) return; const n = new Notification({ title, body, icon: join(__dirname, "icon.png") }); n.on("click", openWindow); n.show(); };

// ---- automatic protection ----
async function tick() {
  if (settings.auto && has("auto-protect") && due(settings) && await act(HOME, { kind: "scan" })) { settings.lastAuto = Date.now(); save("settings.json", JSON.stringify(settings)); changed(); }
  const d = await ask("/api/act?case=" + HOME).then(r => r.json()).catch(() => null);
  if (!d) return;
  working = d.busy.length > 0;
  const fresh = seen === null ? [] : d.log.slice(seen).filter(e => e.alert || e.say);
  seen = d.log.length;
  if (fresh.length && !win?.isFocused()) note(fresh.some(e => e.alert) ? "HACKSMITH found something" : "HACKSMITH has finished", fresh.at(-1).text);
}

// ---- updates ----
const setUpdate = next => { update = next; changed(); };
const ready = (status = "available") => ({ status, version: release.version, notes: release.notes });
async function checkUpdate() {
  const from = safeUrl(config.updateUrl);
  if (!from || ["checking", "downloading", "installing"].includes(update.status)) return;
  setUpdate({ status: "checking" }); release = null; looked = Date.now();
  let text;
  try { const r = await net.fetch(from, { cache: "no-store", credentials: "omit", signal: AbortSignal.timeout(15_000) }); if (!r.ok) throw 0; text = (await r.json()).release; } catch { return setUpdate({ status: "unreachable" }); }
  const found = readRelease(text, config.updatePublicKey, from);
  if (!found) return setUpdate({ status: "refused" });
  if (!newer(found.version, app.getVersion())) return setUpdate({ status: "current" });
  release = found; setUpdate(ready());
  if (!win?.isFocused()) note(`HACKSMITH ${found.version} is ready`, "Open HACKSMITH and press Update now.");
}
async function installUpdate() {
  if (!release || !app.isPackaged || ["downloading", "installing"].includes(update.status)) return "refused";
  if (working) return "busy";                                                      // never cut off a scan or a fix
  const wanted = release, dir = file("updates"), path = join(dir, `HACKSMITH-Setup-${wanted.version}.exe`); let shown = 0;
  setUpdate(ready("downloading"));
  try {
    rmSync(dir, { recursive: true, force: true }); mkdirSync(dir, { recursive: true });
    const r = await net.fetch(wanted.url, { cache: "no-store", credentials: "omit" });
    if (!await download(r, wanted, path, part => { if (part - shown > .02) { shown = part; setUpdate({ ...ready("downloading"), part }); } })) throw 0;
  } catch { rmSync(dir, { recursive: true, force: true }); setUpdate(ready("broken")); return "broken"; }
  if (working) { setUpdate(ready()); return "busy"; }
  setUpdate(ready("installing"));
  const setup = spawn(path, ["--updated", "/S", "--force-run"], { detached: true, stdio: "ignore" });
  if (!await new Promise(ok => { setup.on("spawn", () => ok(true)); setup.on("error", () => ok(false)); })) { setUpdate(ready("broken")); return "broken"; }
  setup.unref(); setTimeout(() => { quitting = true; app.quit(); }, 900);           // the installer opens the new version
  return "installing";
}

// ---- what the page may ask for ----
const handle = (name, f) => ipcMain.handle("argus:" + name, (e, ...a) => {
  if (e.senderFrame !== win?.webContents.mainFrame || !e.senderFrame.url.startsWith(ORIGIN + "/")) throw new Error("refused");
  return f(...a);
});
function keep(text) {
  licenseText = text; license = null;
  if (text && safeStorage.isEncryptionAvailable()) save("license", safeStorage.encryptString(text)); else rmSync(file("license"), { force: true });
  changed();
}
handle("state", state);
handle("sign-in", async token => {
  if (!accounts || typeof token !== "string") return false;
  const r = await net.fetch(new URL("/v1/license", config.cloudUrl).href, { method: "POST", headers: { Authorization: `Bearer ${token}` }, credentials: "omit" }).catch(() => null);
  if (!r?.ok) return false;                                                        // offline: the saved licence keeps working until it runs out
  const { license: text } = await r.json();
  if (!readLicense(text, config.licensePublicKey)) return false;
  keep(text); return true;
});
handle("sign-out", () => { if (licenseText) keep(""); });
handle("settings", patch => {
  const next = clean(settings, patch);
  if (next.auto && !settings.auto && !has("auto-protect")) return false;
  settings = next; save("settings.json", JSON.stringify(settings));
  if (app.isPackaged) app.setLoginItemSettings({ openAtLogin: settings.startWithWindows, args: ["--hidden"] });
  changed(); return true;
});
handle("folder-scan", async name => {
  if (!CASE.test(name)) return "refused";
  if (!has("deep-scan")) return "locked";
  const r = await dialog.showOpenDialog(win, { title: "Choose a folder or drive to scan", buttonLabel: "Scan this", properties: ["openDirectory"] });
  return r.canceled ? "cancelled" : await act(name, { kind: "folder", ids: [r.filePaths[0]] }) ? "started" : "busy";
});
handle("pdf", async name => {
  if (!CASE.test(name)) return "refused";
  if (!has("pdf-report")) return "locked";
  const q = "?case=" + name, [trace, acts] = await Promise.all(["/api/trace", "/api/act"].map(p => ask(p + q).then(r => r.json())));
  const r = await dialog.showSaveDialog(win, { defaultPath: join(app.getPath("documents"), `HACKSMITH-${name}.pdf`), filters: [{ name: "PDF", extensions: ["pdf"] }] });
  if (r.canceled) return "cancelled";
  writeFileSync(r.filePath, await toPdf(reportHtml(name, trace, acts))); shell.showItemInFolder(r.filePath); return "saved";
});
handle("upgrade", () => { if (accounts) shell.openExternal(new URL("/upgrade", config.cloudUrl).href); return accounts; });
handle("update-check", checkUpdate);
handle("update-install", installUpdate);
handle("extension", () => { shell.openExternal(new URL("/#chrome", config.cloudUrl || config.updateUrl).href); });
handle("open-data", () => { shell.openPath(file("data")); });
handle("theme", dark => { win.setTitleBarOverlay(bar(!!dark)); });

async function toPdf(html) {
  const w = new BrowserWindow({ show: false, webPreferences: { javascript: false, sandbox: true, partition: "report" } });
  try {
    await w.loadURL("data:text/html;charset=utf-8;base64," + Buffer.from(html).toString("base64"));
    return await w.webContents.printToPDF({ pageSize: "A4", margins: { top: .7, bottom: .7, left: .7, right: .7 }, displayHeaderFooter: true, headerTemplate: "<span></span>", footerTemplate: '<div style="font:8px Segoe UI;width:100%;text-align:right;padding-right:50px;color:#5c5852">Page <span class="pageNumber"></span> of <span class="totalPages"></span></div>' });
  } finally { w.destroy(); }
}

if (clerk.isPrimaryInstance) {
  app.setAppUserModelId("app.argus.desktop");
  app.on("second-instance", openWindow);
  app.on("before-quit", () => { quitting = true; clerk.cleanup(); });
  app.on("will-quit", () => { engine?.stdin.end(); });                             // the engine stops when its input closes
  app.on("window-all-closed", () => app.quit());
  app.whenReady().then(async () => {
    try { settings = { ...DEFAULTS, ...JSON.parse(load("settings.json") || "{}") }; } catch { /* a damaged file means default settings */ }
    try { const l = load("license"); if (l && accounts) licenseText = safeStorage.decryptString(l); } catch { /* sign in again */ }
    const before = load("version")?.toString(); save("version", app.getVersion());
    if (before && newer(app.getVersion(), before)) update = { status: "idle", updated: true };
    try { rmSync(file("updates"), { recursive: true, force: true }); } catch { /* the installer may still be closing */ }
    session.defaultSession.setPermissionRequestHandler((_w, what, done) => done(what === "clipboard-sanitized-write"));
    session.defaultSession.setPermissionCheckHandler((_w, what) => what === "clipboard-sanitized-write");
    if (app.isPackaged && settings.startWithWindows) app.setLoginItemSettings({ openAtLogin: true, args: ["--hidden"] }); // the program file may have a new name
    Menu.setApplicationMenu(null);
    protocol.handle(SCHEME, serve);
    up = startEngine();
    if (!process.argv.includes("--hidden") || !(settings.auto && has("auto-protect"))) openWindow();
    tray = new Tray(nativeImage.createFromPath(join(__dirname, "icon.png")).resize({ width: 16, height: 16 }));
    tray.setToolTip("HACKSMITH"); tray.on("click", openWindow);
    tray.setContextMenu(Menu.buildFromTemplate([{ label: "Open HACKSMITH", click: openWindow }, { label: "Scan for viruses now", click: () => act(HOME, { kind: "scan" }) }, { type: "separator" }, { label: "Quit HACKSMITH", click: () => app.quit() }]));
    await up; await tick(); setInterval(tick, 5000);
    if (!update.updated) checkUpdate(); setInterval(checkUpdate, 6 * 3600_000);
  }).catch(e => { console.error(e); fail(); });
}
