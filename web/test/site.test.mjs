import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import { engine } from "../lib/engine.mjs";
import { split } from "../tools/sync.mjs";
const at = p => new URL(p, import.meta.url), on = { ARGUS_ENGINE: "http://127.0.0.1:8766" };

test("the site only reaches an engine on this computer, and never from Vercel or another machine", () => {
  assert.equal(engine(on, "localhost:3000"), "http://127.0.0.1:8766");
  assert.equal(engine({ ...on, VERCEL: "1" }, "localhost:3000"), "");
  for (const host of ["argus.vercel.app", "10.20.8.68:3000", "localhost.evil.example", "", null]) assert.equal(engine(on, host), "");
  for (const url of ["http://evil.example", "http://127.0.0.1:8766@evil.example", "http://127.0.0.1:8766/x", ""]) assert.equal(engine({ ARGUS_ENGINE: url }, "localhost"), "");
});
test("the website shows the same interface as the app", { skip: !existsSync(at("../../dashboard.html")) }, () => {
  for (const [name, text] of Object.entries(split(readFileSync(at("../../dashboard.html"), "utf8")))) assert.equal(readFileSync(at(`../public/${name}`), "utf8"), text, `${name} is out of date: run npm run sync`);
  assert.equal(readFileSync(at("../public/stage.js"), "utf8"), readFileSync(at("../../stage.js"), "utf8"));
  assert.equal(readFileSync(at("../lib/auth.jsx"), "utf8"), readFileSync(at("../../desktop/src/auth.jsx"), "utf8"));
});
test("the Chrome extension on offer is a complete package", () => {
  const zip = readFileSync(at("../public/hacksmith-chrome.zip")), page = readFileSync(at("../app/chrome.jsx"), "utf8");
  assert.ok(page.includes('href="/hacksmith-chrome.zip"') && zip.subarray(0, 4).toString("latin1") === "PK\x03\x04");
  for (const name of ["manifest.json", "background.js", "popup.html", "warning.html"]) assert.ok(zip.includes(name), name);
});
test("the theme script is the only fixed script allowed on the account pages, and it works", async () => {
  const { THEME, THEME_HASH } = await import("../lib/theme.mjs"), { createHash } = await import("node:crypto"), { runInNewContext } = await import("node:vm");
  assert.equal(THEME_HASH, `'sha256-${createHash("sha256").update(THEME).digest("base64")}'`);
  const proxy = readFileSync(at("../proxy.js"), "utf8");
  for (const path of ["/upgrade/", "/account/", "/sign-in/", "/sign-up/"]) assert.ok(proxy.includes(`"${path}:path*"`), path);
  for (const [saved, dark, want] of [["dark", false, "dark"], ["light", true, "light"], [null, true, "dark"], ["<x>", false, "light"]]) {
    const dataset = {}, box = { matchMedia: () => ({ matches: dark, addEventListener() {} }), document: { documentElement: { dataset } }, localStorage: { getItem: () => saved }, addEventListener() {}, dispatchEvent() {}, Event }; box.window = box;
    runInNewContext(THEME.replace("siteTheme();m", "window.siteTheme();m").replace(",siteTheme);addEventListener", ",window.siteTheme);addEventListener").replace('"storage",siteTheme', '"storage",window.siteTheme'), box);
    assert.equal(dataset.theme, want);
  }
});
test("the demo is one complete run and names no real computer", () => {
  const d = JSON.parse(readFileSync(at("../public/demo.json"), "utf8"));
  assert.ok(d.trace.status === "complete" && d.phases.length === d.trace.entries.length && d.trace.plan.every(p => !p.done));
  assert.ok(!/C:\\\\Users\\\\(?!Public|Default)[A-Z]{3,}/.test(JSON.stringify(d)));
});
test("completed cases can copy a plain-text summary", () => {
  const page = readFileSync(at("../public/argus.html"), "utf8");
  const app = readFileSync(at("../public/argus-app.js"), "utf8");
  assert.ok(page.includes('id="copy"'));
  assert.ok(app.includes('HACKSMITH case: ${cur()}'));
  assert.ok(app.includes('Copy summary') && app.includes('copy.*(summary|findings)'));
});
test("the connection passes calls to the engine beside it, and nothing at all for outsiders", async () => {
  const { createServer } = await import("node:http"), { GET, POST } = await import("../app/api/[...path]/route.js"), got = [];
  const fake = createServer((q, s) => { let b = ""; q.on("data", d => b += d).on("end", () => { got.push([q.method, q.url, q.headers["x-argus"], b]); s.writeHead(202, { "Content-Type": "application/json" }).end("{}"); }); });
  await new Promise(r => fake.listen(0, "127.0.0.1", r));
  process.env.ARGUS_ENGINE = `http://127.0.0.1:${fake.address().port}`;
  const call = (fn, path, host, init = {}) => fn(new Request(`http://${host}/api/${path}`, { ...init, headers: { host, ...init.headers } }), { params: Promise.resolve({ path: path.split("?")[0].split("/") }) });
  try {
    assert.equal((await call(POST, "act?case=A", "localhost:3000", { method: "POST", headers: { "X-Argus": "1" }, body: "{}" })).status, 202);
    assert.deepEqual(got, [["POST", "/api/act?case=A", "1", "{}"]]);
    assert.deepEqual(await (await call(GET, "mode", "argus.vercel.app")).json(), { local: false });
    assert.equal((await call(POST, "act?case=A", "argus.vercel.app", { method: "POST", body: "{}" })).status, 404);
    assert.equal((await call(GET, "../x", "localhost:3000")).status, 404);
    assert.equal(got.length, 1);
  } finally { fake.close(); delete process.env.ARGUS_ENGINE; }
});
test("in public the download, also the app's updates, comes from the public link", async () => {
  const { GET } = await import("../app/download/route.js"), get = () => GET(new Request("https://x.vercel.app/download", { headers: { host: "x.vercel.app" } }));
  assert.equal(get().status, 404);
  try {
    process.env.DOWNLOAD_URL = "https://github.com/a/b/releases/latest/download/HACKSMITH-Setup.exe";
    assert.deepEqual([get().status, get().headers.get("location")], [302, process.env.DOWNLOAD_URL]);
    process.env.DOWNLOAD_URL = "http://evil.example/x.exe"; assert.equal(get().status, 404);
  } finally { delete process.env.DOWNLOAD_URL; }
});
test("sign-in works without a setting, and a broken setting can't switch it off", async () => {
  const { frontendHost, publicKey } = await import("../lib/keys.mjs"), own = publicKey({}), other = `pk_test_${Buffer.from("a.clerk.accounts.dev$").toString("base64")}`;
  assert.ok(frontendHost(own));
  for (const bad of ["", "x", "NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY=" + own, `"${own}"`]) assert.equal(publicKey({ NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: bad }), own);
  assert.equal(publicKey({ NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: ` ${other}\n` }), other);
});
