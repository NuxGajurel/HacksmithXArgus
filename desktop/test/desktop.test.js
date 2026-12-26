import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import test from "node:test";
import { readLicense } from "../src/license.js";
import { reportHtml } from "../src/report.js";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { clean, DEFAULTS, due } from "../src/schedule.js";
import { download, newer, readRelease, safeUrl } from "../src/update.js";

const { privateKey, publicKey } = generateKeyPairSync("ed25519"), pub = publicKey.export({ format: "der", type: "spki" }).toString("base64"), now = 1_800_000_000_000, s = now / 1000;
const make = (extra = {}, key = privateKey) => { const b = Buffer.from(JSON.stringify({ v: 1, sub: "u", plan: "pro", features: ["deep-scan"], iat: s, exp: s + 100, ...extra })).toString("base64url"); return `${b}.${sign(null, Buffer.from(b), key).toString("base64url")}`; };

test("a signed licence works until it runs out", () => {
  assert.deepEqual(readLicense(make(), pub, now).features, ["deep-scan"]);
  assert.equal(readLicense(make(), pub, now + 100_000), null);
  assert.equal(readLicense(make(), pub, now - 2 * 86_400_000), null);
});
test("a changed or home-made licence is refused", () => {
  const [, sig] = make().split("."), forged = Buffer.from(JSON.stringify({ v: 1, sub: "u", plan: "pro", features: ["x"], iat: s, exp: s + 9e9 })).toString("base64url");
  for (const t of [`${forged}.${sig}`, make({}, generateKeyPairSync("ed25519").privateKey), "", null, "a.b", make() + ".x"]) assert.equal(readLicense(t, pub, now), null);
  assert.equal(readLicense(make(), "", now), null);
});
test("automatic scans run when due, and catch up after the computer was off", () => {
  const on = { ...DEFAULTS, auto: true, lastAuto: now };
  assert.ok(!due(on, now + 23 * 3.6e6) && due(on, now + 24 * 3.6e6) && due(on, now + 9e9) && due(on, now - 1));
  assert.ok(!due({ ...on, every: "weekly" }, now + 25 * 3.6e6) && !due({ ...on, auto: false }, now + 9e9));
});
test("only known settings are accepted", () => {
  const c = clean({}, { auto: "yes", every: "hourly", lastAuto: 5, startWithWindows: true, evil: 1 });
  assert.deepEqual(c, { ...DEFAULTS, startWithWindows: true });
});
test("the report escapes hostile text and keeps uncertain findings labelled", () => {
  const bad = '<img src=x onerror="alert(1)">';
  const h = reportHtml("CASE-1", { status: "complete", statement: bad, integrity: true, backends: { reviewer: bad }, findings: [{ title: bad, verdict: "UNCERTAIN", technique: "T1", detail: bad, alternative: bad }, { title: "gone", verdict: "REJECTED" }] }, { check: { at: "2026-12-26T10:00:00", items: [{ label: bad, state: "look", detail: bad }] }, log: [{ at: "2026-12-26T10:00:00", text: bad }] });
  assert.ok(!h.includes("<img") && h.includes("Uncertain") && !h.includes("gone") && h.includes("1 other claim was rejected"));
});

const BASE = "https://argus.test/update.json", bytes = Buffer.from("installer"), RELEASE = { v: 1, kind: "argus-release", version: "0.3.0", url: "/download", sha256: createHash("sha256").update(bytes).digest("hex"), size: bytes.length, notes: ["Faster"] };
const announce = (extra = {}, key = privateKey) => { const b = Buffer.from(JSON.stringify({ ...RELEASE, ...extra })).toString("base64url"); return `${b}.${sign(null, Buffer.from(b), key).toString("base64url")}`; };
test("an update needs our signature and a safe address", () => {
  assert.equal(readRelease(announce(), pub, BASE).url, "https://argus.test/download");
  const [, sig] = announce().split("."), forged = Buffer.from(JSON.stringify({ ...RELEASE, url: "https://evil.test/x.exe" })).toString("base64url");
  for (const x of [`${forged}.${sig}`, announce({}, generateKeyPairSync("ed25519").privateKey), announce({ url: "http://evil.test/x.exe" }), announce({ url: "file:///c:/x.exe" }), announce({ sha256: "x" }), announce({ version: "9" }), announce({ kind: "licence" }), make(), "", null, "a.b"]) assert.equal(readRelease(x, pub, BASE), null);
  assert.equal(readRelease(announce(), "", BASE), null);
  assert.equal(safeUrl("http://localhost:3000/update.json"), "http://localhost:3000/update.json");
});
test("only a higher version counts as an update", () => {
  assert.ok(newer("0.10.0", "0.9.9") && newer("1.0.0", "0.99.0") && !newer("0.2.0", "0.2.0") && !newer("0.1.9", "0.2.0"));
});
test("a download that isn't the signed file is refused", async () => {
  const dir = mkdtempSync(join(tmpdir(), "argus-")), path = join(dir, "x.exe"), get = b => new Response(b), r = readRelease(announce(), pub, BASE);
  try {
    assert.equal(await download(get(bytes), r, path), true); assert.deepEqual(readFileSync(path), bytes);
    for (const b of ["installeR", "install", "installer and more"]) assert.equal(await download(get(b), r, path), false);
    assert.equal(await download(new Response("installer", { status: 404 }), r, path), false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
