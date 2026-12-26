import assert from "node:assert/strict";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import test from "node:test";
import { frontendHost } from "../lib/keys.mjs";
import { createIssuer, ready } from "../lib/license.mjs";

const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }), ed = generateKeyPairSync("ed25519");
const pk = "pk_test_" + Buffer.from("demo.clerk.accounts.dev$").toString("base64");
const env = { NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: pk, CLERK_SECRET_KEY: "sk_test_x", CLERK_JWT_KEY: rsa.publicKey.export({ format: "pem", type: "spki" }).replace(/\n/g, "\\n"),
  LICENSE_PRIVATE_KEY: ed.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64") };
const issue = createIssuer(env), b = x => Buffer.from(JSON.stringify(x)).toString("base64url");
function token(extra = {}, key = rsa.privateKey) {
  const now = Math.floor(Date.now() / 1000);
  const t = `${b({ alg: "RS256", typ: "JWT", kid: "k", cat: "cl_B7d4PD111AAA" })}.${b({ iss: "https://demo.clerk.accounts.dev", sub: "user_1", sid: "sess_1", v: 2, iat: now - 5, nbf: now - 5, exp: now + 60, ...extra })}`;
  return `${t}.${sign("RSA-SHA256", Buffer.from(t), key).toString("base64url")}`;
}
const ask = t => issue(new Request("http://localhost/v1/license", { method: "POST", headers: t ? { Authorization: `Bearer ${t}` } : {} }));
async function claims(r) {
  assert.equal(r.status, 200);
  const [body, sig] = (await r.json()).license.split(".");
  assert.ok(verify(null, Buffer.from(body), ed.publicKey, Buffer.from(sig, "base64url")));
  return JSON.parse(Buffer.from(body, "base64url"));
}

test("a signed-in free user gets a free licence", async () => {
  const c = await claims(await ask(token()));
  assert.deepEqual([c.sub, c.plan, c.features], ["user_1", "free", []]);
});
test("a paying user gets the Pro features", async () => {
  const c = await claims(await ask(token({ pla: "u:pro" })));
  assert.equal(c.plan, "pro");
  assert.ok(c.features.includes("deep-scan") && c.exp - c.iat === 7 * 86400);
});
test("another plan, or an organisation's name, isn't mistaken for Pro", async () => {
  assert.equal((await claims(await ask(token({ pla: "u:professional" })))).plan, "free");
});
test("no token, a forged one, an old one and one from another app are refused", async () => {
  const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey, past = Math.floor(Date.now() / 1000) - 900;
  for (const t of [null, "junk", token({ pla: "u:pro" }, other), token({ exp: past, iat: past - 60, nbf: past - 60 }), token({ azp: "https://evil.example" })])
    assert.equal((await ask(t)).status, 401);
});
test("a token from the desktop app's own address is accepted", async () => {
  assert.equal((await ask(token({ azp: "argus-app://app" }))).status, 200);
});
test("without its settings it refuses, and gives nobody a licence", async () => {
  assert.equal(ready({}), false);
  assert.equal((await createIssuer({})(new Request("http://localhost/v1/license", { method: "POST" }))).status, 503);
});
test("answers are never cached", async () => {
  assert.equal((await ask(token())).headers.get("cache-control"), "no-store");
});
test("only a real Clerk key gives an address", () => {
  assert.equal(frontendHost(pk), "demo.clerk.accounts.dev");
  for (const k of ["", "junk", "sk_test_abc", "pk_test_" + Buffer.from('x"><script>$').toString("base64"), "pk_test_" + Buffer.from("a.dev; script-src *$").toString("base64")]) assert.equal(frontendHost(k), "");
});
