// Makes the key pair that signs licences. The private half stays in web/.env.local; the public half goes into the desktop app.
import { generateKeyPairSync } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
const env = new URL("../.env.local", import.meta.url), conf = new URL("../../desktop/config.json", import.meta.url);
const old = existsSync(env) ? readFileSync(env, "utf8") : readFileSync(new URL("../.env.example", import.meta.url), "utf8");
if (/^LICENSE_PRIVATE_KEY=\S/m.test(old)) { console.log("web/.env.local already has a licence key. Nothing changed."); process.exit(0); }
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const line = `LICENSE_PRIVATE_KEY=${privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")}`;
writeFileSync(env, /^LICENSE_PRIVATE_KEY=/m.test(old) ? old.replace(/^LICENSE_PRIVATE_KEY=.*$/m, line) : `${old.trimEnd()}\n${line}\n`);
const c = JSON.parse(readFileSync(conf, "utf8"));
c.licensePublicKey = publicKey.export({ format: "der", type: "spki" }).toString("base64");
writeFileSync(conf, JSON.stringify(c, null, 2) + "\n");
console.log("Saved the private key in web/.env.local and the public key in desktop/config.json.");
