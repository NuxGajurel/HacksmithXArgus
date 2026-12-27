// Announces a new version to installed copies: node release.mjs <installer.exe> "What changed" "Another change"
// The private key stays in desktop/.env.local. The signed note goes to web/public/update.json, which the website serves.
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
const here = n => new URL(n, import.meta.url), [file, ...notes] = process.argv.slice(2);
const env = existsSync(here(".env.local")) ? readFileSync(here(".env.local"), "utf8") : "";
let secret = env.match(/^UPDATE_PRIVATE_KEY=(\S+)$/m)?.[1];
const config = JSON.parse(readFileSync(here("config.json"), "utf8"));
if (!secret) {
  if (config.updatePublicKey) throw Error("The update key is missing from desktop/.env.local. Restore it from your backup: installed copies accept no other key.");
  const pair = generateKeyPairSync("ed25519"); secret = pair.privateKey.export({ format: "der", type: "pkcs8" }).toString("base64");
  writeFileSync(here(".env.local"), `${env}# Signs updates. Keep a backup and never share it: without it, installed copies can't be updated.\nUPDATE_PRIVATE_KEY=${secret}\n`);
  config.updatePublicKey = pair.publicKey.export({ format: "der", type: "spki" }).toString("base64"); writeFileSync(here("config.json"), JSON.stringify(config, null, 2) + "\n");
  console.log("Made the update key.");
}
const key = createPrivateKey({ key: Buffer.from(secret, "base64"), format: "der", type: "pkcs8" });
if (createPublicKey(key).export({ format: "der", type: "spki" }).toString("base64") !== config.updatePublicKey) throw Error("The update key doesn't belong to desktop/config.json.");
if (file) {
  const data = readFileSync(file), { version } = JSON.parse(readFileSync(here("package.json"), "utf8"));
  const body = Buffer.from(JSON.stringify({ v: 1, kind: "argus-release", version, url: process.env.DOWNLOAD_URL || "/download", sha256: createHash("sha256").update(data).digest("hex"), size: data.length, notes })).toString("base64url");
  const out = process.env.UPDATE_FILE || here("../web/public/update.json");
  writeFileSync(out, JSON.stringify({ release: `${body}.${sign(null, Buffer.from(body), key).toString("base64url")}` }) + "\n");
  console.log(`Announced HACKSMITH ${version}.`);
}
