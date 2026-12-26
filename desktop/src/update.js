// Updates. The website only passes on a signed note about the newest version, so a changed website or connection can't slip in another program.
import { createHash, createPublicKey, verify } from "node:crypto";
import { createWriteStream } from "node:fs";
import { once } from "node:events";

const VERSION = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/, MAX = 1024 ** 3;
export const newer = (a, b) => { const x = a.split(".").map(Number), y = b.split(".").map(Number); for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };
export const safeUrl = (url, base) => { try { const u = new URL(url, base); return u.protocol === "https:" || u.protocol === "http:" && u.hostname === "localhost" ? u.href : ""; } catch { return ""; } };

export function readRelease(text, publicKey, base) {
  try {
    const [body, sig, extra] = String(text).split(".");
    if (!publicKey || !body || !sig || extra !== undefined) return null;
    const key = createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" });
    if (!verify(null, Buffer.from(body), key, Buffer.from(sig, "base64url"))) return null;
    const r = JSON.parse(Buffer.from(body, "base64url")), url = safeUrl(r.url, base);
    if (r.v !== 1 || r.kind !== "argus-release" || !VERSION.test(r.version) || !/^[0-9a-f]{64}$/.test(r.sha256) || !(r.size > 0 && r.size < MAX) || !url) return null;
    return { version: r.version, url, sha256: r.sha256, size: r.size, notes: (Array.isArray(r.notes) ? r.notes : []).filter(n => typeof n === "string").slice(0, 5).map(n => n.slice(0, 160)) };
  } catch { return null; }
}

// Saves the installer and says whether it is exactly the file that was signed.
export async function download(response, release, path, progress = () => {}) {
  if (!response.ok || !response.body) return false;
  const out = createWriteStream(path), hash = createHash("sha256"), failed = once(out, "error").then(([e]) => { throw e; }); failed.catch(() => {});
  let size = 0;
  try {
    for await (const chunk of response.body) {
      size += chunk.length; if (size > release.size) return false;
      hash.update(chunk); if (!out.write(chunk)) await Promise.race([once(out, "drain"), failed]);
      progress(size / release.size);
    }
    out.end(); await Promise.race([once(out, "close"), failed]);
    return size === release.size && hash.digest("hex") === release.sha256;
  } finally { out.destroy(); }
}
