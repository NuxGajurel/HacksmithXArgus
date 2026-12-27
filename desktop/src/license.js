// Checks a licence signed by the HACKSMITH website. Works offline until it runs out.
import { createPublicKey, verify } from "node:crypto";

export const FREE = Object.freeze({ plan: "free", features: Object.freeze([]), until: 0 });

export function readLicense(text, publicKey, now = Date.now()) {
  try {
    const [body, sig, extra] = String(text).split(".");
    if (!publicKey || !sig || extra !== undefined) return null;
    const key = createPublicKey({ key: Buffer.from(publicKey, "base64"), format: "der", type: "spki" });
    if (key.asymmetricKeyType !== "ed25519" || !verify(null, Buffer.from(body), key, Buffer.from(sig, "base64url"))) return null;
    const c = JSON.parse(Buffer.from(body, "base64url").toString());
    // A clock set back by more than a day would stretch the licence, so that is refused as well.
    if (c.v !== 1 || !c.sub || !Array.isArray(c.features) || c.exp * 1000 <= now || c.iat * 1000 > now + 86_400_000) return null;
    return { plan: c.plan, features: c.features, until: c.exp * 1000, sub: c.sub };
  } catch { return null; }
}

// Which scans are part of Pro. Everything that finds, blocks or removes a threat in the normal scan is free.
export const PRO_KINDS = { fullscan: "deep-scan", folder: "deep-scan" };
