// Swaps a verified Clerk session for a signed licence the desktop app can check by itself, also offline.
// It keeps no state and never receives scans, cases or evidence.
import { createPrivateKey, sign } from "node:crypto";
import { createClerkClient } from "@clerk/backend";
import { publicKey } from "./keys.mjs";
import { PLANS } from "./plans.mjs";

const DAY = 86_400, APP = "argus-app://app";
const reply = (body, status = 200) => Response.json(body, { status, headers: { "Cache-Control": "no-store" } });

// The names of the secret settings that are still empty. Licences need both; signing in on the site needs neither.
export const missing = env => ["CLERK_SECRET_KEY", "LICENSE_PRIVATE_KEY"].filter(k => !env[k]);
export const ready = env => !missing(env).length;

export function signLicense(claims, privateKey) {
  const body = Buffer.from(JSON.stringify(claims)).toString("base64url");
  return `${body}.${sign(null, Buffer.from(body), privateKey).toString("base64url")}`;
}

export function createIssuer(env) {
  if (!ready(env)) return async () => reply({ error: "Accounts aren't set up yet." }, 503);
  const key = createPrivateKey({ key: Buffer.from(env.LICENSE_PRIVATE_KEY, "base64"), format: "der", type: "pkcs8" });
  const clerk = createClerkClient({ secretKey: env.CLERK_SECRET_KEY, publishableKey: publicKey(env) });
  return async request => {
    try {
      const state = await clerk.authenticateRequest(request, {
        acceptsToken: "session_token",
        ...(env.CLERK_JWT_KEY ? { jwtKey: env.CLERK_JWT_KEY.replace(/\\n/g, "\n") } : {}),
      });
      if (!state.isAuthenticated) return reply({ error: "Sign in again." }, 401);
      const auth = state.toAuth(), from = auth.sessionClaims.azp;
      if (from && from !== APP) return reply({ error: "Sign in from the HACKSMITH app." }, 401); // native sign-ins may carry no origin
      const now = Math.floor(Date.now() / 1000), plan = auth.has({ plan: "pro" }) ? "pro" : "free";
      return reply({ license: signLicense({ v: 1, sub: auth.userId, plan, features: PLANS[plan], iat: now, exp: now + 7 * DAY }, key) });
    } catch (e) {
      console.error(e);
      return reply({ error: "Something went wrong." }, 500);
    }
  };
}
