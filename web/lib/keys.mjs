// A Clerk publishable key holds the address of the Clerk app it belongs to. Returns "" for anything else.
export function frontendHost(key) {
  const m = /^pk_(?:test|live)_([A-Za-z0-9+/=]+)$/.exec(String(key || "").trim());
  const host = m ? Buffer.from(m[1], "base64").toString() : "";
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+\$$/i.test(host) ? host.slice(0, -1) : "";
}
// The site's own Clerk app. This key is public: every visitor's browser gets it. A valid one in the settings wins.
const OWN = "pk_test_cmVsYXhpbmctbWFybW9zZXQtNjkyNy5jbGVyay5hY2NvdW50cy5kZXYk";
export const publicKey = env => { const k = String(env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY || "").trim(); return frontendHost(k) ? k : OWN; };
