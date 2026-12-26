// A Clerk publishable key holds the address of the Clerk app it belongs to. Returns "" for anything else.
export function frontendHost(key) {
  const m = /^pk_(?:test|live)_([A-Za-z0-9+/=]+)$/.exec(String(key || "").trim());
  const host = m ? Buffer.from(m[1], "base64").toString() : "";
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+\$$/i.test(host) ? host.slice(0, -1) : "";
}
