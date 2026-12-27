// The HACKSMITH running on this same computer, or "" when there is none. The engine can change the computer, so this is
// strict: never on Vercel, only an engine on this machine, and only for a browser that opened the site as localhost.
export function engine(env, host) {
  const m = /^http:\/\/127\.0\.0\.1:(\d{2,5})$/.exec(env.ARGUS_ENGINE || "");
  return m && !env.VERCEL && /^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host || "") ? m[0] : "";
}
