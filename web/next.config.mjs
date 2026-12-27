import { publicKey } from "./lib/keys.mjs";
// /demo is the HACKSMITH interface: every script is a file of our own, so inline scripts are forbidden. The homepage shows it in a frame. /upgrade gets its own, stricter policy in proxy.js.
const app = "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'self'";
const page = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
export default {
  env: { NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: publicKey(process.env) },
  poweredByHeader: false,
  turbopack: { root: import.meta.dirname },
  async rewrites() { return { beforeFiles: [{ source: "/demo", destination: "/argus.html" }] }; },
  async redirects() { return [{ source: "/about", destination: "/", permanent: false }]; },
  async headers() {
    return [
      { source: "/:path*", headers: [
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "X-Frame-Options", value: "DENY" },
        { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
      ] },
      ...["/demo", "/argus.html"].map(source => ({ source, headers: [{ key: "X-Frame-Options", value: "SAMEORIGIN" }, { key: "Content-Security-Policy", value: app }] })),
      ...(process.env.NODE_ENV === "production" ? [{ source: "/", headers: [{ key: "Content-Security-Policy", value: page }] }] : []),
    ];
  },
};
