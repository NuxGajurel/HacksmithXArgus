import { NextResponse } from "next/server";
import { frontendHost } from "./lib/keys.mjs";
import { THEME_HASH } from "./lib/theme.mjs";

// People sign in and pay on these pages, so only scripts carrying this request's one-time code may run there.
export function proxy(request) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const clerk = frontendHost(process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY), at = clerk ? `https://${clerk}` : "";
  const dev = process.env.NODE_ENV !== "production";
  const policy = [
    "default-src 'none'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic' ${THEME_HASH}${dev ? " 'unsafe-eval'" : ""}`,
    `connect-src 'self' ${at} ${at && "https://*.protect.clerk.com:*"} https://api.stripe.com https://clerk-telemetry.com`,
    "img-src 'self' data: https://img.clerk.com",
    "style-src 'self' 'unsafe-inline'", "font-src 'self'", "worker-src 'self' blob:",
    "frame-src https://challenges.cloudflare.com https://js.stripe.com https://*.js.stripe.com https://hooks.stripe.com",
    "form-action 'self'", "base-uri 'none'", "frame-ancestors 'none'",
  ].join("; ");
  const headers = new Headers(request.headers);
  headers.set("x-nonce", nonce);
  headers.set("Content-Security-Policy", policy);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", policy);
  return response;
}
export const config = { matcher: ["/upgrade/:path*", "/account/:path*", "/sign-in/:path*", "/sign-up/:path*"] };
