// Run after both Clerk keys are in web/.env.local. Never prints a key.
// Lets the HACKSMITH app sign in to your Clerk app, and fills in the public values in desktop/config.json.
import { readFileSync, writeFileSync } from "node:fs";
import { createClerkClient } from "@clerk/backend";
import { frontendHost } from "../lib/keys.mjs";
const { NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY: pk = "", CLERK_SECRET_KEY: sk = "" } = process.env, stop = t => { console.log(t); process.exit(1); };
const kind = k => k.split("_")[1];
if (!/^pk_(test|live)_/.test(pk) || !frontendHost(pk)) stop("NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY in web/.env.local is empty or incomplete. It starts with pk_test_ or pk_live_.");
if (!/^sk_(test|live)_/.test(sk)) stop("CLERK_SECRET_KEY in web/.env.local is empty or incomplete. It starts with sk_test_ or sk_live_.");
if (kind(pk) !== kind(sk)) stop("The two keys are from different Clerk instances: one is test and one is live.");
const clerk = createClerkClient({ publishableKey: pk, secretKey: sk }), back = "argus-app://app/";
try {
  const { data } = await clerk.redirectUrls.getRedirectUrlList();
  if (!data.some(u => u.url === back)) await clerk.redirectUrls.createRedirectUrl({ url: back });
  await clerk.instance.update({ allowedOrigins: ["argus-app://app"] }); // replaces the list
} catch (e) { stop(`Clerk refused: ${e.errors?.[0]?.longMessage || e.errors?.[0]?.message || e.message}`); }
const file = new URL("../../desktop/config.json", import.meta.url), c = JSON.parse(readFileSync(file, "utf8"));
c.clerkPublishableKey = pk; c.cloudUrl ||= "http://localhost:3000";
writeFileSync(file, JSON.stringify(c, null, 2) + "\n");
console.log("Connected. The desktop app now uses your Clerk app.");
