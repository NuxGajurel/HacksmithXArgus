import { headers } from "next/headers";
import { ClerkProvider } from "@clerk/nextjs";
import { frontendHost } from "../../lib/keys.mjs";
import { Header } from "../header.jsx";
import { Mine } from "./mine.jsx";

export const metadata = { title: "Your HACKSMITH account" };
export default async function Account() {
  const nonce = (await headers()).get("x-nonce") || undefined, key = process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY;
  return <><Header /><main className="mine">{frontendHost(key) ? <ClerkProvider publishableKey={key} nonce={nonce} signInUrl="/sign-in" signUpUrl="/sign-up"><Mine /></ClerkProvider> : <p>Accounts aren&apos;t switched on yet.</p>}</main></>;
}
