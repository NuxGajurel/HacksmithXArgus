import { headers } from "next/headers";
import { ClerkProvider } from "@clerk/nextjs";
import { frontendHost } from "../../lib/keys.mjs";
import { Header } from "../header.jsx";
import { Guide } from "./robot.jsx";

// The robot belongs to the layout, so it stays on screen while the form changes between signing in and signing up.
export default async function Account({ children }) {
  const nonce = (await headers()).get("x-nonce") || undefined, key = process.env.NEXT_PUBLIC_CLERK_PUBLISHABLE_KEY;
  const page = <main className="account"><Guide /><section className="entry-form">{children}</section></main>;
  return <><Header />{frontendHost(key) ? <ClerkProvider publishableKey={key} nonce={nonce} signInUrl="/sign-in" signUpUrl="/sign-up">{page}</ClerkProvider> : page}</>;
}
